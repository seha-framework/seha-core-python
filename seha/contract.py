"""The set of routes of contract/routes.toml; refuses any route that breaks the contract rules."""

import os
import re
from urllib.parse import unquote_to_bytes

from . import model as mdl
from . import schema as sch
from . import toml
from .config import Rate
from .i18n import errorf
from .i18n import t as tr

PARAM_FORMATS = {
    "uuid": re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"),
    "int": re.compile(r"\A(0|[1-9][0-9]{0,15})\Z"),
    "slug": re.compile(r"\A[a-z0-9][a-z0-9-]{0,127}\Z"),
}
_ID = re.compile(r"\A[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+\Z")
_SCOPE = re.compile(r"\A[a-z][a-z0-9_]*:[a-z][a-z0-9_]*\Z")
_LITERAL = re.compile(r"\A[a-z0-9][a-z0-9._-]*\Z")
_PARAM = re.compile(r"\A\{([a-z][a-z0-9_]*)\}\Z")
_SCHEMA_PATH = re.compile(r"\Aschemas/[A-Za-z0-9_.-]+\.json\Z")
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_VERSION = re.compile(r"v[0-9]+")
_VIEW = re.compile(r"[a-z0-9_-]+(/[a-z0-9_-]+)*")
_PLACEHOLDER = re.compile(r"\{([a-z][a-z0-9_]*)\}")
_REDIRECT = re.compile(r"/[A-Za-z0-9._~/-]*")
KEYS = {"id", "method", "path", "access", "public_reason", "scopes", "params", "query", "input",
        "output", "status", "rate", "idempotent", "handler", "unit", "view", "redirect"}


class ContractError(ValueError):
    pass


class Route:
    __slots__ = ("id", "method", "path", "access", "scopes", "params", "query", "input", "output",
                 "input_file", "status", "rate", "idempotent", "handler", "unit", "segs",
                 "output_file", "query_file", "public_reason", "view", "redirect")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)

    def is_page(self):
        """An HTML page route."""
        return self.view != ""

    def redirect_names(self):
        """The {name} placeholders of the redirect path."""
        return _PLACEHOLDER.findall(self.redirect)


def is_api_path(p):
    """A path under /v<N>/, answered in JSON."""
    return bool(_VERSION.fullmatch(p[1:].split("/", 1)[0] if p.startswith("/") else p.split("/", 1)[0]))


def _str(rr, k):
    v = rr.get(k, "")
    if not isinstance(v, str):
        raise ContractError(tr("%s: string expected") % k)
    return v


def _parse_path(path, params, view):
    if path == "/" and view:
        return []
    if "//" in path or not path.startswith("/") or path.endswith("/"):
        raise ContractError(tr('invalid path "%s"') % path)
    parts = path[1:].split("/")
    if view:
        if _VERSION.fullmatch(parts[0]):
            raise ContractError(errorf("page path %q: /vN/ is reserved for the API", path))
    elif len(parts) < 2 or not _VERSION.fullmatch(parts[0]):
        raise ContractError(tr('path "%s": /vN/ version prefix is required') % path)
    used, segs = set(), []
    for p in parts:
        m = _PARAM.match(p)
        if m:
            name = m.group(1)
            if name in used:
                raise ContractError(tr("parameter {%s} repeated") % name)
            if params.get(name) not in PARAM_FORMATS:
                raise ContractError(tr("parameter {%s}: declare its format in params (uuid, int, slug)") % name)
            used.add(name)
            segs.append(("", name))
            continue
        if not _LITERAL.match(p):
            raise ContractError(tr('invalid segment "%s"') % p)
        segs.append((p, ""))
    for name in params:
        if name not in used:
            raise ContractError(tr("params.%s declared but missing from the path") % name)
    return segs


RESOURCE_KEYS = {"name", "model", "path", "access", "public_reason", "public_write_reason", "scopes", "rate", "actions", "with", "seam"}


def _suffix(names):
    """"+a+b" for the sorted, distinct names; None when a name repeats."""
    if not isinstance(names, list):
        return None
    s = sorted(str(x) for x in names)
    if len(set(s)) != len(s):
        return None
    return "+" + "+".join(s) if s else ""
ACTIONS = ["index", "show", "create", "update", "delete"]
_RESOURCE = re.compile(r"\A[a-z][a-z0-9_]*\Z")


_PAGE_PATH = re.compile(r"(/[a-z0-9_-]+)+\Z")


def _expand(rs, models):
    """The routes of one [[resource]]: index, show, create, update, delete of a model."""
    unknown = sorted(set(rs) - RESOURCE_KEYS)
    if unknown:
        raise ContractError(tr("unknown key %s") % unknown[0])
    name, model_name, path = rs.get("name", ""), rs.get("model", ""), rs.get("path", "")
    if not isinstance(name, str) or not _RESOURCE.match(name):
        raise ContractError(tr("invalid resource name"))
    m = models.get(model_name) if isinstance(model_name, str) else None
    if m is None:
        raise ContractError(tr("unknown model %q").replace("%q", '"%s"' % model_name))
    if not isinstance(path, str):
        path = ""
    page = not is_api_path(path)
    if (page and not _PAGE_PATH.match(path)) or (not page and ("{" in path or "}" in path or path.endswith("/"))):
        raise ContractError(tr("path: /vN/... or a page path without parameters expected"))
    actions = rs.get("actions", [])
    if not actions:
        raise ContractError(tr("actions is required"))
    want = set()
    for a in actions:
        if a not in ACTIONS or a in want:
            raise ContractError(tr("unknown or repeated action %q").replace("%q", '"%s"' % a))
        want.add(a)
    scopes = rs.get("scopes", {})
    for a in scopes:
        if a not in want:
            raise ContractError(tr("scopes.%s: no such action") % a)
    rels, seams = _suffix(rs.get("with", [])), _suffix(rs.get("seam", []))
    if rels is None or seams is None:
        raise ContractError(tr("with and seam: repeated name"))
    if rels and "index" not in want and "show" not in want:
        raise ContractError(tr("with needs the index or show action"))
    if seams and "index" not in want:
        raise ContractError(tr("seam needs the index action"))
    id_param = {"id": "int" if m.key == "serial" else "uuid"}
    access, reason = rs.get("access", ""), rs.get("public_reason", "")
    out = []
    for a in ACTIONS:
        if a not in want:
            continue
        r = {"id": name + "." + a, "access": access}
        if reason:
            r["public_reason"] = reason
        if "rate" in rs:
            r["rate"] = rs["rate"]
        if a == "index":
            r.update(method="GET", path=path, query=mdl.ref(model_name, "query") + seams,
                     output=mdl.ref(model_name, "list") + rels)
        elif a == "show":
            r.update(method="GET", path=path + "/{id}", params=dict(id_param), output=mdl.ref(model_name, "") + rels)
        elif a == "create":
            r.update(method="POST", path=path, input=mdl.ref(model_name, "create"), output=mdl.ref(model_name, ""))
        elif a == "update":
            r.update(method="PATCH", path=path + "/{id}", params=dict(id_param), input=mdl.ref(model_name, "update"),
                     output=mdl.ref(model_name, ""))
        else:
            r.update(method="DELETE", path=path + "/{id}", params=dict(id_param), output=mdl.ref(model_name, "deleted"))
        if page:
            r["view"] = name + "/" + a
            if a == "create":
                r["redirect"] = path + "/{id}"
            elif a == "update":
                r.update(method="POST", redirect=path + "/{id}")
            elif a == "delete":
                r.update(method="POST", path=path + "/{id}/delete", input=mdl.ref(model_name, "delete"), redirect=path)
        if scopes.get(a):
            r["access"], r["scopes"] = "scope", list(scopes[a])
            r.pop("public_reason", None)
        elif access == "public" and a not in ("index", "show"):
            write = rs.get("public_write_reason", "")
            if not isinstance(write, str) or len(write.strip()) < 10:
                raise ContractError(tr("action %s: a public resource writes only with `public_write_reason`") % a)
            r["public_reason"] = write
        out.append(r)
    return out


def _schema(d, rel, required, models=None):
    if rel == "":
        if required:
            raise ContractError(tr("schema is required"))
        return None
    derived = mdl.parse_ref(rel)
    if derived is not None:
        try:
            return sch.Schema.compile((mdl.ModelSet() if models is None else models).schema(*derived))
        except (mdl.ModelError, sch.SchemaError) as e:
            raise ContractError(str(e)) from None
    if not _SCHEMA_PATH.match(rel) or ".." in rel:
        raise ContractError(tr('"%s": schemas/<name>.json expected') % rel)
    base = os.path.realpath(os.path.join(d, "schemas"))
    path = os.path.realpath(os.path.join(d, rel))
    if not os.path.isdir(base) or not os.path.isfile(path) or not path.startswith(base + os.sep):
        raise ContractError(tr("%s: not found") % rel)
    if os.path.getsize(path) > (1 << 20):
        raise ContractError(tr("%s: larger than 1 MiB") % rel)
    try:
        s = sch.Schema.from_file(path)
    except (sch.SchemaError, OSError) as e:
        raise ContractError("%s: %s" % (rel, e))
    if not sch.only(s, "object"):
        raise ContractError(tr("%s: the root must be of type object") % rel)
    return s


def _build(rr, d, models=None):
    for k in rr:
        if k not in KEYS:
            raise ContractError(tr("unknown key %s") % k)
    rid, method, access = _str(rr, "id"), _str(rr, "method"), _str(rr, "access")
    scopes = rr.get("scopes", [])
    params = rr.get("params", {})
    if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
        raise ContractError(tr("scopes: list of strings expected"))
    if not isinstance(params, dict) or not all(isinstance(s, str) for s in params.values()):
        raise ContractError(tr("params: table of strings expected"))
    if not _ID.match(rid):
        raise ContractError(tr("invalid id (resource.action)"))
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        raise ContractError(tr('method "%s" is not accepted') % method)
    if access == "":
        raise ContractError(tr("`access` is required, there is no default"))
    if access == "public":
        if len(_str(rr, "public_reason").strip()) < 10:
            raise ContractError(tr("public route without `public_reason`"))
        if scopes:
            raise ContractError(tr("scopes are forbidden on a public route"))
    elif access == "session":
        if scopes:
            raise ContractError(tr('scopes are reserved to access = "scope"'))
    elif access == "scope":
        if not scopes:
            raise ContractError(tr('access = "scope" without `scopes`'))
        for s in scopes:
            if not _SCOPE.match(s):
                raise ContractError(tr('invalid scope "%s" (resource:action)') % s)
    else:
        raise ContractError(tr('unknown access "%s" (public, session, scope)') % access)
    view, redirect = _str(rr, "view"), _str(rr, "redirect")
    segs = _parse_path(_str(rr, "path"), params, view)
    output = _schema(d, _str(rr, "output"), True, models)
    inp, input_file = None, None
    if method in ("POST", "PUT", "PATCH"):
        input_file = _str(rr, "input")
        inp = _schema(d, input_file, True, models)
    elif _str(rr, "input"):
        raise ContractError(tr("input is forbidden for %s") % method)
    query = None
    if _str(rr, "query"):
        query = _schema(d, _str(rr, "query"), False, models)
        try:
            sch.check_query(query)
        except sch.SchemaError as e:
            raise ContractError(str(e))
    status = rr.get("status", 0)
    if not isinstance(status, int) or isinstance(status, bool):
        raise ContractError(tr("status: integer expected"))
    raw_status = status
    if status == 0:
        status = 201 if method == "POST" else 200
    elif status not in (200, 201, 202):
        raise ContractError(tr("status %d is not accepted (200, 201, 202)") % status)
    rate = None
    if _str(rr, "rate"):
        try:
            rate = Rate.parse(_str(rr, "rate"))
        except ValueError as e:
            raise ContractError(str(e))
    idem = rr.get("idempotent", False)
    if not isinstance(idem, bool) or (idem and method not in ("POST", "PATCH")):
        raise ContractError(tr("idempotent is reserved to POST and PATCH"))
    if view:
        status = _check_page(view, redirect, method, raw_status, idem, params, inp, output)
    elif redirect:
        raise ContractError(tr("redirect is reserved for page routes (view)"))
    handler = _str(rr, "handler") or rid
    if not _ID.match(handler):
        raise ContractError(tr("invalid handler"))
    return Route(id=rid, method=method, path=_str(rr, "path"), access=access, scopes=list(scopes),
                 params=dict(params), query=query, input=inp, output=output, input_file=input_file,
                 status=status, rate=rate, idempotent=idem, handler=handler, unit=_str(rr, "unit"), segs=segs,
                 output_file=_str(rr, "output"), query_file=_str(rr, "query") or None,
                 public_reason=_str(rr, "public_reason"), view=view, redirect=redirect)


def _check_page(view, redirect, method, status, idem, params, inp, output):
    """Checks a page route; returns its status."""
    if not _VIEW.fullmatch(view):
        raise ContractError(errorf("invalid view name %q", view))
    if method not in ("GET", "POST"):
        raise ContractError(errorf("a page accepts GET or POST, not %s", method))
    if status != 0 or idem:
        raise ContractError(tr("status and idempotent are not used by page routes"))
    if method == "GET":
        if redirect:
            raise ContractError(tr("redirect is only used by POST pages"))
        return 200
    if not redirect:
        raise ContractError(tr("a POST page requires redirect"))
    try:
        sch.check_query(inp)
    except sch.SchemaError as e:
        raise ContractError(errorf("input: %w", e))
    rest = _PLACEHOLDER.sub("x", redirect)
    if not _REDIRECT.fullmatch(rest) or rest.startswith("//"):
        raise ContractError(errorf("redirect %q: local path expected", redirect))
    for name in _PLACEHOLDER.findall(redirect):
        if name in params:
            continue
        p = output.properties.get(name)
        if p is None or not sch.is_scalar(p) or not (sch.has(p, "string") or sch.has(p, "integer")):
            raise ContractError(errorf("redirect: {%s} is neither a parameter nor a string or integer output field", name))
    return 303


class Contract:
    def __init__(self):
        self.routes = {}
        self.resources = []
        self.models = mdl.ModelSet()

    @classmethod
    def load(cls, root):
        d = os.path.join(root, "contract")
        try:
            doc = toml.load(os.path.join(d, "routes.toml"))
        except toml.TomlError as e:
            raise ContractError(str(e)) from None
        for k in doc:
            if k not in ("route", "resource"):
                raise ContractError(tr("contract: unknown key %s") % k)
        c = cls()
        try:
            c.models = mdl.ModelSet.load(root)
        except mdl.ModelError as e:
            raise ContractError(str(e)) from None
        errs, shapes = [], {}
        routes = list(doc.get("route", []))
        for n, rs in enumerate(doc.get("resource", [])):
            label = rs.get("name") if isinstance(rs.get("name"), str) and rs.get("name") else "#%d" % (n + 1)
            try:
                routes += _expand(rs, c.models)
                c.resources.append({"name": rs["name"], "model": rs["model"], "page": not is_api_path(rs["path"]),
                                    "actions": [a for a in ACTIONS if a in rs["actions"]],
                                    "with": sorted(rs.get("with", [])), "seams": sorted(rs.get("seam", []))})
            except ContractError as e:
                errs.append(tr("resource %s: %w").replace("%w", "%s") % (label, e))
        for n, rr in enumerate(routes):
            label = rr.get("id") if isinstance(rr.get("id"), str) else "#%d" % (n + 1)
            try:
                r = _build(rr, d, c.models)
            except ContractError as e:
                errs.append(tr("route %s: %s") % (label, e))
                continue
            if r.id in c.routes:
                errs.append(tr("route %s: duplicate id") % r.id)
                continue
            shape = r.method + " " + "/".join("{}" if name else lit for lit, name in r.segs)
            if shape in shapes:
                errs.append(tr("route %s: same method and path as %s") % (r.id, shapes[shape]))
                continue
            shapes[shape] = r.id
            c.routes[r.id] = r
        if errs:
            raise ContractError(tr("contract:\n  ") + "\n  ".join(errs))
        c.routes = dict(sorted(c.routes.items()))
        return c

    def match(self, method, escaped_path):
        """Returns (route, params, allowed methods)."""
        if not escaped_path.startswith("/"):
            return None, {}, []
        parts = []
        for p in ([] if escaped_path == "/" else escaped_path[1:].split("/")):
            if _BAD_PERCENT.search(p):
                return None, {}, []
            try:
                u = unquote_to_bytes(p).decode("utf-8")
            except UnicodeDecodeError:
                return None, {}, []
            if u == "" or "/" in u or "\x00" in u:
                return None, {}, []
            parts.append(u)
        best, best_params, best_score, allowed = None, {}, -1, set()
        for r in self.routes.values():
            if len(parts) != len(r.segs):
                continue
            params, score, ok = {}, 0, True
            for i, (lit, name) in enumerate(r.segs):
                if not name:
                    if lit != parts[i]:
                        ok = False
                        break
                    score += 1
                    continue
                if not PARAM_FORMATS[r.params[name]].match(parts[i]):
                    ok = False
                    break
                params[name] = parts[i]
            if not ok:
                continue
            allowed.add(r.method)
            if r.method == method and score > best_score:
                best, best_params, best_score = r, params, score
        if best is not None:
            return best, best_params, []
        return None, {}, sorted(allowed)
