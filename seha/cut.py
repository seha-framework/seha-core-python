"""Code generated from the contract in a Python project: a new route with its
schemas and handler, or the handler of an existing route. Any failure undoes
every change."""

import json
import os
import re

from .contract import Contract, ContractError

_ID = re.compile(r"\A[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+\Z")
_PARAM = re.compile(r"\{([a-z][a-z0-9_]*)\}")
_WITH_BODY = ("POST", "PUT", "PATCH")


class CutError(RuntimeError):
    pass


def _str(s):
    return json.dumps(s, ensure_ascii=False)


def schema_file(sid):
    return ('{\n  "$schema": "https://json-schema.org/draft/2020-12/schema",\n  "$id": %s,\n  "type": "object",\n'
            '  "additionalProperties": false,\n  "required": [],\n  "properties": {}\n}\n') % _str(sid)


def handler_file(rid):
    return "app/handlers/" + rid.replace(".", "_") + ".py"


class _Journal:
    def __init__(self, root):
        self.root, self.created, self.restored = root, [], {}

    def create(self, rel, data):
        p = os.path.join(self.root, rel)
        if os.path.lexists(p):
            raise CutError(rel + " exists already")
        os.makedirs(os.path.dirname(p), 0o755, exist_ok=True)
        with open(p, "x", encoding="utf-8", newline="\n") as f:
            self.created.append(rel)
            f.write(data)

    def rewrite(self, rel, data):
        p = os.path.join(self.root, rel)
        with open(p, encoding="utf-8", newline="") as f:
            self.restored.setdefault(rel, f.read())
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write(data)

    def undo(self):
        for rel in reversed(self.created):
            try:
                os.unlink(os.path.join(self.root, rel))
            except OSError:
                pass
        for rel, old in self.restored.items():
            with open(os.path.join(self.root, rel), "w", encoding="utf-8", newline="") as f:
                f.write(old)

    def handler(self, rid, input_file):
        rel = handler_file(rid)
        self.create(rel, '"""Route %s. The input, if any, was validated against the contract before this call."""\n\n'
                         'OP = %s\nINPUT = %s\n\n\ndef handle(r):\n    return {}\n'
                         % (rid, _str(rid), _str(input_file) if input_file else "None"))
        return rel


def route(root, rid, method, path, access, scopes=(), reason="", rate="", status=0):
    """Appends the route to contract/routes.toml, creates its schemas and handler; returns the files touched."""
    if not _ID.match(rid):
        raise CutError("id must look like resource.action")
    method = method.upper()
    try:
        c = Contract.load(root)
    except ContractError as e:
        raise CutError("contract must load before cutting: %s" % e)
    if rid in c.routes:
        raise CutError("route %s exists already" % rid)
    j = _Journal(root)
    try:
        b = "\n[[route]]\nid            = %s\nmethod        = %s\npath          = %s\naccess        = %s\n" % (
            _str(rid), _str(method), _str(path), _str(access))
        if access == "public":
            b += "public_reason = %s\n" % _str(reason)
        if scopes:
            b += "scopes        = [%s]\n" % ", ".join(_str(s) for s in scopes)
        params = _PARAM.findall(path)
        if params:
            b += "params        = { %s }\n" % ", ".join('%s = "uuid"' % p for p in params)
        files = ["contract/routes.toml"]
        input_file = None
        if method in _WITH_BODY:
            input_file = "schemas/%s.in.json" % rid
            b += "input         = %s\n" % _str(input_file)
            j.create("contract/" + input_file, schema_file(rid + ".in"))
            files.append("contract/" + input_file)
        out = "schemas/%s.out.json" % rid
        b += "output        = %s\n" % _str(out)
        j.create("contract/" + out, schema_file(rid + ".out"))
        files.append("contract/" + out)
        if status:
            b += "status        = %d\n" % status
        if rate:
            b += "rate          = %s\n" % _str(rate)
        with open(os.path.join(root, "contract", "routes.toml"), encoding="utf-8", newline="") as f:
            old = f.read()
        if not old.endswith("\n"):
            old += "\n"
        j.rewrite("contract/routes.toml", old + b)
        Contract.load(root)
        files.append(j.handler(rid, input_file))
        return files
    except BaseException:
        j.undo()
        raise


def handler(root, rid):
    r = Contract.load(root).routes.get(rid)
    if r is None:
        raise CutError("no route %s in the contract" % rid)
    j = _Journal(root)
    try:
        return [j.handler(r.handler, r.input_file)]
    except BaseException:
        j.undo()
        raise


ACTIONS = ("index", "show", "create", "update", "delete")
_EMPTY, _ROW, _FORM = 0, 1, 2


def _form_fields(model, source):
    out = ""
    for f in model.fields:
        if f.readonly:
            continue
        typ = "password" if f.secret else ("number" if f.type == "int" else "text")
        val = ""
        if not f.secret and source == _FORM:
            val = ' value="{ form.values.%s }"' % f.name
        elif not f.secret and source == _ROW:
            val = ' value="{ %s }"' % f.name
        out += '  <p><label>%s <input type="%s" name="%s"%s></label></p>\n' % (f.name, typ, f.name, val)
        if source == _FORM:
            out += "  <if form.errors.%s><p>{ form.messages.%s }</p></if>\n" % (f.name, f.name)
    return out


def page_view(name, path, model, action, want):
    """The view a page resource action starts with; it passes the checks of matcho."""
    b = '<use layout="main">\n<fill zone="title">%s</fill>\n' % name
    if action == "index":
        b += '<h1>%s</h1>\n<each item in items>\n<p><a href="%s/{ item.id }">{ item.id }</a></p>\n<empty>\n<p>-</p>\n</each>\n' % (name, path)
        if "create" in want:
            b += '<form method="post">\n' + _form_fields(model, _EMPTY) + "  <button>Create</button>\n</form>\n"
    elif action == "show":
        b += "<h1>{ id }</h1>\n<dl>\n"
        for f in model.fields:
            if not f.secret:
                b += "  <dt>%s</dt><dd>{ %s }</dd>\n" % (f.name, f.name)
        b += "</dl>\n"
        if "update" in want:
            b += '<form method="post">\n' + _form_fields(model, _ROW) + "  <button>Save</button>\n</form>\n"
        if "delete" in want:
            b += '<form method="post">\n  <button formaction="%s/{ id }/delete">Delete</button>\n</form>\n' % path
        if "index" in want:
            b += '<p><a href="%s">%s</a></p>\n' % (path, name)
    elif action in ("create", "update"):
        b += '<h1>%s</h1>\n<form method="post">\n' % name + _form_fields(model, _FORM) + "  <button>Send</button>\n</form>\n"
    else:
        b += "<h1>%s</h1>\n<p>Not deleted.</p>\n" % name
    return b


def controller(root, name, model="", page=False, path="", access="session", reason="", write_reason="", actions=None,
               scopes=None, view=None, journal=None):
    """Adds a [[resource]] to the contract, then writes its controller and, for
    pages of a matcho project, one view per action. Any error undoes every change."""
    from . import toml
    from .i18n import t
    try:
        c = Contract.load(root)
    except ContractError as e:
        raise CutError(t("contract must load before cutting: %w").replace("%w", "%s") % e)
    model = model or (name[:-1] if name.endswith("s") else name)
    if c.models.get(model) is None:
        raise CutError(t("unknown model %q (lode cut model %s ...)").replace("%q", _str(model)).replace("%s", model))
    path = path or ("/" + name if page else "/v1/" + name)
    actions = list(actions or ACTIONS)
    j = journal or _Journal(root)
    try:
        b = "\n[[resource]]\nname    = %s\nmodel   = %s\npath    = %s\naccess  = %s\n" % (
            _str(name), _str(model), _str(path), _str(access or "session"))
        if reason:
            b += "public_reason = %s\n" % _str(reason)
        if write_reason:
            b += "public_write_reason = %s\n" % _str(write_reason)
        b += "actions = [%s]\n" % ", ".join(_str(a) for a in actions)
        scoped = ["%s = [%s]" % (a, ", ".join(_str(x) for x in scopes[a])) for a in actions if scopes and scopes.get(a)]
        if scoped:
            b += "scopes  = { %s }\n" % ", ".join(scoped)
        with open(os.path.join(root, "contract", "routes.toml"), encoding="utf-8", newline="") as f:
            old = f.read()
        if not old.endswith("\n"):
            old += "\n"
        j.rewrite("contract/routes.toml", old + b)
        c = Contract.load(root)
        files = ["contract/routes.toml"]
        rel = "app/controllers/%s.py" % name
        j.create(rel, '"""Actions of the %s resource. A function named after an action (index, show,\n'
                      'create, update, delete) takes the request and returns data; an action left out\n'
                      'gets the default behaviour: the operation of the same name on the repository\n'
                      'of model %s."""\n' % (name, model))
        files.append(rel)
        ui = toml.load(os.path.join(root, "seha.toml")).get("ui", {})
        if page and ui.get("kind") == "matcho":
            for a in ACTIONS:
                if a in actions:
                    rel = "app/views/%s/%s.matcho" % (name, a)
                    if view is not None:
                        j.create(rel, view(path, c.models[model], a, actions))
                    else:
                        j.create(rel, page_view(name, path, c.models[model], a, actions))
                    files.append(rel)
        return files
    except BaseException:
        if journal is None:
            j.undo()
        raise


def parse_field(spec):
    """Reads "name:type[:option...]": required, unique, secret, readonly, index;
    a number (string length, text max_length); "min..max" (int); "a|b|c" (enum
    values); a model name (ref)."""
    from .i18n import t
    parts = spec.split(":")
    if len(parts) < 2:
        raise CutError(t("field %q: name:type expected").replace("%q", _str(spec)))
    f = {"name": parts[0], "type": parts[1]}
    for o in parts[2:]:
        if o in ("required", "unique", "secret", "readonly", "index", "public"):
            f[o] = True
        elif f["type"] == "int" and ".." in o:
            lo, _, hi = o.partition("..")
            try:
                f["min"], f["max"] = int(lo), int(hi)
            except ValueError:
                raise CutError(t("field %q: bounds min..max expected").replace("%q", _str(spec))) from None
        elif f["type"] == "enum":
            f["values"] = o.split("|")
        elif f["type"] == "ref":
            f["model"] = o
        else:
            try:
                n = int(o)
            except ValueError:
                raise CutError(t("field %q: unknown option %q").replace("%q", _str(spec), 1).replace("%q", _str(o), 1)) from None
            f["max_length" if f["type"] == "text" else "length"] = n
    return f


def model_toml(name, fields):
    b = ('# Model %s: declared once, read by every core.\nmodel      = %s\ntable      = %s\nkey        = "uuid"\n'
         "timestamps = true\n") % (name, _str(name), _str(name + "s"))
    for f in fields:
        b += "\n[[field]]\nname = %s\ntype = %s\n" % (_str(f["name"]), _str(f["type"]))
        if f.get("length"):
            b += "length = %d\n" % f["length"]
        if f.get("max_length"):
            b += "max_length = %d\n" % f["max_length"]
        if "min" in f:
            b += "min = %d\nmax = %d\n" % (f["min"], f["max"])
        if f.get("values"):
            b += "values = [%s]\n" % ", ".join(_str(v) for v in f["values"])
        if f.get("model"):
            b += "model = %s\n" % _str(f["model"])
        for o in ("required", "unique", "secret", "readonly", "index", "public"):
            if f.get(o):
                b += "%s = true\n" % o
    return b


def account(root, specs, now=None):
    """Adds columns to contract/account.toml and writes their stratum. Nothing
    is written if a field is refused."""
    import datetime
    from .model import Model, ModelSet, load_account, parse_account
    now = now or datetime.datetime.now(datetime.timezone.utc)
    current = load_account(root)
    fields = [parse_field(s) for s in specs]
    full = model_toml("account", [_field_dict(f) for f in current] + fields)
    body = "# Columns added to the account; public = true lets a relation show them.\n"
    if "\n[[field]]" in full:
        body += full[full.index("\n[[field]]"):]
    parse_account(body)
    added = Model({"model": "account", "table": "accounts", "key": "uuid", "field": fields})
    sid = now.astimezone(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S") + "_account_columns"
    files = ["contract/account.toml", "data/strata/%s/strata.toml" % sid]
    s = ModelSet()
    s["account"] = added
    j = _Journal(root)
    try:
        (j.rewrite if current else j.create)(files[0], body)
        j.create(files[1], s.account_stratum_toml(sid))
        return files
    except BaseException:
        j.undo()
        raise


def _field_dict(f):
    d = {"name": f.name, "type": f.type}
    for k in ("length", "max_length", "values", "model"):
        if getattr(f, k):
            d[k] = getattr(f, k)
    if f.min is not None:
        d["min"], d["max"] = f.min, f.max
    for o in ("required", "unique", "secret", "readonly", "index", "public"):
        if getattr(f, o):
            d[o] = True
    return d


def model(root, name, specs, now=None):
    """Writes contract/models/<name>.toml and its first stratum. Nothing is
    written if the model is refused."""
    import datetime
    from .i18n import t
    from .model import ModelSet, parse
    now = now or datetime.datetime.now(datetime.timezone.utc)
    body = model_toml(name, [parse_field(s) for s in specs])
    m = parse(body)
    s = ModelSet.load(root)
    if name in s:
        raise CutError(t("model %s exists already") % name)
    s[name] = m
    s.check()
    sid = now.astimezone(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S") + "_create_" + m.table
    files = ["contract/models/%s.toml" % name, "data/strata/%s/strata.toml" % sid]
    j = _Journal(root)
    try:
        j.create(files[0], body)
        j.create(files[1], s.stratum_toml(name, sid))
        from . import typed
        if typed.is_python_project(root):
            rel = "app/models/%s.py" % name
            j.create(rel, typed.source(s, name, typed.digest(root, name)))
            files.append(rel)
        return files
    except BaseException:
        j.undo()
        raise
