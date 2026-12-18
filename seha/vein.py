"""Relations ([[has]], ref fields) and named filters ([[seam]]) of the models."""
import json
import re

from .i18n import t as tr
from .schema import Schema

HAS_LIMIT = 20
HAS_MAX_LIMIT = 100
SEAM_OPS = ("eq", "ne", "lt", "le", "gt", "ge", "in", "null")
_PARAM = re.compile(r"\A\$([a-z][a-z0-9_]{0,30})\Z")


def _q(s):
    return json.dumps(s, ensure_ascii=False)


def _f(fmt, *args):
    """tr(fmt) with %q quoted and %w/%s filled in order."""
    out, i = [], 0
    parts = re.split(r"(%[qsdw])", tr(fmt))
    for p in parts:
        if p in ("%q", "%s", "%d", "%w"):
            v = args[i]
            i += 1
            out.append(_q(v) if p == "%q" else str(v))
        else:
            out.append(p)
    return "".join(out)


class Has:
    def __init__(self, d):
        self.name = str(d.get("name", ""))
        self.model = str(d.get("model", ""))
        self.by = str(d.get("by", ""))
        self.order = d.get("order", "") or "id"
        self.limit = d.get("limit", 0) or HAS_LIMIT


class Seam:
    def __init__(self, d):
        self.name = str(d.get("name", ""))
        w = d.get("where", [])
        self.where = w if isinstance(w, list) else []


class Cond:
    def __init__(self, field, op, value=None, param=""):
        self.field, self.op, self.value, self.param = field, op, value, param


def belongs(m):
    """Relation name (the ref field without "_id") -> ref field."""
    out = {}
    for f in m.fields:
        if f.type == "ref" and not f.secret and f.name.endswith("_id") and len(f.name) > 3:
            out[f.name[:-3]] = f
    return dict(sorted(out.items()))


def has_named(m, name):
    for h in m.has:
        if h.name == name:
            return h
    return None


def seam_named(m, name):
    for s in m.seams:
        if s.name == name:
            return s
    return None


def column(m, name):
    """(field or None for id and timestamps, whether name is an output column)."""
    if name == "id" or (m.timestamps and name in ("created_at", "updated_at")):
        return None, True
    f = m.field(name)
    return f, f is not None and not f.secret


def check_vein(models, m, name_re, reserved):
    from .model import ModelError
    errs = []

    def bad(msg):
        errs.append(_f("model %s: %w", m.name, msg))

    names = set(belongs(m))
    for h in m.has:
        if not name_re.match(h.name) or h.name in reserved or m.field(h.name) is not None or h.name in names:
            bad(_f("has %s: invalid name, or already a field or relation", h.name))
            continue
        if h.model not in models:
            bad(_f("has %s: unknown model %q", h.name, h.model))
            continue
        names.add(h.name)
        child = models[h.model]
        f = child.field(h.by)
        if f is None or f.type != "ref" or f.model != m.name or f.secret:
            bad(_f("has %s: by %q must be a ref field of %s that points to %s", h.name, h.by, h.model, m.name))
        if h.order != "id" and h.order not in child.order:
            bad(_f("has %s: order %q is not in the order list of %s", h.name, h.order, h.model))
        if not isinstance(h.limit, int) or isinstance(h.limit, bool) or not 1 <= h.limit <= HAS_MAX_LIMIT:
            bad(_f("has %s: limit must lie between 1 and 100", h.name))
        if child.unit != m.unit:
            bad(_f("has %s: %s is served by another unit", h.name, h.model))
    seen = set()
    for s in m.seams:
        if not name_re.match(s.name) or s.name in seen:
            bad(_f("seam %s: invalid or repeated name", s.name))
            continue
        seen.add(s.name)
        try:
            seam_conds(models, m, s)
        except ModelError as e:
            bad(_f("seam %s: %w", s.name, e))
    return errs


def seam_conds(models, m, s):
    """Checks a seam; its conditions in declared order."""
    from .model import ModelError
    if not s.where:
        raise ModelError(tr("where must not be empty"))
    params, out = {}, []
    for w in s.where:
        name = w.get("field") if isinstance(w, dict) and isinstance(w.get("field"), str) else ""
        f, ok = column(m, name)
        if not ok:
            raise ModelError(_f("%q is not a declared, non-secret field", name))
        if len(w) != 2:
            raise ModelError(_f("field %s: exactly one operator expected", name))
        c = None
        for k, v in w.items():
            if k == "field":
                continue
            if k not in SEAM_OPS:
                raise ModelError(_f("field %s: unknown operator %q", name, k))
            c = Cond(name, k)
            if isinstance(v, str) and _PARAM.match(v):
                if k == "null":
                    raise ModelError(_f("field %s: null takes true or false", name))
                c.param = v[1:]
                sig = name + "/" + k if k == "in" else name
                if c.param in params and params[c.param] != sig:
                    raise ModelError(_f("parameter $%s is used with two types", c.param))
                params[c.param] = sig
                continue
            c.value = cond_value(models, m, f, name, k, v)
        out.append(c)
    return out


def cond_schema(models, m, f, name, op):
    if f is not None:
        one = models._field_schema(f, False)
    elif name == "id":
        one = models._key_schema(m.name)
    else:
        one = {"type": "string", "format": "date-time"}
    if op == "null":
        return {"type": "boolean"}
    if op == "in":
        return {"type": "array", "minItems": 1, "maxItems": 100, "items": one}
    return one


def cond_value(models, m, f, name, op, v):
    """A literal or argument checked against the field, in JSON form."""
    from .model import ModelError
    s = Schema.compile(json.loads(json.dumps(cond_schema(models, m, f, name, op))))
    try:
        x = json.loads(json.dumps(v))
    except (TypeError, ValueError):
        raise ModelError(_f("field %s: value does not match the type", name)) from None
    out, errs = s.validate(x)
    if errs:
        raise ModelError(_f("field %s: value does not match the type", name))
    return out


def seam_params(models, m, names):
    """The parameters of the given seams, sorted, with the condition that types each one."""
    from .model import ModelError
    out = {}
    for n in names:
        s = seam_named(m, n)
        if s is None:
            raise ModelError(_f("unknown seam %q", n))
        for c in seam_conds(models, m, s):
            if c.param:
                out[c.param] = c
    return dict(sorted(out.items()))


def account_view(models):
    """The account as a relation sees it: id and public fields, or None."""
    from .model import Model
    public = [f for f in models.account_fields if f.public]
    if not public:
        return None
    v = Model({"model": "account", "table": "accounts", "key": "uuid"})
    v.fields = public
    return v


def rel_schema(models, m, rel):
    from .model import ModelError, ModelSet
    f = belongs(m).get(rel)
    if f is not None and f.model == "account":
        view = account_view(models)
        if view is None:
            raise ModelError(_f("unknown relation %q", rel))
        s = ModelSet()
        s["account"] = view
        t = s.schema("account", "")
        del t["$id"]
        return t
    if f is not None and f.model in models and models[f.model].unit == m.unit:
        t = models.schema(f.model, "")
        del t["$id"]
        return t
    h = has_named(m, rel)
    if h is not None:
        item = models.schema(h.model, "")
        del item["$id"]
        return {"type": "array", "maxItems": h.limit, "items": item}
    raise ModelError(_f("unknown relation %q", rel))


def vein_schema(models, name, base, extra):
    """model:<m>+<rel>..., model:<m>.list+<rel>... and model:<m>.query+<seam>...."""
    from .model import ModelError, ref
    m = models[name]
    sid = ref(name, base) + "+" + "+".join(extra)
    if base == "":
        out = models.schema(name, "")
        for rel in extra:
            if rel in out["properties"]:
                raise ModelError(_f("unknown relation %q", rel))
            out["properties"][rel] = rel_schema(models, m, rel)
        out["$id"] = sid
        return out
    if base == "list":
        item = vein_schema(models, name, "", extra)
        del item["$id"]
        return models._object(sid, {"items": {"type": "array", "maxItems": 100, "items": item}}, ["items"])
    if base == "query":
        out = models.schema(name, "query")
        params = seam_params(models, m, extra)
        for p, c in params.items():
            if c.op == "in":
                raise ModelError(_f("seam parameter $%s: a list cannot come from the query", p))
            if p in out["properties"]:
                raise ModelError(_f("seam parameter $%s: already a query parameter", p))
            f, _ = column(m, c.field)
            out["properties"][p] = cond_schema(models, m, f, c.field, c.op)
        out["required"] = list(out["required"]) + list(params)
        out["$id"] = sid
        return out
    raise ModelError(_f("unknown derived schema %q", sid))
