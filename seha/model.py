"""Models of contract/models/*.toml: strict reading, derived JSON Schemas and first stratum."""

import json
import os
import re

from . import toml, vein
from .i18n import t as tr

_NAME = re.compile(r"\A[a-z][a-z0-9_]{0,62}\Z")
_RESERVED = {"id", "created_at", "updated_at"}
_TYPES = {"string", "text", "int", "bool", "timestamp", "enum", "ref"}
_ON_DELETE = {"restrict", "cascade", "set_null"}
_MODEL_KEYS = {"model", "table", "key", "timestamps", "order", "filter", "unit", "verified_by", "field", "has", "seam"}
_FIELD_KEYS = {"name", "type", "length", "min_length", "max_length", "pattern", "min", "max", "values",
               "model", "on_delete", "required", "unique", "default", "secret", "readonly", "index", "public"}
TEXT_MAX = 65535
KINDS = ["", "create", "update", "list", "deleted", "query", "delete"]
_QUERY_NAMES = {"cursor", "limit", "order", "desc"}


class ModelError(ValueError):
    pass


def _bool(v):
    return v is True


class Field:
    def __init__(self, d):
        self.name = d.get("name", "")
        self.type = d.get("type", "")
        self.length = d.get("length", 0)
        self.min_length = d.get("min_length", 0)
        self.max_length = d.get("max_length", 0)
        self.pattern = d.get("pattern", "")
        self.min = d.get("min")
        self.max = d.get("max")
        self.values = d.get("values", [])
        self.model = d.get("model", "")
        self.on_delete = d.get("on_delete", "")
        self.required = _bool(d.get("required", False))
        self.unique = _bool(d.get("unique", False))
        self.default = d.get("default")
        self.secret = _bool(d.get("secret", False))
        self.readonly = _bool(d.get("readonly", False))
        self.index = _bool(d.get("index", False))
        self.public = _bool(d.get("public", False))

    def validate(self):
        if not isinstance(self.name, str) or not _NAME.match(self.name) or self.name in _RESERVED \
                or self.name.startswith("seha_"):
            raise ModelError(tr("invalid or reserved name"))
        if self.type not in _TYPES:
            raise ModelError(tr("unknown type %q").replace("%q", json.dumps(self.type)))
        errs = []
        for ok, key in [(self.length == 0 or self.type == "string", "length"),
                        (self.min_length == 0 or self.type == "string", "min_length"),
                        (self.pattern == "" or self.type == "string", "pattern"),
                        (self.max_length == 0 or self.type == "text", "max_length"),
                        ((self.min is None and self.max is None) or self.type == "int", "min/max"),
                        (len(self.values) == 0 or self.type == "enum", "values"),
                        ((self.model == "" and self.on_delete == "") or self.type == "ref", "model/on_delete")]:
            if not ok:
                errs.append(tr("%s is not accepted for type %s") % (key, self.type))
        if errs:
            raise ModelError("\n".join(errs))
        if self.type == "string":
            if not isinstance(self.length, int) or not 1 <= self.length <= 10485760:
                raise ModelError(tr("length is required (1 to 10485760)"))
            if not isinstance(self.min_length, int) or not 0 <= self.min_length <= self.length:
                raise ModelError(tr("min_length must lie between 0 and length"))
            if self.pattern:
                try:
                    re.compile(self.pattern)
                except re.error as e:
                    raise ModelError(tr("invalid pattern: %v").replace("%v", str(e)))
        elif self.type == "text":
            if self.max_length == 0:
                self.max_length = TEXT_MAX
            if not isinstance(self.max_length, int) or not 1 <= self.max_length <= 10485760:
                raise ModelError(tr("max_length must lie between 1 and 10485760"))
        elif self.type == "int":
            if not isinstance(self.min, int) or not isinstance(self.max, int) or self.min > self.max:
                raise ModelError(tr("min and max are required, min <= max"))
        elif self.type == "enum":
            if not self.values:
                raise ModelError(tr("values must not be empty"))
            seen = set()
            for v in self.values:
                if not isinstance(v, str) or not 1 <= len(v.encode()) <= 64 or v in seen:
                    raise ModelError(tr("invalid or repeated value %q").replace("%q", json.dumps(v)))
                seen.add(v)
        elif self.type == "ref":
            if not isinstance(self.model, str) or not _NAME.match(self.model):
                raise ModelError(tr("ref needs a model"))
            if self.on_delete == "":
                self.on_delete = "restrict"
            if self.on_delete not in _ON_DELETE:
                raise ModelError(tr("on_delete %q: restrict, cascade or set_null expected")
                                 .replace("%q", json.dumps(self.on_delete)))
            if self.on_delete == "set_null" and self.required:
                raise ModelError(tr('on_delete = "set_null" needs a field that is not required'))
        if self.default is not None and not self._default_ok():
            raise ModelError(tr("default does not match the type"))
        if self.secret and self.unique:
            raise ModelError(tr("a secret field cannot be unique"))

    def _default_ok(self):
        v = self.default
        if isinstance(v, bool):
            return self.type == "bool"
        if isinstance(v, int):
            return self.type == "int" and self.min <= v <= self.max
        if isinstance(v, str):
            if self.type == "string":
                return len(v) <= self.length
            if self.type == "text":
                return len(v) <= self.max_length
            if self.type == "enum":
                return v in self.values
            if self.type == "timestamp":
                return v == "now"
        return False


class Model:
    def __init__(self, d):
        self.name = d.get("model", "")
        self.table = d.get("table", "") or "%ss" % self.name
        self.key = d.get("key", "") or "uuid"
        self.timestamps = _bool(d.get("timestamps", False))
        self.order = d.get("order", [])
        self.filter = d.get("filter", [])
        self.unit = d.get("unit", "")
        self.verified_by = d.get("verified_by", "")
        self.fields = [Field(f) for f in d.get("field", [])]
        self.has = [vein.Has(h) for h in d.get("has", []) if isinstance(h, dict)]
        self.seams = [vein.Seam(x) for x in d.get("seam", []) if isinstance(x, dict)]

    def field(self, name):
        for f in self.fields:
            if f.name == name:
                return f
        return None

    def validate(self):
        errs = []
        if not isinstance(self.name, str) or not _NAME.match(self.name) or self.name.startswith("seha_"):
            errs.append(tr("invalid model name %q").replace("%q", json.dumps(self.name)))
        if not isinstance(self.table, str) or not _NAME.match(self.table) or self.table.startswith("seha_"):
            errs.append(tr("invalid table name %q").replace("%q", json.dumps(self.table)))
        if self.key not in ("uuid", "serial"):
            errs.append(tr("key %q: uuid or serial expected").replace("%q", json.dumps(self.key)))
        if self.verified_by not in ("", "sql"):
            errs.append(tr('verified_by %q: only "sql" is accepted').replace("%q", json.dumps(self.verified_by)))
        if self.unit and not _NAME.match(self.unit):
            errs.append(tr("invalid unit %q").replace("%q", json.dumps(self.unit)))
        if not self.fields:
            errs.append(tr("at least one [[field]] is required"))
        seen = set()
        for f in self.fields:
            try:
                f.validate()
            except ModelError as e:
                errs.append(tr("field %s: %w").replace("%w", "%s") % (f.name, e))
            if f.public:
                errs.append(tr("field %s: public is accepted only in contract/account.toml") % f.name)
            if f.name in seen:
                errs.append(tr("field %s: declared twice") % f.name)
            seen.add(f.name)
        for kind, names in (("order", self.order), ("filter", self.filter)):
            for n in names:
                f = self.field(n)
                ok = (f is not None and not f.secret) or n == "id" or \
                    (self.timestamps and n in ("created_at", "updated_at"))
                if not ok:
                    errs.append(tr("%s: %q is not a declared, non-secret field").replace("%q", json.dumps(n)) % kind)
        for n in self.filter:
            if n in _QUERY_NAMES:
                errs.append(tr("filter: %q is a reserved query parameter").replace("%q", json.dumps(n)))
        for n in self.order:
            f = self.field(n)
            if f is not None and not f.required and f.default is None:
                errs.append(tr("order: %q can be null").replace("%q", json.dumps(n)))
        if errs:
            raise ModelError("\n".join(errs))


def parse(src):
    """Decodes and checks one model on its own."""
    try:
        d = toml.loads(src)
    except toml.TomlError as e:
        raise ModelError(str(e)) from None
    unknown = sorted(set(d) - _MODEL_KEYS)
    for f in d.get("field", []) if isinstance(d.get("field"), list) else []:
        if not isinstance(f, dict):
            raise ModelError(tr("at least one [[field]] is required"))
        unknown += ["field." + k for k in sorted(set(f) - _FIELD_KEYS)]
    for table, allowed in (("has", {"name", "model", "by", "order", "limit"}), ("seam", {"name", "where"})):
        lst = d.get(table, [])
        if not isinstance(lst, list):
            unknown.append(table)
            continue
        for x in lst:
            unknown += [table + "." + k for k in (sorted(set(x) - allowed) if isinstance(x, dict) else [""])]
    if unknown:
        raise ModelError(tr("unknown keys: %s") % ", ".join(unknown))
    m = Model(d)
    m.validate()
    return m


class ModelSet(dict):
    account_fields = []

    @classmethod
    def load(cls, root):
        d = os.path.join(root, "contract", "models")
        s = cls()
        s.account_fields = load_account(root)
        if not os.path.isdir(d):
            return s
        errs = []
        for name in sorted(os.listdir(d)):
            if name.startswith("."):
                continue
            p = os.path.join(d, name)
            if not name.endswith(".toml") or os.path.islink(p) or not os.path.isfile(p):
                errs.append(tr("model %s: only <model>.toml files are accepted") % name)
                continue
            with open(p, encoding="utf-8") as fh:
                src = fh.read()
            try:
                m = parse(src)
                if m.name + ".toml" != name:
                    raise ModelError(tr("the file must be named %s.toml") % m.name)
            except ModelError as e:
                errs.append(tr("model %s: %w").replace("%w", "%s") % (name[:-5], e))
                continue
            s[m.name] = m
        if errs:
            raise ModelError("\n".join(errs))
        s.check()
        return s

    def check(self):
        for name in sorted(self):
            for f in self[name].fields:
                if f.type == "ref" and f.model != "account" and f.model not in self:
                    raise ModelError(tr("model %s: field %s: unknown model %q").replace("%q", json.dumps(f.model))
                                     % (name, f.name))
        state = {}

        def visit(n):
            if state.get(n) == 1:
                return True
            if state.get(n) == 2 or n not in self:
                return False
            state[n] = 1
            for f in self[n].fields:
                if f.type == "ref" and f.on_delete == "cascade" and visit(f.model):
                    return True
            state[n] = 2
            return False

        for n in sorted(self):
            if visit(n):
                raise ModelError(tr('model %s: cycle of on_delete = "cascade" references') % n)
        errs = []
        for n in sorted(self):
            errs += vein.check_vein(self, self[n], _NAME, _RESERVED)
        if errs:
            raise ModelError("\n".join(errs))

    def _key_schema(self, target):
        m = self.get(target)
        if m is not None and m.key == "serial":
            return {"type": "integer", "minimum": 1}
        return {"type": "string", "format": "uuid"}

    def _field_schema(self, f, is_input):
        if f.type == "string":
            out = {"type": "string", "maxLength": f.length}
            if f.min_length > 0:
                out["minLength"] = f.min_length
            if f.pattern:
                out["pattern"] = f.pattern
        elif f.type == "text":
            out = {"type": "string", "maxLength": f.max_length}
        elif f.type == "int":
            out = {"type": "integer", "minimum": f.min, "maximum": f.max}
        elif f.type == "bool":
            out = {"type": "boolean"}
        elif f.type == "timestamp":
            out = {"type": "string", "format": "date-time"}
        elif f.type == "enum":
            out = {"type": "string", "enum": list(f.values)}
        else:
            out = self._key_schema(f.model)
        if is_input and f.secret:
            out["x-seha-secret"] = True
        return out

    @staticmethod
    def _object(sid, props, required):
        return {"$id": sid, "type": "object", "additionalProperties": False,
                "properties": props, "required": sorted(required)}

    def schema(self, name, kind):
        m = self.get(name)
        if m is None:
            raise ModelError(tr("unknown model %q").replace("%q", json.dumps(name)))
        if "+" in kind:
            base, _, rest = kind.partition("+")
            return vein.vein_schema(self, name, base, rest.split("+"))
        sid = ref(name, kind)
        if kind == "":
            props, required = {"id": self._key_schema(name)}, ["id"]
            if m.timestamps:
                for t in ("created_at", "updated_at"):
                    props[t] = {"type": "string", "format": "date-time"}
                    required.append(t)
            for f in m.fields:
                if f.secret:
                    continue
                props[f.name] = self._field_schema(f, False)
                if f.required or f.default is not None:
                    required.append(f.name)
            return self._object(sid, props, required)
        if kind in ("create", "update"):
            props, required = {}, []
            for f in m.fields:
                if f.readonly:
                    continue
                props[f.name] = self._field_schema(f, True)
                if kind == "create" and f.required and f.default is None:
                    required.append(f.name)
            return self._object(sid, props, required)
        if kind == "list":
            item = self.schema(name, "")
            del item["$id"]
            return self._object(sid, {"items": {"type": "array", "maxItems": 100, "items": item}}, ["items"])
        if kind == "deleted":
            return self._object(sid, {"id": self._key_schema(name)}, ["id"])
        if kind == "delete":
            return self._object(sid, {}, [])
        if kind == "query":
            props = {"cursor": {"type": "string", "maxLength": 2048},
                     "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                     "order": {"type": "string", "enum": ["id"] + [o for o in m.order if o != "id"]},
                     "desc": {"type": "boolean"}}
            for n in m.filter:
                if n == "id":
                    props[n] = self._key_schema(name)
                elif n in ("created_at", "updated_at"):
                    props[n] = {"type": "string", "format": "date-time"}
                else:
                    props[n] = self._field_schema(m.field(n), False)
            return self._object(sid, props, [])
        raise ModelError(tr("unknown derived schema %q").replace("%q", json.dumps(sid)))

    def columns(self, name):
        m = self[name]
        cols = [{"name": "id", "type": "bigint" if m.key == "serial" else "uuid", "primary": True}]
        for f in m.fields:
            c = {"name": f.name, "unique": f.unique, "nullable": not f.required and f.default is None,
                 "default": f.default, "secret": f.secret}
            if f.type == "string":
                c.update(type="string", length=f.length)
            elif f.type == "enum":
                c.update(type="string", length=64)
            elif f.type == "ref":
                t = self.get(f.model)
                c.update(type="bigint" if t is not None and t.key == "serial" else "uuid",
                         ref=(t.table if t is not None else f.model + "s"), on_delete=f.on_delete)
            else:
                c["type"] = {"text": "text", "int": "bigint", "bool": "boolean", "timestamp": "timestamp"}[f.type]
            cols.append(c)
        if m.timestamps:
            cols += [{"name": "created_at", "type": "timestamp", "default": "now"},
                     {"name": "updated_at", "type": "timestamp", "default": "now"}]
        return cols

    def disagreements(self, strata):
        """Replays the declarative operations of the strata (dicts with "ops" and
        "files") and compares each table with its model, models in name order:
        dicts {"model", "column", "kind"}, kind sql, no_table, missing, differs or extra."""
        tables, by_sql, sql_only = {}, {}, False
        for st in strata:
            override = bool(st.get("files"))
            if override and not st.get("ops"):
                sql_only = True
            for op in st.get("ops", []):
                if op.get("create_table"):
                    t = op["create_table"]
                    tables[t] = {c.get("name"): c for c in op.get("columns", [])}
                    by_sql[t] = by_sql.get(t, False) or override
                elif op.get("drop_table"):
                    tables.pop(op["drop_table"], None)
                elif op.get("add_column") and op.get("column"):
                    t = op["add_column"]
                    if t in tables:
                        tables[t][op["column"].get("name")] = op["column"]
                    by_sql[t] = by_sql.get(t, False) or override
                elif op.get("drop_column") and op.get("column"):
                    t = op["drop_column"]
                    tables.get(t, {}).pop(op["column"].get("name"), None)
                    by_sql[t] = by_sql.get(t, False) or override
        out = []
        for name in sorted(self):
            m = self[name]
            if m.verified_by == "sql":
                continue
            if sql_only or by_sql.get(m.table):
                out.append({"model": name, "kind": "sql", "table": m.table})
                continue
            t = tables.get(m.table)
            if t is None:
                out.append({"model": name, "kind": "no_table", "table": m.table})
                continue
            seen = set()
            for want in self.columns(name):
                seen.add(want["name"])
                d = _column_disagrees(name, want, t)
                if d:
                    out.append(d)
            for c in sorted(set(t) - seen):
                out.append({"model": name, "column": c, "kind": "extra"})
        if self.account_fields:
            t = tables.get("accounts")
            if sql_only or by_sql.get("accounts"):
                out.append({"model": "account", "kind": "sql", "table": "accounts"})
            elif t is None:
                out.append({"model": "account", "kind": "no_table", "table": "accounts"})
            else:
                view = ModelSet()
                acc = Model({"model": "account", "table": "accounts", "key": "uuid"})
                acc.fields = list(self.account_fields)
                view["account"] = acc
                for want in view.columns("account")[1:]:
                    d = _column_disagrees("account", want, t)
                    if d:
                        out.append(d)
        return out

    def check_strata(self, strata):
        """The disagreements as messages for the person who runs the check."""
        msgs = []
        for d in self.disagreements(strata):
            k = d["kind"]
            if k == "sql":
                msgs.append(tr('model %s: table %s is changed by SQL strata; declare verified_by = "sql" to skip the check') % (d["model"], d["table"]))
            elif k == "no_table":
                msgs.append(tr("model %s: no stratum creates table %s") % (d["model"], d["table"]))
            elif k == "missing":
                msgs.append(tr("model %s: column %s is missing from the strata") % (d["model"], d["column"]))
            elif k == "differs":
                msgs.append(tr("model %s: column %s differs from the strata") % (d["model"], d["column"]))
            else:
                msgs.append(tr("model %s: column %s of the strata is not in the model") % (d["model"], d["column"]))
        return msgs

    def account_stratum_toml(self, sid):
        out = ["# Generated by lode cut account from contract/account.toml.\n",
               "id          = %s\ndescription = %s\nreversible  = true\n" % (_q(sid), _q("Account columns"))]
        for c in self.columns("account"):
            if c["name"] == "id":
                continue
            parts = ["name = " + _q(c["name"]), "type = " + _q(c["type"])]
            if c.get("length"):
                parts.append("length = %d" % c["length"])
            if c.get("nullable"):
                parts.append("nullable = true")
            if c.get("secret"):
                parts.append("secret = true")
            if c.get("default") is not None:
                parts.append("default = " + _toml_value(c["default"]))
            out.append("\n[[op]]\nadd_column = %s\ncolumn = { %s }\n" % (_q("accounts"), ", ".join(parts)))
        return "".join(out)

    def stratum_toml(self, name, sid):
        m = self[name]
        out = ["# Generated by lode cut model from contract/models/%s.toml.\n" % name,
               "id          = %s\ndescription = %s\nreversible  = true\n\n" % (_q(sid), _q("Table " + m.table)),
               "[[op]]\ncreate_table = %s\ncolumns = [\n" % _q(m.table)]
        for c in self.columns(name):
            parts = ["name = " + _q(c["name"]), "type = " + _q(c["type"])]
            if c.get("length"):
                parts.append("length = %d" % c["length"])
            if c.get("primary"):
                parts.append("primary = true")
            if c.get("unique"):
                parts.append("unique = true")
            if c.get("nullable"):
                parts.append("nullable = true")
            if c.get("secret"):
                parts.append("secret = true")
            if c.get("default") is not None:
                parts.append("default = " + _toml_value(c["default"]))
            if c.get("ref"):
                parts += ["references = " + _q(c["ref"] + ".id"), "on_delete = " + _q(c["on_delete"])]
            out.append("  { %s },\n" % ", ".join(parts))
        out.append("]\n")
        for f in m.fields:
            if (f.index or f.type == "ref") and not f.unique:
                out.append("\n[[op]]\ncreate_index = %s\ntable = %s\nkeys = [%s]\n"
                           % (_q(m.table + "_" + f.name + "_idx"), _q(m.table), _q(f.name)))
        return "".join(out)


def _q(s):
    """A string quoted as Go's %q writes it for the ASCII names used here."""
    return json.dumps(s, ensure_ascii=False)


def _toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, str):
        return _q(v)
    return str(v)


def _column_disagrees(model, want, t):
    got = t.get(want["name"])
    if got is None:
        return {"model": model, "column": want["name"], "kind": "missing"}
    ref = want["ref"] + ".id" if want.get("ref") else ""
    primary = bool(got.get("primary"))
    if (got.get("type") != want["type"] or (got.get("length") or 0) != (want.get("length") or 0)
            or primary != bool(want.get("primary")) or bool(got.get("unique")) != bool(want.get("unique"))
            or (bool(got.get("nullable")) and not primary) != bool(want.get("nullable"))
            or (got.get("references") or "") != ref
            or (ref and (got.get("on_delete") or "restrict") != (want.get("on_delete") or "restrict"))):
        return {"model": model, "column": want["name"], "kind": "differs"}
    return None


def ref(model, kind):
    return "model:" + model if kind == "" else "model:%s.%s" % (model, kind)


def parse_ref(r):
    """Splits "model:post.create" into ("post", "create"), or returns None."""
    if not isinstance(r, str) or not r.startswith("model:"):
        return None
    main, plus, extra = r[len("model:"):].partition("+")
    model, _, kind = main.partition(".")
    if plus:
        if kind not in ("", "list", "query"):
            return None
        prev = ""
        for x in extra.split("+"):
            if not _NAME.match(x) or x <= prev:
                return None
            prev = x
    if kind in KINDS and _NAME.match(model):
        return model, kind + ("+" + extra if plus else "")
    return None


_ACCOUNT_RESERVED = {"id", "email", "password_hash", "scopes", "disabled"}


def load_account(root):
    """The fields contract/account.toml adds to accounts."""
    p = os.path.join(root, "contract", "account.toml")
    if not os.path.isfile(p):
        return []
    with open(p, encoding="utf-8") as fh:
        src = fh.read()
    try:
        return parse_account(src)
    except ModelError as e:
        raise ModelError(tr("contract/account.toml: %w").replace("%w", "%s") % e) from None


def parse_account(src):
    try:
        d = toml.loads(src)
    except toml.TomlError as e:
        raise ModelError(str(e)) from None
    unknown = sorted(set(d) - {"field"})
    for f in d.get("field", []) if isinstance(d.get("field"), list) else []:
        unknown += ["field." + k for k in sorted(set(f) - _FIELD_KEYS)] if isinstance(f, dict) else []
    if unknown:
        raise ModelError(tr("unknown keys: %s") % ", ".join(sorted(unknown)))
    errs, seen, fields = [], set(), []
    for raw in d.get("field", []):
        f = Field(raw)
        fields.append(f)
        if f.name in _ACCOUNT_RESERVED:
            errs.append(tr("field %s: reserved by the account") % f.name)
        elif f.type == "ref":
            errs.append(tr("field %s: an account field cannot be a ref") % f.name)
        elif f.public and (f.secret or f.unique):
            errs.append(tr("field %s: a public field cannot be secret or unique") % f.name)
        elif f.required and f.default is None:
            errs.append(tr("field %s: a required account field needs a default") % f.name)
        elif f.name in seen:
            errs.append(tr("field %s: declared twice") % f.name)
        else:
            seen.add(f.name)
            try:
                f.validate()
            except ModelError as e:
                errs.append(tr("field %s: %w").replace("%w", "%s") % (f.name, e))
    if errs:
        raise ModelError("\n".join(errs))
    return fields


def canonical(v):
    """Compact JSON as Go's encoder writes it without HTML escaping: sorted keys, no spaces."""
    s = json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return s.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
