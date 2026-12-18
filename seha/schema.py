"""The SEHA JSON Schema dialect: a closed subset of draft 2020-12, with the
same rules and error codes as the Go and PHP cores."""

import datetime
import math
import re
import unicodedata

from . import strictjson

ALLOWED = {
    "$schema", "$id", "title", "description", "type", "enum", "format",
    "properties", "required", "additionalProperties", "items", "minItems", "maxItems",
    "minLength", "maxLength", "pattern", "minimum", "maximum", "x-seha-secret",
}
TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}
BOUNDED_FORMATS = {"uuid": 36, "date-time": 35, "date": 10, "email": 254}
FORMATS = {"uuid", "date-time", "date", "email", "uri"}
MAX_SAFE_INT = 9007199254740991
MAX_ERRORS = 50

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_UUID = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_DATETIME = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})\Z")
_DATE = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})\Z")
_EMAIL = re.compile(r"\A[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z")
_URI = re.compile(r"\Ahttps?://[^\s/?#@]+(?:[/?#]\S*)?\Z")


class SchemaError(ValueError):
    pass


def _nonneg_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


class Schema:
    __slots__ = ("types", "enum", "format", "properties", "required", "items",
                 "min_items", "max_items", "min_length", "max_length", "pattern",
                 "minimum", "maximum", "raw")

    @classmethod
    def from_file(cls, path):
        with open(path, "rb") as f:
            raw = f.read(1 << 20)
        try:
            doc = strictjson.decode(raw)
        except strictjson.Rejected as e:
            raise SchemaError("invalid schema %s: %s" % (path, e))
        return cls.compile(doc)

    @classmethod
    def compile(cls, doc, at=""):
        if not isinstance(doc, dict):
            raise SchemaError("schema%s: object expected" % at)
        for k in doc:
            if k not in ALLOWED:
                raise SchemaError("schema%s: unknown keyword %s" % (at, k))
        s = cls()
        s.raw = doc
        t = doc.get("type")
        s.types = [t] if isinstance(t, str) else (list(t) if isinstance(t, list) else [])
        if not s.types or any(x not in TYPES for x in s.types):
            raise SchemaError("schema%s: type is required" % at)
        s.enum = doc["enum"] if isinstance(doc.get("enum"), list) else None
        s.format = doc.get("format") if isinstance(doc.get("format"), str) else ""
        if s.format and s.format not in FORMATS:
            raise SchemaError("schema%s: unknown format %s" % (at, s.format))
        for key, attr in (("minItems", "min_items"), ("maxItems", "max_items"),
                          ("minLength", "min_length"), ("maxLength", "max_length")):
            v = doc.get(key)
            if v is not None and not _nonneg_int(v):
                raise SchemaError("schema%s: %s must be a non-negative integer" % (at, key))
            setattr(s, attr, v)
        s.minimum = doc.get("minimum")
        s.maximum = doc.get("maximum")
        s.pattern = None
        if "pattern" in doc:
            try:
                s.pattern = re.compile(doc["pattern"])
            except (re.error, TypeError):
                raise SchemaError("schema%s: invalid pattern" % at)
        s.properties = {}
        s.required = []
        s.items = None
        if "object" in s.types:
            if doc.get("additionalProperties", None) is not False:
                raise SchemaError("schema%s: objects require additionalProperties: false" % at)
            for name, sub in (doc.get("properties") or {}).items():
                s.properties[name] = cls.compile(sub, "%s/properties/%s" % (at, name))
            s.required = list(doc.get("required") or [])
        if ("string" in s.types and s.max_length is None and s.enum is None
                and s.format not in BOUNDED_FORMATS):
            raise SchemaError("schema%s: strings require maxLength" % at)
        if "array" in s.types:
            if "items" not in doc or s.max_items is None:
                raise SchemaError("schema%s: arrays require items and maxItems" % at)
            s.items = cls.compile(doc["items"], at + "/items")
        return s

    def validate(self, x):
        """Returns (normalized value, None) or (None, [{"path", "rule"}...])."""
        v = _Validator()
        out = v.check(self, x, "")
        if v.errors:
            return None, v.errors
        return out, None


def _type_of(x):
    if x is None:
        return "null"
    if isinstance(x, bool):
        return "boolean"
    if isinstance(x, int):
        return "integer"
    if isinstance(x, float):
        if math.isfinite(x) and x.is_integer() and abs(x) < 1e300:
            return "integer"
        return "number"
    if isinstance(x, str):
        return "string"
    if isinstance(x, dict):
        return "object"
    if isinstance(x, list):
        return "array"
    return "unknown"


def _escape(k):
    return k.replace("~", "~0").replace("/", "~1")


def _same(a, b):
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    return a == b


class _Validator:
    def __init__(self):
        self.errors = []

    def add(self, path, rule):
        if len(self.errors) < MAX_ERRORS:
            self.errors.append({"path": path, "rule": rule})

    def check(self, s, x, path):
        t = _type_of(x)
        if t not in s.types and not (t == "integer" and "number" in s.types):
            self.add(path, "type")
            return None
        if s.enum is not None and not any(_same(x, e) for e in s.enum):
            self.add(path, "enum")
            return None
        if t == "object":
            return self.object(s, x, path)
        if t == "array":
            return self.array(s, x, path)
        if t == "string":
            return self.string(s, x, path)
        if t in ("integer", "number"):
            return self.number(s, x, t, path)
        return x

    def object(self, s, m, path):
        out = {}
        for k in sorted(m):
            p = path + "/" + _escape(k)
            if k not in s.properties:
                self.add(p, "unknown_field")
                continue
            out[k] = self.check(s.properties[k], m[k], p)
        for r in s.required:
            if r not in m:
                self.add(path + "/" + _escape(r), "required")
        return out

    def array(self, s, a, path):
        if s.min_items is not None and len(a) < s.min_items:
            self.add(path, "minItems")
        if s.max_items is not None and len(a) > s.max_items:
            self.add(path, "maxItems")
            return None
        return [self.check(s.items, e, "%s/%d" % (path, i)) for i, e in enumerate(a)]

    def string(self, s, st, path):
        if _CONTROL.search(st):
            self.add(path, "control_char")
            return None
        try:
            st.encode("utf-8")
        except UnicodeEncodeError:
            self.add(path, "type")
            return None
        nfc = unicodedata.normalize("NFC", st)
        n = len(nfc)
        if s.min_length is not None and n < s.min_length:
            self.add(path, "minLength")
        mx = s.max_length if s.max_length is not None else BOUNDED_FORMATS.get(s.format)
        if mx is not None and n > mx:
            self.add(path, "maxLength")
            return None
        if s.pattern is not None and not s.pattern.search(nfc):
            self.add(path, "pattern")
        if s.format and not valid_format(s.format, nfc):
            self.add(path, "format")
        return nfc

    def number(self, s, x, t, path):
        if isinstance(x, float) and not math.isfinite(x):
            self.add(path, "type")
            return None
        if t == "integer" and abs(x) > MAX_SAFE_INT:
            self.add(path, "range")
            return None
        if s.minimum is not None and x < s.minimum:
            self.add(path, "minimum")
        if s.maximum is not None and x > s.maximum:
            self.add(path, "maximum")
        return x


def _valid_date(y, m, d):
    try:
        datetime.date(int(y), int(m), int(d))
        return True
    except ValueError:
        return False


def valid_format(f, s):
    if f == "uuid":
        return bool(_UUID.match(s))
    if f == "date-time":
        m = _DATETIME.match(s)
        return bool(m) and _valid_date(m.group(1), m.group(2), m.group(3)) \
            and int(m.group(4)) < 24 and int(m.group(5)) < 60 and int(m.group(6)) < 60
    if f == "date":
        m = _DATE.match(s)
        return bool(m) and _valid_date(m.group(1), m.group(2), m.group(3))
    if f == "email":
        at = s.rfind("@")
        return 0 < at <= 64 and "." in s[at + 1:] and not any(c in s for c in ' <>"') and bool(_EMAIL.match(s))
    if f == "uri":
        return bool(_URI.match(s))
    return False


_QUERY_NUMBER = re.compile(r"\A-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?\Z")
_SCALARS = {"string", "integer", "number", "boolean", "null"}


def has(s, t):
    return t in s.types


def only(s, t):
    return s.types == [t]


def is_scalar(s):
    return all(t in _SCALARS for t in s.types)


def check_query(s):
    """Fails unless every property is a scalar or an array of scalars, as query strings require."""
    if "object" not in s.types:
        raise SchemaError("query schema: object expected")
    for name, p in s.properties.items():
        ok = (p.items is not None and is_scalar(p.items)) if "array" in p.types else is_scalar(p)
        if not ok:
            raise SchemaError("query schema: %s: scalar or array of scalars expected" % name)


def _query_scalar(s, x):
    if s is None:
        return x
    if ("integer" in s.types or "number" in s.types) and _QUERY_NUMBER.match(x):
        try:
            return int(x)
        except ValueError:
            return float(x)
    if "boolean" in s.types and x in ("true", "false"):
        return x == "true"
    return x


def coerce_query(s, vals):
    """Converts query parameters (name -> raw values in request order) to typed
    values and validates them. Returns (value, field errors, repeated)."""
    if not vals and (s is None or not s.required):
        return {}, None, False
    names = sorted(vals)
    if s is None:
        return None, [{"path": "/" + _escape(k), "rule": "unknown_field"} for k in names], False
    raw = {}
    for k in names:
        vs = vals[k]
        p = s.properties.get(k)
        if p is None:
            raw[k] = vs[0]
        elif "array" in p.types:
            raw[k] = [_query_scalar(p.items, x) for x in vs]
        elif len(vs) > 1:
            return None, None, True
        else:
            raw[k] = _query_scalar(p, vs[0])
    out, errs = s.validate(raw)
    if errs is not None:
        return None, errs, False
    return out, None, False
