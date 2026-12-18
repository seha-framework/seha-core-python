"""contract/emitted/openapi.json and client.d.ts, byte for byte the files the
Go core writes for the same contract."""

import json
import os
import re

from .contract import PARAM_FORMATS
from .model import parse_ref

STATUS_TEXT = {
    200: "OK", 201: "Created", 202: "Accepted", 400: "Bad Request", 401: "Unauthorized",
    403: "Forbidden", 404: "Not Found", 409: "Conflict", 413: "Content Too Large",
    415: "Unsupported Media Type", 422: "Unprocessable Content", 429: "Too Many Requests",
    500: "Internal Server Error", 503: "Service Unavailable",
}
_PARAM_MAX = {"uuid": 36, "int": 16, "slug": 128}
_TS_IDENT = re.compile(r"\A[A-Za-z_$][A-Za-z0-9_$]*\Z")


class EmitError(RuntimeError):
    pass


def _number(s):
    f = float(s)
    return int(f) if f.is_integer() and abs(f) < 1e21 else f


def schema_name(file):
    if file.startswith("model:"):
        return "model." + file[len("model:"):]
    b = os.path.basename(file)
    return b[:-5] if b.endswith(".json") else b


def _ref(file):
    return {"$ref": "#/components/schemas/" + schema_name(file)}


def _clean(raw):
    return {k: v for k, v in raw.items() if k not in ("$schema", "$id")}


def canonical(v):
    """JSON as Go's encoder writes it: sorted keys, two-space indent, no HTML escaping, trailing newline."""
    s = json.dumps(v, indent=2, sort_keys=True, ensure_ascii=False, separators=(",", ": "))
    return s.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029") + "\n"


def _error_statuses(r):
    s = [400]
    if r.access != "public":
        s.append(401)
    if r.access == "scope" or r.input is not None:
        s.append(403)
    if r.params:
        s.append(404)
    if r.input is not None:
        s += [413, 415]
    if r.idempotent:
        s.append(409)
    return sorted(s + [422, 429, 500, 503])


def _param_schema(fmt):
    if fmt == "uuid":
        return {"type": "string", "format": "uuid", "maxLength": 36}
    return {"type": "string", "pattern": PARAM_FORMATS[fmt].pattern.replace("\\A", "^").replace("\\Z", "$"),
            "maxLength": _PARAM_MAX[fmt]}


class Emit:
    def __init__(self, root, contract):
        self.root, self.contract = root, contract
        self._raw = {}

    def raw(self, file):
        derived = parse_ref(file)
        if derived is not None and file not in self._raw:
            self._raw[file] = self.contract.models.schema(*derived)
        if file not in self._raw:
            with open(os.path.join(self.root, "contract", file), encoding="utf-8") as f:
                v = json.load(f, parse_float=_number)
            if not isinstance(v, dict):
                raise EmitError("%s: object expected" % file)
            self._raw[file] = v
        return self._raw[file]

    def openapi(self, title, version):
        schemas = {}

        def add(file):
            name = schema_name(file)
            v = _clean(self.raw(file))
            if name in schemas and canonical(schemas[name]) != canonical(v):
                raise EmitError('two schemas share the component name "%s"' % name)
            schemas[name] = v

        paths = {}
        for r in self.contract.routes.values():
            if r.is_page():
                continue
            op = {"operationId": r.id, "x-seha-access": r.access, "tags": [r.id.split(".", 1)[0]]}
            if r.access == "public":
                op["security"] = []
                op["x-seha-public-reason"] = r.public_reason
            elif r.access == "session":
                op["security"] = [{"bearer": []}]
            else:
                op["security"] = [{"bearer": list(r.scopes)}]
            if r.rate is not None:
                op["x-seha-rate"] = str(r.rate)
            if r.unit:
                op["x-seha-unit"] = r.unit
            params = [{"name": name, "in": "path", "required": True, "schema": _param_schema(r.params[name])}
                      for _, name in r.segs if name]
            if r.query_file is not None:
                add(r.query_file)
                q = self.raw(r.query_file)
                req = set(q.get("required") or [])
                for k, p in sorted((q.get("properties") or {}).items()):
                    params.append({"name": k, "in": "query", "required": k in req, "schema": _clean(p)})
            if r.idempotent:
                params.append({"name": "Idempotency-Key", "in": "header", "required": True,
                               "schema": {"type": "string", "minLength": 16, "maxLength": 128}})
            if params:
                op["parameters"] = params
            if r.input_file is not None:
                add(r.input_file)
                op["requestBody"] = {"required": True,
                                     "content": {"application/json": {"schema": _ref(r.input_file)}}}
            add(r.output_file)
            responses = {str(r.status): {
                "description": STATUS_TEXT[r.status],
                "content": {"application/json": {"schema": {
                    "type": "object", "additionalProperties": False, "required": ["ok", "data", "meta"],
                    "properties": {"ok": {"const": True}, "data": _ref(r.output_file),
                                   "meta": {"$ref": "#/components/schemas/seha.meta"}},
                }}},
            }}
            for st in _error_statuses(r):
                responses[str(st)] = {"$ref": "#/components/responses/E%d" % st}
            op["responses"] = responses
            paths.setdefault(r.path, {})[r.method.lower()] = op

        schemas["seha.meta"] = {"type": "object", "required": ["trace"],
                                "properties": {
                                    "trace": {"type": "string", "maxLength": 32},
                                    "page": {"type": "object", "required": ["limit"], "additionalProperties": False,
                                             "properties": {
                                                 "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                                                 "next": {"type": "string", "maxLength": 512}}}}}
        schemas["seha.error"] = {
            "type": "object", "additionalProperties": False, "required": ["ok", "error", "meta"],
            "properties": {
                "ok": {"const": False},
                "error": {
                    "type": "object", "required": ["code", "kind", "message"],
                    "properties": {
                        "code": {"type": "string", "pattern": "^SEHA-[A-Z]+-[0-9]{4}$"},
                        "kind": {"type": "string"},
                        "message": {"type": "string"},
                        "fields": {"type": "array", "items": {
                            "type": "object", "required": ["path", "rule"],
                            "properties": {"path": {"type": "string"}, "rule": {"type": "string"}},
                        }},
                    },
                },
                "meta": {"$ref": "#/components/schemas/seha.meta"},
            },
        }
        errors = {"E%d" % st: {"description": text, "content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/seha.error"}}}}
            for st, text in STATUS_TEXT.items() if st >= 400}
        return canonical({
            "openapi": "3.1.0",
            "info": {"title": title, "version": version},
            "paths": paths,
            "components": {
                "schemas": schemas,
                "responses": errors,
                "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "PASETO v4.public"}},
            },
        })

    # ── TypeScript ───────────────────────────────────────────────────

    def typescript(self):
        types = {}

        def add(file):
            name = type_name(file)
            body = _ts_type(self.raw(file), "")
            if name in types and types[name] != body:
                raise EmitError('two schemas share the type name "%s"' % name)
            types[name] = body
            return name

        lines = []
        for r in self.contract.routes.values():
            if r.is_page():
                continue
            params = "{}"
            if r.params:
                params = "{ " + "; ".join("%s: string" % _ts_key(n) for _, n in r.segs if n) + " }"
            query = add(r.query_file) if r.query_file is not None else "never"
            inp = add(r.input_file) if r.input_file is not None else "never"
            out = add(r.output_file)
            lines.append("  %s: { method: %s; path: %s; access: %s; params: %s; query: %s; input: %s; output: %s; status: %d };\n"
                         % (_quote(r.id), _quote(r.method), _quote(r.path), _quote(r.access), params, query, inp, out,
                            r.status))
        b = "// Generated by `lode contract:emit --ts` from contract/. Do not edit.\n\n"
        for n in sorted(types):
            b += "export type %s = %s;\n\n" % (n, types[n])
        return b + "export interface Routes {\n" + "".join(lines) + "}\n\nexport type RouteId = keyof Routes;\n"


def type_name(file):
    return "".join(p[0].upper() + p[1:] for p in re.split(r"[._-]", schema_name(file)) if p)


def _quote(s):
    return json.dumps(s, ensure_ascii=False)


def _literal(v):
    """json.Marshal of Go, which escapes <, > and &."""
    try:
        s = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return "unknown"
    return s.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _ts_key(k):
    return k if _TS_IDENT.match(k) else _literal(k)


def _ts_type(n, indent):
    if "const" in n:
        return _literal(n["const"])
    if isinstance(n.get("enum"), list) and n["enum"]:
        return " | ".join(_literal(v) for v in n["enum"])
    t = n.get("type")
    ts = [t] if isinstance(t, str) else [x for x in t if isinstance(x, str)] if isinstance(t, list) else []
    if not ts:
        return "unknown"
    out = []
    for t in ts:
        if t in ("string", "boolean", "null"):
            out.append(t)
        elif t in ("integer", "number"):
            out.append("number")
        elif t == "array":
            item = _ts_type(n["items"], indent) if isinstance(n.get("items"), dict) else "unknown"
            if "|" in item or "{" in item:
                item = "(" + item + ")"
            out.append(item + "[]")
        elif t == "object":
            out.append(_ts_object(n, indent))
        else:
            out.append("unknown")
    return " | ".join(out)


def _ts_object(n, indent):
    props = n.get("properties") if isinstance(n.get("properties"), dict) else {}
    if not props:
        return "Record<string, never>"
    req = {x for x in (n.get("required") or []) if isinstance(x, str)}
    inner = indent + "  "
    b = "{\n"
    for k in sorted(props):
        p = props[k] if isinstance(props[k], dict) else {}
        d = p.get("description")
        if isinstance(d, str) and d:
            b += "%s/** %s */\n" % (inner, d.replace("*/", "* /"))
        b += "%s%s%s: %s;\n" % (inner, _ts_key(k), "" if k in req else "?", _ts_type(p, inner))
    return b + indent + "}"
