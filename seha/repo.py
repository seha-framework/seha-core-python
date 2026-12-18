"""Reads and writes the rows of a declared model: bound parameters only,
columns and sorts from the model. The SQL is the same text as in the Go core."""

import base64
import datetime
import hashlib
import hmac
import json
import os
import re

from .unit import UnitError

DEFAULT_LIMIT = 50
MAX_LIMIT = 100

_TS = re.compile(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})?\Z")


def _invalid(path, rule):
    return UnitError("input.invalid", fields=[{"path": path, "rule": rule}])


def parse_time(s):
    """Parses the timestamp forms a database or a client may send; None if not one."""
    m = _TS.match(s) if isinstance(s, str) else None
    if m is None:
        return None
    y, mo, d, h, mi, sec, frac, zone = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    tz = datetime.timezone.utc
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        tz = datetime.timezone(sign * datetime.timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6])))
    t = datetime.datetime(int(y), int(mo), int(d), int(h), int(mi), int(sec), micro, tz)
    return t.astimezone(datetime.timezone.utc)


def stamp(t):
    """How timestamps are bound: fixed width, so that stored text sorts in time order."""
    return t.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def rfc3339(t):
    """The output form: seconds, then the fraction without trailing zeros."""
    s = t.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    frac = ("%06d" % t.microsecond).rstrip("0")
    return s + ("." + frac if frac else "") + "Z"


def new_id(now):
    """An RFC 9562 version 7 UUID."""
    ms = int(now.timestamp() * 1000)
    b = bytearray(ms.to_bytes(6, "big") + os.urandom(10))
    b[6] = b[6] & 0x0F | 0x70
    b[8] = b[8] & 0x3F | 0x80
    h = b.hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def _go_json(v):
    """Compact JSON written the way Go's encoder writes it."""
    s = json.dumps(v, separators=(",", ":"), ensure_ascii=False)
    for a, b in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), (" ", "\\u2028"), (" ", "\\u2029")):
        s = s.replace(a, b)
    return s


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _q(name):
    return '"%s"' % name


class Repo:
    """The repository of one model."""

    def __init__(self, models, name, db, cursor_key):
        m = models.get(name)
        if m is None:
            raise ValueError("unknown model " + name)
        if len(cursor_key) < 32:
            raise ValueError("cursor key: 32 bytes at least")
        self.m, self.name, self.db, self.key = m, name, db, bytes(cursor_key)
        self.serial = m.key == "serial"
        self.now = lambda: datetime.datetime.now(datetime.timezone.utc)
        self.new_id = new_id
        self.types = {"id": "key"}
        self.cols = ["id"]
        for f in m.fields:
            self.types[f.name] = f.type
            if not f.secret:
                self.cols.append(f.name)
        if m.timestamps:
            self.cols += ["created_at", "updated_at"]
            self.types["created_at"] = self.types["updated_at"] = "timestamp"
        self._select = "SELECT %s FROM %s" % (", ".join(_q(c) for c in self.cols), _q(m.table))

    def _field(self, name):
        for f in self.m.fields:
            if f.name == name:
                return f
        return None

    def _row(self, raw):
        out = {}
        for c in self.cols:
            v = raw.get(c)
            if v is None:
                continue
            if isinstance(v, (bytes, bytearray)):
                v = v.decode()
            t = self.types[c]
            if t == "bool" and isinstance(v, int) and not isinstance(v, bool):
                v = v != 0
            elif t == "timestamp":
                if isinstance(v, datetime.datetime):
                    v = rfc3339(v if v.tzinfo else v.replace(tzinfo=datetime.timezone.utc))
                else:
                    p = parse_time(v)
                    v = rfc3339(p) if p else v
            elif t == "key" and not self.serial and isinstance(v, str):
                v = v.lower()
            elif t in ("key", "ref") and not isinstance(v, (str, int)):
                v = str(v).lower()
            out[c] = v
        return out

    def _fail(self, e):
        msg = str(e).lower()
        code = getattr(e, "sqlstate", "") or ""
        if "unique" in msg or code == "23505":
            raise UnitError("resource.conflict") from e
        if "foreign key" in msg or code == "23503":
            raise UnitError("input.invalid") from e
        raise UnitError("system.unavailable") from e

    def _select_rows(self, sql, params):
        try:
            return self.db.select(sql, params)
        except UnitError:
            raise
        except Exception as e:  # noqa: BLE001 - mapped to a catalogue kind
            self._fail(e)

    def find(self, id):
        """The row with this id, or resource.not_found."""
        rows = self._select_rows(self._select + ' WHERE "id" = ? LIMIT 1', [id])
        if not rows:
            raise UnitError("resource.not_found")
        return self._row(rows[0])

    def sign(self, c):
        payload = _go_json({"m": c["m"], "o": c["o"], "d": c["d"], "v": c.get("v"), "k": c.get("k")}).encode()
        mac = hmac.new(self.key, payload, hashlib.sha256).digest()
        return _b64(payload) + "." + _b64(mac)

    def _open(self, s, order, desc):
        p, dot, m = s.partition(".")
        try:
            payload, mac = _unb64(p), _unb64(m)
        except ValueError:
            raise _invalid("/cursor", "cursor") from None
        if not dot or len(s) > 2048 or not hmac.compare_digest(hmac.new(self.key, payload, hashlib.sha256).digest(), mac):
            raise _invalid("/cursor", "cursor")
        try:
            c = json.loads(payload)
        except ValueError:
            raise _invalid("/cursor", "cursor") from None
        if not isinstance(c, dict) or c.get("m") != self.name or c.get("o") != order or c.get("d") is not desc:
            raise _invalid("/cursor", "cursor")
        return c

    def list(self, filter=None, order="", desc=False, cursor="", limit=0):
        """A page of rows and the cursor of the next one ("" on the last page)."""
        order = order or "id"
        if order != "id" and order not in self.m.order:
            raise _invalid("/order", "enum")
        limit = limit or DEFAULT_LIMIT
        if not 1 <= limit <= MAX_LIMIT:
            raise _invalid("/limit", "range")
        conds, params = [], []
        for k in sorted(filter or {}):
            if k not in self.m.filter:
                raise _invalid("/" + k, "unknown_field")
            conds.append("%s = ?" % _q(k))
            params.append(filter[k])
        op, direction = (">", "ASC") if not desc else ("<", "DESC")
        if cursor:
            c = self._open(cursor, order, desc)
            v = c.get("v")
            if self.types.get(order) == "timestamp" and isinstance(v, str):
                t = parse_time(v)
                v = stamp(t) if t else v
            if order == "id":
                conds.append('"id" %s ?' % op)
                params.append(c.get("k"))
            else:
                conds.append('(%s %s ? OR (%s = ? AND "id" %s ?))' % (_q(order), op, _q(order), op))
                params += [v, v, c.get("k")]
        sql = self._select
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        sql += " ORDER BY %s %s" % (_q(order), direction)
        if order != "id":
            sql += ', "id" %s' % direction
        sql += " LIMIT %d" % (limit + 1)
        rows = [self._row(r) for r in self._select_rows(sql, params)]
        nxt = ""
        if len(rows) > limit:
            rows = rows[:limit]
            last = rows[-1]
            nxt = self.sign({"m": self.name, "o": order, "d": desc, "v": last.get(order), "k": last.get("id")})
        return rows, nxt

    def _values(self, inp, fixed, create):
        vals = {}
        for k, v in (inp or {}).items():
            f = self._field(k)
            if f is None or f.readonly:
                raise _invalid("/" + k, "unknown_field")
            vals[k] = v
        for k, v in (fixed or {}).items():
            f = self._field(k)
            if f is None or not f.readonly:
                raise ValueError("fixed value for %s: only readonly fields are set apart from the input" % k)
            vals[k] = v
        if create:
            for f in self.m.fields:
                if f.name not in vals and f.default is not None and f.default != "now":
                    vals[f.name] = f.default
        return vals

    def _exec(self, sql, params, insert=False):
        try:
            return self.db.insert_id(sql, params) if insert else self.db.exec(sql, params)
        except UnitError:
            raise
        except Exception as e:  # noqa: BLE001 - mapped to a catalogue kind
            self._fail(e)

    def create(self, inp, fixed=None):
        """Inserts a row from the validated model:<m>.create input; fixed holds
        the readonly fields, named one by one by the controller."""
        vals = self._values(inp, fixed, True)
        now = self.now()
        id = None
        if not self.serial:
            id = vals["id"] = self.new_id(now)
        if self.m.timestamps:
            vals["created_at"] = vals["updated_at"] = stamp(now)
        keys = sorted(vals)
        sql = "INSERT INTO %s (%s) VALUES (%s)" % (
            _q(self.m.table), ", ".join(_q(k) for k in keys), ", ".join("?" for _ in keys))
        params = [vals[k] for k in keys]
        if self.serial:
            id = self._exec(sql, params, insert=True)
        else:
            self._exec(sql, params)
        return self.find(id)

    def update(self, id, inp):
        """Changes the fields of the validated model:<m>.update input."""
        vals = self._values(inp, None, False)
        if self.m.timestamps:
            vals["updated_at"] = stamp(self.now())
        if not vals:
            return self.find(id)
        keys = sorted(vals)
        sql = "UPDATE %s SET %s WHERE \"id\" = ?" % (_q(self.m.table), ", ".join("%s = ?" % _q(k) for k in keys))
        if self._exec(sql, [vals[k] for k in keys] + [id]) == 0:
            raise UnitError("resource.not_found")
        return self.find(id)

    def delete(self, id):
        """Removes the row and returns {id}."""
        if self._exec('DELETE FROM %s WHERE "id" = ?' % _q(self.m.table), [id]) == 0:
            raise UnitError("resource.not_found")
        return {"id": id}


class RemoteRepo:
    """The repository of a model served by another unit: each operation
    becomes model:<m>.<op> on that unit."""

    def __init__(self, name, client):
        self.name, self.client = name, client

    def _op(self, op, payload):
        return self.client.call("model:%s.%s" % (self.name, op), payload)

    def find(self, id):
        return self._op("find", {"id": id})

    def list(self, filter=None, order="", desc=False, cursor="", limit=0):
        out = self._op("list", {"filter": filter or {}, "order": order, "desc": desc, "cursor": cursor,
                                "limit": limit})
        return out.get("items", []), out.get("next", "")

    def create(self, inp, fixed=None):
        return self._op("create", {"input": inp or {}, "fixed": fixed or {}})

    def update(self, id, inp):
        return self._op("update", {"id": id, "input": inp or {}})

    def delete(self, id):
        return self._op("delete", {"id": id})
