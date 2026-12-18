"""Seeders of data/deposits and factories of data/ore; same files and generators as the Go and PHP cores."""

import json
import math
import os
import random
import re
import secrets
import stat
import time

from . import toml
from .data import db_time

_NAME = re.compile(r"\A[a-z][a-z0-9_]{0,62}\Z")
_IDENT = re.compile(r"\A[a-z_][a-z0-9_]{0,62}\Z")
_INT = re.compile(r"\A[+-]?[0-9]+\Z")
ARITY = {"uuid7": (0, 0), "email": (0, 0), "name": (0, 0), "now": (0, 0), "int": (2, 2), "pick": (1, 50),
         "date_between": (2, 2), "random": (1, 1), "argon2id": (1, 1), "same": (1, 1), "text": (1, 1), "bool": (0, 0)}
FIRST = ("ada", "alan", "grace", "linus", "margaret", "ken", "barbara", "dennis", "frances", "edsger", "radia", "niklaus")
LAST = ("lovelace", "turing", "hopper", "torvalds", "hamilton", "thompson", "liskov", "ritchie", "allen", "dijkstra",
        "perlman", "wirth")
_ALPHA = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class DepositError(RuntimeError):
    pass


def _files(d):
    if not os.path.isdir(d):
        return
    label = os.path.basename(os.path.dirname(d)) + "/" + os.path.basename(d)
    for n in sorted(x for x in os.listdir(d) if not x.startswith(".")):
        p = os.path.join(d, n)
        base = n[:-5] if n.endswith(".toml") else ""
        if stat.S_ISLNK(os.lstat(p).st_mode) or not os.path.isfile(p) or not _NAME.match(base):
            raise DepositError("%s/%s: expected <name>.toml" % (label, n))
        try:
            yield base, toml.load(p)
        except toml.TomlError as e:
            raise DepositError(str(e)) from None


def _offset(s):
    if s == "now":
        return 0
    m = re.fullmatch(r"([+-]?[0-9]+)d", s)
    if not m or abs(int(m.group(1))) > 36500:
        raise DepositError('invalid date offset "%s" (use now or ±Nd)' % s)
    return int(m.group(1)) * 86400


def _parse(expr):
    expr = expr.strip()
    if expr == "now":
        return {"fn": "now", "args": [], "sub": None}
    m = re.fullmatch(r"([a-z_0-9]+)\((.*)\)", expr, re.S)
    if not m:
        raise DepositError('invalid generator "%s"' % expr)
    fn, inner = m.group(1), m.group(2).strip()
    if fn not in ARITY:
        raise DepositError('unknown generator "%s"' % fn)
    if fn == "argon2id":
        return {"fn": fn, "args": [], "sub": _parse(inner)}
    args = [] if inner == "" else [a.strip().strip("\"'") for a in inner.split(",")]
    lo, hi = ARITY[fn]
    if not lo <= len(args) <= hi:
        raise DepositError("%s expects %d to %d arguments" % (fn, lo, hi))
    if fn == "int" and (not _INT.match(args[0]) or not _INT.match(args[1]) or int(args[0]) > int(args[1])):
        raise DepositError("int(a, b) expects integers with a <= b")
    if fn == "random" and (not _INT.match(args[0]) or not 8 <= int(args[0]) <= 128):
        raise DepositError("random(n) expects 8 to 128")
    if fn == "date_between":
        for a in args:
            _offset(a)
    if fn == "same" and not _IDENT.match(args[0]):
        raise DepositError("same(field) expects a field name")
    return {"fn": fn, "args": args, "sub": None}


class Deposits:
    def __init__(self):
        self.deposits, self.ores = {}, {}
        self._rng, self._now, self._serial, self._hasher = None, 0.0, 0, None

    @classmethod
    def load(cls, root):
        s = cls()
        for name, doc in _files(os.path.join(root, "data", "ore")):
            label = "data/ore/%s.toml" % name
            for k in doc:
                if k not in ("model", "table", "fields"):
                    raise DepositError('%s: unknown key "%s"' % (label, k))
            table = str(doc.get("table", ""))
            if not _IDENT.match(table):
                raise DepositError('%s: table "%s" is invalid or missing' % (label, table))
            fields = doc.get("fields")
            if not isinstance(fields, dict) or not fields:
                raise DepositError("%s: no fields" % label)
            gens = {}
            for k in sorted(fields):
                expr = fields[k]
                if not _IDENT.match(k) or not isinstance(expr, str):
                    raise DepositError('%s: invalid column "%s"' % (label, k))
                try:
                    g = _parse(expr)
                except DepositError as e:
                    raise DepositError("%s: field %s: %s" % (label, k, e)) from None
                if g["fn"] == "same" and g["args"][0] not in fields:
                    raise DepositError("%s: field %s: same(%s) refers to an unknown field" % (label, k, g["args"][0]))
                gens[k] = g
            s.ores[name] = {"table": table, "fields": gens}
        for name, doc in _files(os.path.join(root, "data", "deposits")):
            label = "data/deposits/%s.toml" % name
            for k in doc:
                if k not in ("reference", "depends", "records", "produce"):
                    raise DepositError('%s: unknown key "%s"' % (label, k))
            d = {"reference": bool(doc.get("reference", False)), "depends": list(doc.get("depends", [])),
                 "records": list(doc.get("records", [])), "produce": list(doc.get("produce", []))}
            for rec in d["records"]:
                vals = rec.get("values")
                if not _IDENT.match(str(rec.get("table", ""))) or not isinstance(vals, dict) or not vals:
                    raise DepositError("%s: record: invalid table or no values" % label)
                for col in vals:
                    if not _IDENT.match(col):
                        raise DepositError('%s: record: invalid column "%s"' % (label, col))
            for p in d["produce"]:
                ore = str(p.get("ore", ""))
                if ore not in s.ores:
                    raise DepositError('%s: unknown ore "%s"' % (label, ore))
                count = p.get("count", 0)
                if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= 100000:
                    raise DepositError("%s: produce %s: count must be 1 to 100000" % (label, ore))
                if d["reference"]:
                    raise DepositError("%s: a reference deposit cannot produce generated rows" % label)
            s.deposits[name] = d
        for name, d in s.deposits.items():
            for dep in d["depends"]:
                if dep not in s.deposits:
                    raise DepositError('deposit %s depends on unknown "%s"' % (name, dep))
        return s

    def order(self, targets=()):
        """Deposits to run, dependencies first."""
        targets = list(targets) or sorted(self.deposits)
        out, state = [], {}

        def visit(n):
            if n not in self.deposits:
                raise DepositError('unknown deposit "%s"' % n)
            if state.get(n) == 1:
                raise DepositError('dependency cycle through "%s"' % n)
            if state.get(n) == 2:
                return
            state[n] = 1
            for d in sorted(self.deposits[n]["depends"]):
                visit(d)
            state[n] = 2
            out.append(n)

        for t in targets:
            visit(t)
        return out

    def run(self, db, names, prod, seed=0, hasher=None):
        """Runs the deposits in one transaction; returns rows per deposit."""
        if prod:
            for n in names:
                if not self.deposits[n]["reference"]:
                    raise DepositError("deposit %s is not a reference deposit and is refused in prod" % n)
        self._rng = random.Random(seed if seed else secrets.randbits(63))
        self._now = time.time()
        self._hasher = hasher

        def run(db):
            res = {}
            for name in names:
                d = self.deposits[name]
                n = 0
                for rec in d["records"]:
                    _insert(db, rec["table"], rec["values"])
                    n += 1
                for p in d["produce"]:
                    ore = self.ores[p["ore"]]
                    for _ in range(p["count"]):
                        _insert(db, ore["table"], self._row(ore, db))
                        n += 1
                res[name] = n
            return res

        return db.transaction(run)

    def _row(self, ore, db):
        self._serial += 1
        row = {k: self._eval(g, db) for k, g in ore["fields"].items() if g["fn"] != "same"}
        for k, g in ore["fields"].items():
            if g["fn"] == "same":
                row[k] = row[g["args"][0]]
        return row

    def _pick(self, a):
        return a[self._rng.randint(0, len(a) - 1)]

    def _eval(self, g, db):
        fn, args = g["fn"], g["args"]
        if fn == "now":
            return db_time(db, self._now)
        if fn == "uuid7":
            ms = int(math.floor(self._now * 1000)) & 0xFFFFFFFFFFFF
            b = bytearray(ms.to_bytes(6, "big") + bytes(self._rng.getrandbits(8) for _ in range(10)))
            b[6] = (b[6] & 0x0F) | 0x70
            b[8] = (b[8] & 0x3F) | 0x80
            h = b.hex()
            return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])
        if fn == "name":
            return self._pick(FIRST) + " " + self._pick(LAST)
        if fn == "email":
            return "%s.%s%d@example.org" % (self._pick(FIRST), self._pick(LAST), self._serial)
        if fn == "int":
            return self._rng.randint(int(args[0]), int(args[1]))
        if fn == "bool":
            return self._rng.randint(0, 1) == 1
        if fn == "pick":
            return self._pick(args)
        if fn == "text":
            return args[0]
        if fn == "date_between":
            a, b = sorted((_offset(args[0]), _offset(args[1])))
            d = self._rng.randint(a, b - 1) if b > a else a
            return db_time(db, math.floor(self._now + d))
        if fn == "random":
            return "".join(self._pick(_ALPHA) for _ in range(int(args[0])))
        if fn == "argon2id":
            if self._hasher is None:
                raise DepositError("argon2id() needs a password hasher")
            v = self._eval(g["sub"], db)
            if not isinstance(v, str):
                raise DepositError("argon2id() expects a string")
            return self._hasher(v)
        raise DepositError('generator "%s" cannot be evaluated here' % fn)


def _insert(db, table, values):
    cols = sorted(values)
    vals = [json.dumps(values[c]) if isinstance(values[c], (list, dict)) else values[c] for c in cols]
    db.exec('INSERT INTO "%s" (%s) VALUES (%s)' % (table, ", ".join('"%s"' % c for c in cols),
                                                  ", ".join("?" * len(cols))), vals)
