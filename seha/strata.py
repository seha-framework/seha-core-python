"""Migrations of data/strata, compatible with the Go and PHP cores: same
directory layout, checksum, generated SQL and history table (seha_strata)."""

import getpass
import hashlib
import json
import os
import re
import stat
import time

from . import toml
from .data import db_time

DIR = "data/strata"
HISTORY = "seha_strata"
_ID = re.compile(r"\A[0-9]{8}_[0-9]{6}_[a-z0-9_]{1,80}\Z")
_FILES = re.compile(r"\A(strata\.toml|(up|down)\.(postgres|sqlite|mysql|sqlserver|oracle)\.sql)\Z")
_IDENT = re.compile(r"\A[a-z_][a-z0-9_]{0,62}\Z")
OP_KEYS = {"create_table", "drop_table", "add_column", "drop_column", "create_index", "drop_index",
           "create_collection", "indexes", "validator", "columns", "column", "table", "keys", "unique"}
COL_KEYS = {"name", "type", "length", "primary", "unique", "nullable", "default", "secret", "references", "on_delete"}
VERBS = ("create_table", "drop_table", "add_column", "drop_column", "create_index", "drop_index", "create_collection")
_LOCK_KEY = 0x5E4A57A7A0000001


class StrataError(RuntimeError):
    pass


def _visible(d):
    return sorted(n for n in os.listdir(d) if not n.startswith("."))


def _is_plain(p, want_dir):
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        return False
    return stat.S_ISDIR(st.st_mode) if want_dir else stat.S_ISREG(st.st_mode)


def _load_one(d):
    h = hashlib.sha256()
    files, meta = {}, None
    for name in _visible(d):
        p = os.path.join(d, name)
        if not _is_plain(p, False) or not _FILES.match(name):
            raise StrataError('unexpected file "%s"' % name)
        with open(p, "rb") as f:
            b = f.read()
        h.update(name.encode() + b"\0" + str(len(b)).encode() + b"\0")
        h.update(b)
        if name == "strata.toml":
            meta = b
        else:
            files[name] = b.decode("utf-8")
    if meta is None:
        raise StrataError("strata.toml missing")
    try:
        doc = toml.loads(meta)
    except toml.TomlError as e:
        raise StrataError(str(e)) from None
    for k in doc:
        if k not in ("id", "description", "reversible", "op"):
            raise StrataError('unknown key "%s"' % k)
    ops = doc.get("op", [])
    for op in ops:
        for k in op:
            if k not in OP_KEYS:
                raise StrataError('unknown key "op.%s"' % k)
        cols = list(op.get("columns", [])) + ([op["column"]] if "column" in op else [])
        for col in cols:
            for k in col:
                if k not in COL_KEYS:
                    raise StrataError('unknown key "op.columns.%s"' % k)
    if not ops and not files:
        raise StrataError("no operation")
    return {"id": str(doc.get("id", "")), "checksum": h.hexdigest(), "reversible": bool(doc.get("reversible", False)),
            "ops": ops, "files": files}


def _ident(kind, s):
    if not isinstance(s, str) or not _IDENT.match(s):
        raise StrataError("invalid %s name %s" % (kind, json.dumps(s)))
    return s


def _q(i):
    return '"%s"' % i


def split_sql(script):
    out, b, quote, i, n = [], [], "", 0, len(script)
    while i < n:
        c = script[i]
        if quote:
            if c == quote:
                quote = ""
        elif c in ("'", '"'):
            quote = c
        elif c == "-" and script[i + 1:i + 2] == "-":
            while i < n and script[i] != "\n":
                i += 1
            b.append("\n")
            i += 1
            continue
        elif c == ";":
            if "".join(b).strip():
                out.append("".join(b).strip())
            b = []
            i += 1
            continue
        b.append(c)
        i += 1
    if "".join(b).strip():
        out.append("".join(b).strip())
    return out


class Strata:
    def __init__(self, db):
        self.db = db
        self.strata = []

    @classmethod
    def load(cls, db, root):
        e = cls(db)
        d = os.path.join(root, DIR)
        if not os.path.isdir(d):
            return e
        for name in _visible(d):
            p = os.path.join(d, name)
            if not _is_plain(p, True) or not _ID.match(name):
                raise StrataError("%s/%s: expected a directory named YYYYMMDD_HHMMSS_name" % (DIR, name))
            try:
                s = _load_one(p)
            except StrataError as x:
                raise StrataError("%s/%s: %s" % (DIR, name, x)) from None
            if s["id"] != name:
                raise StrataError('%s/%s: id "%s" differs from the directory name' % (DIR, name, s["id"]))
            e.strata.append(s)
        return e

    # ── SQL generation ───────────────────────────────────────────────

    def compile(self, s):
        d = self.db.driver
        up, downs, reversible = [], [], s["reversible"]
        for i, op in enumerate(s["ops"]):
            try:
                u, dn = self._compile_op(op)
            except StrataError as e:
                raise StrataError("op %d: %s" % (i + 1, e)) from None
            up.extend(u)
            if dn is None:
                reversible = False
            downs.append(dn or [])
        down = None
        if reversible:
            down = [stmt for dn in reversed(downs) for stmt in dn]
        if "up.%s.sql" % d in s["files"]:
            up = split_sql(s["files"]["up.%s.sql" % d])
        if "down.%s.sql" % d in s["files"]:
            down = split_sql(s["files"]["down.%s.sql" % d])
        elif not s["reversible"]:
            down = None
        if not up:
            raise StrataError("no SQL for dialect %s" % d)
        return {"up": up, "down": down}

    def _compile_op(self, op):
        verbs = [v for v in VERBS if op.get(v, "") != ""]
        if len(verbs) != 1:
            raise StrataError("exactly one operation verb is required")
        verb = verbs[0]
        if verb == "create_collection":
            raise StrataError("create_collection requires a document database driver")
        if verb == "create_table":
            return [self._create_table(op["create_table"], op.get("columns", []))], ["DROP TABLE " + _q(op["create_table"])]
        if verb == "drop_table":
            t = _ident("table", op["drop_table"])
            up = ["DROP TABLE " + _q(t)]
            return (up, [self._create_table(t, op["columns"])]) if op.get("columns") else (up, None)
        if verb in ("add_column", "drop_column"):
            t = _ident("table", op[verb])
            col = op.get("column")
            if not isinstance(col, dict):
                raise StrataError("column is required")
            add = "ALTER TABLE %s ADD COLUMN %s" % (_q(t), self._column_def(col, False))
            drop = "ALTER TABLE %s DROP COLUMN %s" % (_q(t), _q(str(col.get("name"))))
            if verb == "add_column":
                if not col.get("nullable", False) and "default" not in col:
                    raise StrataError("column %s: a new column must be nullable or have a default" % col.get("name"))
                return [add], [drop]
            return [drop], [add]
        name = _ident("index", op[verb])
        drop_idx = "DROP INDEX " + _q(name)
        keys = op.get("keys", [])
        if verb == "drop_index" and not keys:
            return [drop_idx], None
        table = _ident("table", op.get("table", ""))
        if not keys:
            raise StrataError("keys are required")
        cols = ", ".join(_q(_ident("column", k)) for k in keys)
        create = "%s %s ON %s (%s)" % ("CREATE UNIQUE INDEX" if op.get("unique", False) else "CREATE INDEX",
                                       _q(name), _q(table), cols)
        return ([create], [drop_idx]) if verb == "create_index" else ([drop_idx], [create])

    def _create_table(self, table, cols):
        table = _ident("table", table)
        if not cols:
            raise StrataError("columns are required")
        seen, defs, pk = set(), [], []
        for c in cols:
            name = str(c.get("name", ""))
            if name in seen:
                raise StrataError('duplicate column "%s"' % name)
            seen.add(name)
            defs.append(self._column_def(c, True))
            if c.get("primary", False):
                pk.append(_q(name))
        if not pk:
            raise StrataError("a primary key is required")
        defs.append("PRIMARY KEY (%s)" % ", ".join(pk))
        return "CREATE TABLE %s (\n  %s\n)%s" % (_q(table), ",\n  ".join(defs), self._table_options())

    def _table_options(self):
        return " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin" if self.db.driver == "mysql" else ""

    def _column_type(self, c):
        name, ln, t = c.get("name"), int(c.get("length", 0) or 0), str(c.get("type", ""))
        if self.db.driver == "postgres":
            fixed = {"uuid": "uuid", "text": "text", "integer": "integer", "bigint": "bigint", "boolean": "boolean",
                     "timestamp": "timestamptz", "json": "jsonb"}
            if t in fixed:
                return fixed[t]
            if t == "string":
                if 1 <= ln <= 10485760:
                    return "varchar(%d)" % ln
                raise StrataError("column %s: length is required for string" % name)
            raise StrataError('column %s: unknown type "%s"' % (name, t))
        if self.db.driver == "mysql":
            fixed = {"uuid": "char(36)", "text": "longtext", "integer": "int", "bigint": "bigint", "boolean": "boolean",
                     "timestamp": "datetime(6)", "json": "json"}
            if t in fixed:
                return fixed[t]
            if t == "string":
                if 1 <= ln <= 16383:
                    return "varchar(%d)" % ln
                raise StrataError("column %s: length must be between 1 and 16383 for string" % name)
            raise StrataError('column %s: unknown type "%s"' % (name, t))
        fixed = {"uuid": "TEXT", "text": "TEXT", "json": "TEXT", "integer": "INTEGER", "bigint": "INTEGER",
                 "boolean": "BOOLEAN", "timestamp": "TIMESTAMP"}
        if t in fixed:
            return fixed[t]
        if t == "string":
            if ln >= 1:
                return "TEXT CHECK (length(%s) <= %d)" % (_q(name), ln)
            raise StrataError("column %s: length is required for string" % name)
        raise StrataError('column %s: unknown type "%s"' % (name, t))

    def _column_def(self, c, in_table):
        name = _ident("column", c.get("name"))
        d = "%s %s" % (_q(name), self._column_type(c))
        primary = bool(c.get("primary", False))
        if not c.get("nullable", False) or primary:
            d += " NOT NULL"
        if c.get("unique", False) and not primary:
            d += " UNIQUE"
        if "default" in c:
            d += " DEFAULT " + self._default_literal(c)
        if c.get("references", ""):
            parts = str(c["references"]).split(".", 1)
            if len(parts) != 2 or not _IDENT.match(parts[0]) or not _IDENT.match(parts[1]):
                raise StrataError('column %s: references must be "table.column"' % name)
            d += " REFERENCES %s (%s)" % (_q(parts[0]), _q(parts[1]))
            on_delete = c.get("on_delete", "")
            if on_delete == "cascade":
                d += " ON DELETE CASCADE"
            elif on_delete == "set_null":
                if c.get("nullable", False) is not True:
                    raise StrataError('column %s: on_delete = "set_null" needs nullable = true' % name)
                d += " ON DELETE SET NULL"
            elif on_delete not in ("", "restrict"):
                raise StrataError("column %s: on_delete must be restrict, cascade or set_null" % name)
        elif c.get("on_delete", ""):
            raise StrataError("column %s: on_delete needs references" % name)
        if primary and not in_table:
            raise StrataError("column %s: primary keys are declared in create_table" % name)
        return d

    def _default_literal(self, c):
        v = c["default"]
        pg = self.db.driver == "postgres"
        if isinstance(v, str):
            if v == "now" and c.get("type") == "timestamp":
                return "now()" if pg else ("CURRENT_TIMESTAMP(6)" if self.db.driver == "mysql" else "CURRENT_TIMESTAMP")
            if "\0" in v or len(v.encode()) > 255:
                raise StrataError("column %s: invalid default" % c.get("name"))
            return "'" + v.replace("'", "''") + "'"
        if isinstance(v, bool):
            return ("TRUE" if v else "FALSE") if pg else ("1" if v else "0")
        if isinstance(v, int):
            return str(v)
        raise StrataError("column %s: unsupported default" % c.get("name"))

    # ── engine ───────────────────────────────────────────────────────

    def _exec(self, sql, params=()):
        if self.db.driver == "sqlite":
            return self.db.raw().execute(sql, params)
        if self.db.driver == "mysql":
            cur = self.db.raw().cursor()
            cur.execute(sql.replace("?", "%s"), params or None)
            return cur
        return self.db.raw().execute(sql.replace("?", "%s"), params)

    def _history(self):
        ts = {"postgres": "timestamptz", "mysql": "datetime(6)"}.get(self.db.driver, "TIMESTAMP")
        self._exec('CREATE TABLE IF NOT EXISTS "%s" ("id" varchar(120) PRIMARY KEY, "checksum" char(64) NOT NULL, '
                   '"applied_at" %s NOT NULL, "applied_by" varchar(255) NOT NULL, "duration_ms" bigint NOT NULL, '
                   '"batch" integer NOT NULL)%s' % (HISTORY, ts, self._table_options()))
        rows = self._exec('SELECT "id", "checksum", "applied_at", "batch" FROM "%s"' % HISTORY).fetchall()
        return {str(r[0]): {"checksum": str(r[1]), "applied_at": str(r[2]), "batch": int(r[3])} for r in rows}

    def _verify(self, applied):
        known = set()
        for s in self.strata:
            known.add(s["id"])
            if s["id"] in applied and applied[s["id"]]["checksum"] != s["checksum"]:
                raise StrataError("checksum mismatch: %s was modified after being applied" % s["id"])
        for i in applied:
            if i not in known:
                raise StrataError("%s is applied but missing from %s" % (i, DIR))

    def status(self):
        def run():
            applied = self._history()
            out = []
            for s in self.strata:
                out.append({"id": s["id"], "applied": applied.pop(s["id"], None), "missing": False})
            for i, a in applied.items():
                out.append({"id": i, "applied": a, "missing": True})
            return out
        return self._locked(run)

    def lay(self, to="", dry_run=False):
        def run():
            applied = self._history()
            self._verify(applied)
            if to and to not in [s["id"] for s in self.strata]:
                raise StrataError('unknown stratum "%s"' % to)
            batch = 1 + max([a["batch"] for a in applied.values()] or [0])
            steps = []
            for s in self.strata:
                if to and s["id"] > to:
                    break
                if s["id"] in applied:
                    continue
                plan = self.compile(s)
                steps.append({"id": s["id"], "sql": plan["up"]})
                if not dry_run:
                    def record(start, s=s):
                        self._exec('INSERT INTO "%s" ("id", "checksum", "applied_at", "applied_by", "duration_ms", '
                                   '"batch") VALUES (?, ?, ?, ?, ?, ?)' % HISTORY,
                                   (s["id"], s["checksum"], db_time(self.db), _applied_by(),
                                    int(round((time.time() - start) * 1000)), batch))
                    self._apply(plan["up"], record, s["id"])
            return steps
        return self._locked(run)

    def lift(self, steps=1, batch=False, dry_run=False):
        def run():
            applied = self._history()
            self._verify(applied)
            last = max([a["batch"] for a in applied.values()] or [0])
            n = max(steps, 1)
            out = []
            for s in reversed(self.strata):
                if not batch and len(out) >= n:
                    break
                a = applied.get(s["id"])
                if a is None or (batch and a["batch"] != last):
                    continue
                plan = self.compile(s)
                if plan["down"] is None:
                    raise StrataError("%s is not reversible (add down.%s.sql or reversible operations)"
                                      % (s["id"], self.db.driver))
                out.append({"id": s["id"], "sql": plan["down"]})
                if not dry_run:
                    self._apply(plan["down"], lambda start, s=s: self._exec(
                        'DELETE FROM "%s" WHERE "id" = ?' % HISTORY, (s["id"],)), s["id"])
            return out
        return self._locked(run)

    def _apply(self, sql, record, sid):
        start = time.time()
        self._exec("BEGIN")
        try:
            for stmt in sql:
                self._exec(stmt)
            record(start)
            self._exec("COMMIT")
        except Exception as e:
            self._exec("ROLLBACK")
            raise StrataError("%s: %s" % (sid, e)) from e

    def database_name(self):
        """The name typed to confirm a lift in production."""
        if self.db.driver == "postgres":
            return str(self._exec("SELECT current_database()").fetchone()[0])
        if self.db.driver == "mysql":
            return str(self._exec("SELECT DATABASE()").fetchone()[0])
        return self.db.path

    def _locked(self, fn):
        if self.db.driver == "mysql":
            if self._exec("SELECT GET_LOCK('seha_strata', 60)").fetchone()[0] != 1:
                raise StrataError("another process holds the migration lock")
            try:
                return fn()
            finally:
                self._exec("SELECT RELEASE_LOCK('seha_strata')")
        if self.db.driver != "postgres":
            return fn()
        self._exec("SELECT pg_advisory_lock(%d)" % _LOCK_KEY)
        try:
            return fn()
        finally:
            self._exec("SELECT pg_advisory_unlock(%d)" % _LOCK_KEY)


def _applied_by():
    try:
        return getpass.getuser() or "unknown"
    except Exception:  # noqa: BLE001
        return os.environ.get("USER") or "unknown"
