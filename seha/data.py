"""Database access for Python units. Values always travel as bound
parameters: SQL text containing a quote, a comment or a second statement is
refused, so a value can never be pasted into a query."""

import calendar
import math
import os
import re
import sqlite3
import threading
import time
from urllib.parse import parse_qs, unquote, urlparse

_FORBIDDEN = re.compile(r"['`]|--|/\*|;|\x00")
_IDENT = re.compile(r"\A[a-z_][a-z0-9_]{0,62}\Z")
MAX_IN = 1000
MAX_LIMIT = 1000


def check_sql(sql):
    body = sql.strip().rstrip(";")
    if not body or _FORBIDDEN.search(body):
        raise ValueError("SQL text must be a single statement without quotes or comments: pass values as parameters")


class Db:
    def __init__(self, conn, driver):
        self._conn = conn
        self.driver = driver
        self._depth = 0
        self._mark = "?" if driver == "sqlite" else "%s"

    @classmethod
    def from_env(cls):
        driver = os.environ.get("SEHA_DB_DRIVER", "")
        url = os.environ.get("SEHA_DB_URL", "")
        if not driver or not url:
            raise RuntimeError("SEHA_DB_DRIVER and SEHA_DB_URL must be set (lode run sets them)")
        return cls.connect(driver, url, int(os.environ.get("SEHA_DB_TIMEOUT_MS") or 5000))

    @classmethod
    def connect(cls, driver, url, timeout_ms=5000):
        if driver == "sqlite":
            if not url.startswith("sqlite:"):
                raise ValueError("sqlite driver needs a sqlite: URL")
            conn = sqlite3.connect(url[7:], timeout=max(timeout_ms, 1) / 1000, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            db = cls(conn, "sqlite")
            db.path = url[7:]
            return db
        if driver == "postgres":
            try:
                import psycopg  # type: ignore
            except ImportError:
                raise RuntimeError("postgres needs the psycopg package in units/<name>/vendor")
            p = urlparse(url)
            if p.scheme not in ("postgres", "postgresql"):
                raise ValueError("postgres driver needs a postgres:// URL")
            q = parse_qs(p.query)
            conn = psycopg.connect(
                host=p.hostname or "localhost", port=p.port or 5432,
                dbname=unquote(p.path.lstrip("/")), user=unquote(p.username or ""),
                password=unquote(p.password or ""), sslmode=q.get("sslmode", ["prefer"])[0],
                autocommit=True, options="-c statement_timeout=%d" % max(timeout_ms, 1),
            )
            return cls(conn, "postgres")
        if driver == "mysql":
            parts = mysql_parts(url)
            db = cls(_mysql_connect(parts, timeout_ms, with_db=True), "mysql")
            db.path = parts["database"]
            return db
        raise ValueError("unsupported driver %s" % driver)

    def lock_rows(self):
        """Whether SELECT ... FOR UPDATE locks rows on this driver."""
        return self.driver != "sqlite"

    def transactional_ddl(self):
        """Whether a failed stratum is rolled back entirely."""
        return self.driver != "mysql"

    def _run(self, sql, params):
        check_sql(sql)
        params = tuple(params or ())
        for v in params:
            if v is not None and not isinstance(v, (str, int, float, bool, bytes)):
                raise TypeError("parameters must be scalar or None")
        if self.driver in ("postgres", "mysql"):
            sql = sql.replace("?", "%s")
        cur = self._conn.cursor()
        cur.execute(sql, params if params or self.driver != "mysql" else None)
        return cur

    def select(self, sql, params=()):
        cur = self._run(sql, params)
        cols = [d[0] for d in cur.description or []]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def first(self, sql, params=()):
        rows = self.select(sql, params)
        return rows[0] if rows else None

    def exec(self, sql, params=()):
        return self._run(sql, params).rowcount

    def insert_id(self, sql, params=()):
        """Runs an INSERT and returns the key the database gave the row (SQLite)."""
        if self.driver != "sqlite":
            raise RuntimeError("generated serial keys are only read back on sqlite")
        return self._run(sql, params).lastrowid

    def transaction(self, fn):
        """Runs fn(db) in a transaction; nested calls use savepoints. Any
        exception rolls back and is re-raised."""
        sp = "seha_sp_%d" % self._depth
        cur = self._conn.cursor()
        cur.execute("BEGIN" if self._depth == 0 else "SAVEPOINT " + sp)
        self._depth += 1
        try:
            out = fn(self)
        except BaseException:
            self._depth -= 1
            cur.execute("ROLLBACK" if self._depth == 0 else "ROLLBACK TO SAVEPOINT " + sp)
            raise
        self._depth -= 1
        cur.execute("COMMIT" if self._depth == 0 else "RELEASE SAVEPOINT " + sp)
        return out

    def table(self, name, columns):
        return Table(self, name, columns)

    def raw(self):
        """The driver connection, for statements the checked API refuses (migrations)."""
        return self._conn

    def close(self):
        self._conn.close()


_local = threading.local()
_factory = None


def share(factory):
    """Sets how shared() opens a connection: once per thread."""
    global _factory
    _factory = factory
    _local.__dict__.clear()


def shared():
    """The connection of the current thread (the gateway's database, or the unit's from the environment)."""
    db = getattr(_local, "db", None)
    if db is None:
        db = _factory() if _factory is not None else Db.from_env()
        _local.db = db
    return db


# Timestamps as stored by every core (SQLite text, PostgreSQL timestamptz) and as the API returns them.

_TIME = re.compile(r"\A([0-9]{4}-[0-9]{2}-[0-9]{2})[ T]([0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?"
                   r"(?: ?(Z|[+-][0-9]{2}(?::?[0-9]{2})?)(?: [A-Z]{3,5})?)?\Z")


def _split(t):
    sec = math.floor(t)
    frac = int(round((t - sec) * 1e6)) % 1000000
    return sec, frac


_MYSQL_NAME = re.compile(r"\A[a-z_][a-z0-9_]{0,62}\Z")
_MYSQL_MODE = ("ANSI_QUOTES,STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE,"
               "ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION")


def mysql_parts(url):
    """Splits a mysql:// URL. Only the "socket" parameter is accepted, and the
    database name must be a plain identifier."""
    p = urlparse(url)
    if p.scheme != "mysql":
        raise ValueError("mysql driver needs a mysql:// URL")
    name = unquote(p.path.lstrip("/"))
    if not _MYSQL_NAME.match(name):
        raise ValueError("mysql URL: the database name must match [a-z_][a-z0-9_]*")
    q = parse_qs(p.query, keep_blank_values=True)
    for k in q:
        if k != "socket":
            raise ValueError('mysql URL: unknown parameter "%s"' % k)
    return {"host": p.hostname or "127.0.0.1", "port": p.port or 3306, "socket": q.get("socket", [""])[0],
            "user": unquote(p.username or ""), "password": unquote(p.password or ""), "database": name}


def _mysql_connect(parts, timeout_ms, with_db):
    try:
        import pymysql  # type: ignore
    except ImportError:
        raise RuntimeError("mysql needs the PyMySQL package in units/<name>/vendor")
    kw = {"user": parts["user"], "password": parts["password"], "charset": "utf8mb4", "autocommit": True,
          "connect_timeout": 10, "init_command": "SET NAMES utf8mb4 COLLATE utf8mb4_bin, time_zone = '+00:00', "
                                                  "sql_mode = '%s'" % _MYSQL_MODE}
    if parts["socket"]:
        kw["unix_socket"] = parts["socket"]
    else:
        kw["host"], kw["port"] = parts["host"], parts["port"]
    if with_db:
        kw["database"] = parts["database"]
    conn = pymysql.connect(**kw)
    cur = conn.cursor()
    try:
        cur.execute("SET SESSION max_execution_time = %d" % max(timeout_ms, 1))
    except pymysql.MySQLError:
        cur.execute("SET SESSION max_statement_time = %f" % max(timeout_ms / 1000, 0.001))  # MariaDB
    return conn


def create_database(driver, url):
    """Creates the database named in a mysql:// URL when missing; False when it existed."""
    if driver != "mysql":
        raise ValueError("db:create supports mysql only (driver %s)" % driver)
    parts = mysql_parts(url)
    conn = _mysql_connect(parts, 5000, with_db=False)
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s", (parts["database"],))
        if cur.fetchone()[0]:
            return False
        cur.execute('CREATE DATABASE "%s" CHARACTER SET utf8mb4 COLLATE utf8mb4_bin' % parts["database"])
        return True
    finally:
        conn.close()


def db_time(db, t=None):
    """Value to bind for a timestamp column."""
    t = time.time() if t is None else t
    sec, frac = _split(t)
    base = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(sec))
    f = ("%06d" % frac).rstrip("0")
    if f:
        base += "." + f
    driver = db if isinstance(db, str) else db.driver
    if driver == "mysql":
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(sec)) + ".%06d" % frac
    return base + "+00:00" if driver == "postgres" else base + " +0000 UTC"


def parse_time(s):
    """Parses a stored timestamp; None when unreadable."""
    if not isinstance(s, str):
        if hasattr(s, "timestamp"):
            if getattr(s, "tzinfo", 1) is None:  # MySQL DATETIME: stored in UTC
                return calendar.timegm(s.timetuple()) + s.microsecond / 1e6
            return s.timestamp()
        return None
    m = _TIME.match(s)
    if not m:
        return None
    zone = m.group(4) or "Z"
    off = 0
    if zone != "Z":
        hh, mm = int(zone[1:3]), int(zone[-2:]) if len(zone) > 3 else 0
        off = (hh * 3600 + mm * 60) * (1 if zone[0] == "+" else -1)
    try:
        st = time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return calendar.timegm(st) - off + float("0" + (m.group(3) or ""))


def rfc3339(t, frac=False):
    """RFC 3339 in UTC; whole seconds unless frac (then microseconds, trailing zeros trimmed)."""
    v = parse_time(t) if isinstance(t, str) else t
    if v is None:
        raise ValueError('unreadable timestamp "%s"' % t)
    sec, us = _split(v)
    out = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec))
    f = ("%06d" % us).rstrip("0") if frac else ""
    return out + ("." + f if f else "") + "Z"


_OPS = ("=", "!=", "<", "<=", ">", ">=", "in", "is null", "is not null")


def _ident(s):
    if not isinstance(s, str) or not _IDENT.match(s):
        raise ValueError("invalid identifier %r" % (s,))


class Table:
    """Query builder over a declared table. Identifiers come from the
    declaration only; values are always bound. UPDATE and DELETE without a
    condition are refused. Every method returns a new builder."""

    def __init__(self, db, name, columns, where=(), order=(), limit=None, offset=0):
        _ident(name)
        if not columns:
            raise ValueError("table %s: no columns declared" % name)
        for c in columns:
            _ident(c)
        self._db, self._name, self._cols = db, name, tuple(columns)
        self._where, self._order, self._limit, self._offset = tuple(where), tuple(order), limit, offset

    def _copy(self, **kw):
        a = dict(where=self._where, order=self._order, limit=self._limit, offset=self._offset)
        a.update(kw)
        return Table(self._db, self._name, self._cols, **a)

    def _col(self, c):
        if c not in self._cols:
            raise ValueError("column %s is not declared on %s" % (c, self._name))
        return '"%s"' % c

    def where(self, col, value, op="="):
        op = op.lower()
        if op not in _OPS:
            raise ValueError("operator %s not allowed" % op)
        self._col(col)
        if op == "in" and (not isinstance(value, (list, tuple)) or not value or len(value) > MAX_IN):
            raise ValueError("IN needs 1 to %d values" % MAX_IN)
        return self._copy(where=self._where + ((col, op, value),))

    def order_by(self, col, direction="asc"):
        d = direction.lower()
        if d not in ("asc", "desc"):
            raise ValueError("direction must be asc or desc")
        return self._copy(order=self._order + ("%s %s" % (self._col(col), d.upper()),))

    def limit(self, n, offset=0):
        if not isinstance(n, int) or n < 1 or n > MAX_LIMIT or offset < 0:
            raise ValueError("limit must be 1..%d" % MAX_LIMIT)
        return self._copy(limit=n, offset=offset)

    def _conditions(self):
        if not self._where:
            return "", []
        parts, args = [], []
        for c, op, v in self._where:
            q = self._col(c)
            if op == "in":
                parts.append("%s IN (%s)" % (q, ", ".join("?" * len(v))))
                args.extend(v)
            elif op in ("is null", "is not null"):
                parts.append("%s %s" % (q, op.upper()))
            else:
                parts.append("%s %s ?" % (q, op))
                args.append(v)
        return " WHERE " + " AND ".join(parts), args

    def get(self, columns=()):
        sel = ", ".join(self._col(c) for c in (columns or self._cols))
        w, args = self._conditions()
        sql = 'SELECT %s FROM "%s"%s' % (sel, self._name, w)
        if self._order:
            sql += " ORDER BY " + ", ".join(self._order)
        if self._limit is not None:
            sql += " LIMIT %d OFFSET %d" % (self._limit, self._offset)
        return self._db.select(sql, args)

    def first(self):
        rows = self.limit(1).get()
        return rows[0] if rows else None

    def count(self):
        w, args = self._conditions()
        row = self._db.first('SELECT COUNT(*) AS n FROM "%s"%s' % (self._name, w), args)
        return int(row["n"]) if row else 0

    def insert(self, row):
        if not row:
            raise ValueError("nothing to insert")
        cols = ", ".join(self._col(c) for c in row)
        return self._db.exec('INSERT INTO "%s" (%s) VALUES (%s)' % (self._name, cols, ", ".join("?" * len(row))), list(row.values()))

    def update(self, values):
        if not self._where:
            raise RuntimeError("UPDATE without WHERE refused")
        if not values:
            raise ValueError("nothing to update")
        sets = ", ".join("%s = ?" % self._col(c) for c in values)
        w, args = self._conditions()
        return self._db.exec('UPDATE "%s" SET %s%s' % (self._name, sets, w), list(values.values()) + args)

    def delete(self):
        if not self._where:
            raise RuntimeError("DELETE without WHERE refused")
        w, args = self._conditions()
        return self._db.exec('DELETE FROM "%s"%s' % (self._name, w), args)
