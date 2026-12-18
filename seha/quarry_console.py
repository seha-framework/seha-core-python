"""Local database console started by `lode quarry`."""

import binascii
import datetime
import hmac
import os
import re
import secrets
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from .i18n import locale, t

COOKIE = "seha_quarry"
PAGE_SIZE = 50
SQL_ROWS = 500
TIMEOUT_S = 15
CSP = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
READ_VERBS = {"select", "show", "explain", "describe", "values"}

_SECRET = re.compile(r"(^|_)(password|passwd|hash|secret|token|key)(_|$)")
_IDENT = re.compile(r"[a-z_][a-z0-9_]*")
_PG_TYPE = re.compile(r"_?[a-z][a-z0-9_]{0,62}")

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarry", "quarry.css"), encoding="utf-8") as _f:
    CSS = _f.read()


class QuarryError(Exception):
    pass


def is_secret(name):
    return bool(_SECRET.search(name))


def valid_ident(name):
    return bool(_IDENT.fullmatch(name)) and len(name) <= 63


def e(v):
    s = "" if v is None else str(v)
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&#34;").replace("'", "&#39;"))


def same(a, b):
    return bool(a) and hmac.compare_digest(a.encode(), b.encode())


class Column:
    def __init__(self, name, type_, nullable, default, primary, pg_type=""):
        self.name, self.type, self.nullable, self.default, self.primary = name, type_, nullable, default, primary
        self.pg_type = pg_type
        self.secret = is_secret(name)


class Table:
    def __init__(self, name):
        self.name, self.columns, self.rows = name, [], 0
        self.read_only = name.startswith("seha_")

    def pk(self):
        keys = [c.name for c in self.columns if c.primary]
        return keys[0] if len(keys) == 1 else ""

    def col(self, name):
        return next((c for c in self.columns if c.name == name), None)

    def has_secrets(self):
        return any(c.secret for c in self.columns)


class Cell:
    def __init__(self, text="", null=False):
        self.text, self.null = text, null


def display(v, limit):
    if v is None:
        return Cell(null=True)
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        try:
            s = b.decode("utf-8")
        except UnicodeDecodeError:
            s = "0x" + binascii.hexlify(b).decode()
    elif isinstance(v, datetime.datetime):
        if v.tzinfo is not None:
            v = v.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        s = v.strftime("%Y-%m-%d %H:%M:%S.%f")
    elif isinstance(v, bool):
        s = "1" if v else "0"
    else:
        s = str(v)
    if limit > 0 and len(s) > limit:
        return Cell(s[:limit] + "…")
    return Cell(s)


class Console:
    """The database side: one connection, the dialect of its driver."""

    def __init__(self, db):
        self.db = db
        self.driver = db.driver
        conn = db.raw()
        if self.driver == "sqlite":
            self._deadline = 0.0
            conn.set_progress_handler(lambda: 1 if self._deadline and time.monotonic() > self._deadline else 0, 10000)
        elif self.driver == "mysql":
            cur = conn.cursor()
            try:
                cur.execute("SET SESSION max_execution_time = %d" % (TIMEOUT_S * 1000))
            except Exception:  # noqa: BLE001 - MariaDB uses max_statement_time
                cur.execute("SET SESSION max_statement_time = %d" % TIMEOUT_S)
        elif self.driver == "postgres":
            conn.cursor().execute("SET statement_timeout = %d" % (TIMEOUT_S * 1000))

    def quote(self, name):
        return '"' + name + '"'

    def ph(self, n):
        return "?" if self.driver == "sqlite" else "%s"

    def query(self, sql, params=()):
        """Runs a statement; returns (column names, rows as tuples, rowcount)."""
        cur = self.db.raw().cursor()
        if self.driver == "sqlite":
            self._deadline = time.monotonic() + TIMEOUT_S
        try:
            if params:
                cur.execute(sql, tuple(params))
            elif self.driver == "mysql":
                cur.execute(sql, None)
            else:
                cur.execute(sql)
            cols = [d[0] for d in cur.description] if cur.description else []
            rows = [tuple(r) for r in cur.fetchall()] if cur.description else []
            return cols, rows, cur.rowcount
        except QuarryError:
            raise
        except Exception as ex:  # noqa: BLE001 - shown to the developer
            raise QuarryError(str(ex).strip() or type(ex).__name__) from None
        finally:
            self._deadline = 0.0
            cur.close()

    def tables(self):
        q = {"sqlite": "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
             "postgres": "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() "
                         "AND table_type = 'BASE TABLE' ORDER BY 1",
             "mysql": "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() "
                      "AND TABLE_TYPE = 'BASE TABLE' ORDER BY 1"}.get(self.driver)
        if q is None:
            raise QuarryError("quarry does not support %s" % self.driver)
        return [str(r[0]) for r in self.query(q)[1] if valid_ident(str(r[0]))]

    def describe(self, name):
        if not valid_ident(name):
            raise QuarryError("invalid table name")
        tb = Table(name)
        if self.driver == "sqlite":
            for r in self.query("PRAGMA table_info(" + self.quote(name) + ")")[1]:
                tb.columns.append(Column(r[1], r[2] or "", r[3] == 0, "" if r[4] is None else str(r[4]), r[5] > 0))
        elif self.driver == "postgres":
            sql = ("SELECT c.column_name, c.data_type, c.udt_name, c.is_nullable, COALESCE(c.column_default, ''), "
                   "EXISTS (SELECT 1 FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage k "
                   "ON tc.constraint_name = k.constraint_name AND tc.table_schema = k.table_schema AND tc.table_name = k.table_name "
                   "WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = c.table_schema AND tc.table_name = c.table_name "
                   "AND k.column_name = c.column_name) "
                   "FROM information_schema.columns c WHERE c.table_schema = current_schema() AND c.table_name = %s "
                   "ORDER BY c.ordinal_position")
            for r in self.query(sql, (name,))[1]:
                tb.columns.append(Column(r[0], r[1], r[3] == "YES", r[4], bool(r[5]), r[2]))
        elif self.driver == "mysql":
            sql = ("SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COLUMN_KEY "
                   "FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s ORDER BY ORDINAL_POSITION")
            for r in self.query(sql, (name,))[1]:
                tb.columns.append(Column(_s(r[0]), _s(r[1]), _s(r[2]) == "YES", _s(r[3]), _s(r[4]) == "PRI"))
        else:
            raise QuarryError("quarry does not support %s" % self.driver)
        if not tb.columns:
            raise QuarryError("unknown table")
        for c in tb.columns:
            if not valid_ident(c.name):
                raise QuarryError("table %s: column names outside [a-z_][a-z0-9_]* are not supported" % name)
        tb.rows = int(self.query("SELECT COUNT(*) FROM " + self.quote(name))[1][0][0])
        return tb

    def param(self, c, n):
        p = self.ph(n)
        if self.driver != "postgres":
            return p
        if not _PG_TYPE.fullmatch(c.pg_type):
            raise QuarryError("column %s: unsupported type" % c.name)
        return "CAST(" + p + " AS " + c.pg_type + ")"

    def key_expr(self, col, n):
        if self.driver == "postgres":
            return "CAST(" + self.quote(col) + " AS text) = " + self.ph(n)
        return self.quote(col) + " = " + self.ph(n)

    def text_cast(self, col):
        if self.driver == "mysql":
            return "CAST(" + self.quote(col) + " AS CHAR)"
        return "CAST(" + self.quote(col) + " AS TEXT)"

    def name(self):
        if self.driver == "postgres":
            return str(self.query("SELECT current_database()")[1][0][0])
        if self.driver == "mysql":
            return str(self.query("SELECT DATABASE()")[1][0][0])
        return getattr(self.db, "path", "sqlite")


def _s(v):
    return v.decode() if isinstance(v, (bytes, bytearray)) else ("" if v is None else str(v))


def single(q):
    """Trims a trailing semicolon and refuses a second statement."""
    q = q.strip()
    if q.endswith(";"):
        q = q[:-1].strip()
    quote = ""
    for c in q:
        if quote:
            if c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c == ";":
            raise QuarryError(t("One statement at a time."))
    if not q:
        raise QuarryError(t("Write a statement."))
    return q


def verb(q):
    f = q.split()
    return f[0].lstrip("(").lower() if f else ""


# ── HTML ────────────────────────────────────────────────────────────────

def layout(v, body):
    nav = "".join('<a class="mono %s" href="/t/%s">%s</a>' % ("on" if v["current"] == n else "", e(n), e(n))
                  for n in v["tables"])
    return ('<!doctype html>\n<html lang="%s"><head><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width,initial-scale=1">\n<title>%s · quarry</title><link rel="stylesheet" '
            'href="/quarry.css"></head>\n<body><header><a class="brand" href="/">lode quarry</a><span class="mono">%s'
            '</span><span class="mono">%s</span><span class="local">%s</span></header>\n<div class="frame"><nav>'
            '<a href="/sql" class="%s">%s</a><h2>%s</h2>\n%s</nav>\n<main><h1>%s</h1>%s%s%s</main></div></body></html>'
            % (e(locale()), e(v["title"]), e(v["engine"]), e(v["database"]), e(t("local only")),
               "on" if v["current"] == "/sql" else "", e(t("SQL console")), e(t("Tables")), nav, e(v["title"]),
               '<p class="notice">%s</p>' % e(v["notice"]) if v.get("notice") else "",
               '<p class="error mono">%s</p>' % e(v["error"]) if v.get("error") else "", body))


def tabs(tb):
    tag = ""
    if tb.read_only:
        tag = '<span class="tag">%s</span>' % e(t("read-only"))
    elif not tb.pk():
        tag = '<span class="tag">%s</span>' % e(t("no single primary key: read-only"))
    return '<p class="tabs"><a href="/t/%s">%s</a><a href="/t/%s/structure">%s</a>%s</p>' % (
        e(tb.name), e(t("Data")), e(tb.name), e(t("Structure")), tag)


def cell_html(c):
    return '<td class="mono">%s</td>' % ('<span class="null">NULL</span>' if c.null else e(c.text))


def page_home(list_):
    rows = "".join('<tr><td class="mono"><a href="/t/%s">%s</a></td><td class="num mono">%d</td>'
                   '<td class="num mono">%d</td><td>%s</td></tr>'
                   % (e(tb.name), e(tb.name), tb.rows, len(tb.columns),
                      '<span class="tag">%s</span>' % e(t("read-only")) if tb.read_only else "") for tb in list_)
    return ('<table><thead><tr><th>%s</th><th class="num">%s</th><th>%s</th><th></th></tr></thead><tbody>\n%s\n'
            '</tbody></table>' % (e(t("Table")), e(t("Rows")), e(t("Columns")), rows))


def page_browse(b):
    tb = b["t"]
    editable = not tb.read_only and tb.pk()
    opts = "".join('<option value="%s" %s>%s</option>' % (e(c.name), "selected" if b["filter_col"] == c.name else "",
                                                          e(c.name)) for c in b["cols"])
    hidden = ('<input type="hidden" name="sort" value="%s"><input type="hidden" name="dir" value="%s">'
              % (e(b["sort"]), e(b["dir"]))) if b["sort"] else ""
    out = (tabs(tb) + '\n<form class="bar" method="get"><label>%s <select name="col">%s</select></label>\n'
           '<input name="q" value="%s" placeholder="%s">%s\n<button>%s</button>%s\n<span class="grow"></span>'
           '<span class="mute mono">%d %s</span>%s</form>\n'
           % (e(t("Filter")), opts, e(b["q"]), e(t("contains")), hidden, e(t("Apply")),
              '<a href="/t/%s">%s</a>' % (e(tb.name), e(t("Clear"))) if b["q"] else "",
              b["matched"], e(t("rows")),
              '<a class="primary" href="/t/%s/edit">%s</a>' % (e(tb.name), e(t("New row"))) if editable else ""))
    if b["rows"]:
        heads = ""
        for c in b["cols"]:
            d = "desc" if b["sort"] == c.name and b["dir"] == "asc" else "asc"
            qs = {"sort": c.name, "dir": d}
            if b["q"]:
                qs.update(col=b["filter_col"], q=b["q"])
            arrow = (" ↑" if b["dir"] == "asc" else " ↓") if b["sort"] == c.name else ""
            heads += '<th><a href="?%s">%s%s</a></th>' % (e(urllib.parse.urlencode(qs)), e(c.name), arrow)
        body = ""
        for i, row in enumerate(b["rows"]):
            lead = ('<td><a href="/t/%s/edit?%s">%s</a></td>' % (
                e(tb.name), e(urllib.parse.urlencode({"pk": b["keys"][i]})), e(t("Edit")))) if editable else ""
            body += "<tr>" + lead + "".join(cell_html(c) for c in row) + "</tr>"
        out += ('<div class="scroll"><table><thead><tr>%s%s</tr></thead><tbody>\n%s\n</tbody></table></div>\n'
                '<p class="pager">%s<span class="mono">%d / %d</span>%s</p>\n'
                % ("<th></th>" if editable else "", heads, body,
                   '<a href="%s">%s</a>' % (e(b["prev"]), e(t("Previous"))) if b["prev"] else "",
                   b["page"], b["pages"], '<a href="%s">%s</a>' % (e(b["next"]), e(t("Next"))) if b["next"] else ""))
    else:
        out += '<p class="mute">%s</p>' % e(t("No rows."))
    if tb.has_secrets():
        out += '<p class="mute">%s</p>' % e(t("Secret columns are hidden."))
    return out


def page_structure(tb):
    rows = "".join('<tr><td class="mono">%s</td><td class="mono">%s</td><td>%s</td><td class="mono">%s</td><td>%s</td>'
                   '<td>%s</td></tr>' % (e(c.name), e(c.type), e(t("yes") if c.nullable else t("no")), e(c.default),
                                         '<span class="tag">PK</span>' if c.primary else "",
                                         '<span class="tag">%s</span>' % e(t("hidden")) if c.secret else "")
                   for c in tb.columns)
    return (tabs(tb) + '<table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th></th></tr>'
            '</thead><tbody>\n%s\n</tbody></table>' % (e(t("Column")), e(t("Type")), e(t("Null")), e(t("Default")),
                                                       e(t("Key")), rows))


def page_edit(b, csrf):
    tb = b["t"]
    out = tabs(tb) + ('<form method="post" class="edit"><input type="hidden" name="_csrf" value="%s">'
                      '<input type="hidden" name="pk" value="%s">\n' % (e(csrf), e(b["key"])))
    for f in b["fields"]:
        c = f["col"]
        out += '<div class="row"><label class="mono" for="v_%s">%s</label><span class="mute mono">%s</span>\n' % (
            e(c.name), e(c.name), e(c.type))
        if not b["new"] and c.primary:
            out += '<span class="mono">%s</span>' % e(f["value"])
        else:
            out += '<textarea id="v_%s" name="v_%s" rows="1">\n%s</textarea>' % (e(c.name), e(c.name), e(f["value"]))
            if c.nullable:
                out += '<label class="nul"><input type="checkbox" name="null_%s" value="1" %s> NULL</label>' % (
                    e(c.name), "checked" if f["null"] else "")
        out += "\n"
        if not b["new"]:
            out += '<input type="hidden" name="o_%s" value="%s">' % (e(c.name), e(f["value"]))
            if f["null"]:
                out += '<input type="hidden" name="onull_%s" value="1">' % e(c.name)
        out += "</div>"
    out += '\n<div class="actions"><button class="primary">%s</button>%s<a href="/t/%s">%s</a></div></form>\n' % (
        e(t("Save")), "" if b["new"] else '<a class="danger" href="/t/%s/delete?%s">%s</a>' % (
            e(tb.name), e(urllib.parse.urlencode({"pk": b["key"]})), e(t("Delete"))), e(tb.name), e(t("Cancel")))
    if b["new"]:
        out += '<p class="mute">%s</p>' % e(t("Empty fields take the column default."))
    if tb.has_secrets():
        out += '<p class="mute">%s</p>' % e(t("Secret columns are hidden."))
    return out


def page_delete(b, csrf):
    tb = b["t"]
    rows = "".join('<tr><td class="mono">%s</td><td class="mono">%s</td></tr>' % (
        e(f["col"].name), "NULL" if f["null"] else e(f["value"])) for f in b["fields"])
    pk = e(urllib.parse.urlencode({"pk": b["key"]}))
    return (tabs(tb) + '<p>%s</p><table><tbody>%s</tbody></table>\n<form method="post" class="actions">'
            '<input type="hidden" name="_csrf" value="%s"><input type="hidden" name="pk" value="%s">'
            '<button class="danger">%s</button><a href="/t/%s/edit?%s">%s</a></form>'
            % (e(t("Delete this row? This cannot be undone.")), rows, e(csrf), e(b["key"]), e(t("Delete")),
               e(tb.name), pk, e(t("Cancel"))))


def page_sql(b, csrf):
    out = ('<form method="post" class="sql"><input type="hidden" name="_csrf" value="%s"><textarea name="q" rows="6" '
           'class="mono" spellcheck="false">\n%s</textarea>\n<div class="actions"><button class="primary">%s</button>'
           '<label><input type="checkbox" name="write" value="1" %s> %s</label></div></form>\n'
           % (e(csrf), e(b["query"]), e(t("Run")), "checked" if b["write"] else "",
              e(t("I confirm this statement can change data"))))
    if b["ran"]:
        out += '<p class="mute mono">%s%s</p>\n' % (
            e(b["took"]), "" if b["cols"] else " · %d %s" % (b["affected"], e(t("rows affected"))))
    if b["cols"]:
        out += ('<div class="scroll"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>'
                % ("".join('<th class="mono">%s</th>' % e(c) for c in b["cols"]),
                   "".join("<tr>" + "".join(cell_html(c) for c in row) + "</tr>" for row in b["rows"])))
        if b["more"]:
            out += '<p class="mute">%s</p>' % e(t("First %d rows shown.") % SQL_ROWS)
    return out


# ── Server ──────────────────────────────────────────────────────────────

class Server:
    def __init__(self, console, database, log=sys.stderr):
        self.c, self.database, self.log = console, database, log
        self.link, self.session, self.csrf = secrets.token_hex(32), secrets.token_hex(32), secrets.token_hex(32)
        self.port = 0
        self.httpd = None

    def listen(self, port):
        srv = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):
                srv.dispatch(self, "GET")

            def do_POST(self):
                srv.dispatch(self, "POST")

        self.httpd = HTTPServer(("127.0.0.1", port), Handler)
        self.httpd.timeout = 30
        self.port = self.httpd.server_address[1]
        self.origin = "http://127.0.0.1:%d" % self.port
        self.hosts = {"127.0.0.1:%d" % self.port, "localhost:%d" % self.port}
        return self.origin + "/?k=" + self.link

    def serve(self):
        try:
            self.httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.httpd.server_close()

    # responses

    def send(self, h, status, body, ctype="text/html; charset=utf-8", extra=()):
        data = body.encode("utf-8")
        h.send_response(status)
        for k, v in (("Content-Security-Policy", CSP), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")) + tuple(extra):
            h.send_header(k, v)
        h.send_header("Content-Type", ctype)
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)

    def error(self, h, status, msg):
        self.send(h, status, msg + "\n", "text/plain; charset=utf-8")

    def redirect(self, h, target, extra=()):
        self.send(h, 303, "", "text/plain; charset=utf-8", (("Location", target),) + tuple(extra))

    def render(self, h, v, body):
        v.setdefault("current", "")
        v["engine"], v["database"] = self.c.driver, self.database
        if "tables" not in v:
            try:
                v["tables"] = self.c.tables()
            except QuarryError:
                v["tables"] = []
        self.send(h, 422 if v.get("error") else 200, layout(v, body))

    # routing and access

    def dispatch(self, h, method):
        u = urllib.parse.urlsplit(h.path)
        path, query = u.path, urllib.parse.parse_qs(u.query)
        q = lambda k: query.get(k, [""])[0]  # noqa: E731
        if h.headers.get("Host", "") not in self.hosts:
            return self.error(h, 403, t("Host refused."))
        if q("k") and path == "/" and method == "GET":
            ok = same(q("k"), self.link)
            if ok:
                self.link = ""
            if not ok:
                return self.error(h, 403, t("This link was already used. Restart lode quarry for a new one."))
            return self.redirect(h, "/", (("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Strict" % (COOKIE, self.session)),))
        cookies = {}
        for part in h.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            cookies.setdefault(k, v)
        if not same(cookies.get(COOKIE, ""), self.session):
            return self.error(h, 403, t("Open the link printed by lode quarry."))
        form = {}
        if method == "POST":
            o = h.headers.get("Origin", "")
            site = h.headers.get("Sec-Fetch-Site", "")
            if (o and o != self.origin) or (site and site != "same-origin"):
                return self.error(h, 403, t("Origin refused."))
            n = int(h.headers.get("Content-Length") or 0)
            if n > 4 << 20:
                return self.error(h, 413, "request body too large")
            raw = h.rfile.read(n).decode("utf-8", "replace")
            form = {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
            if not same(form.get("_csrf", ""), self.csrf):
                return self.error(h, 403, t("Form expired. Reload the page."))
        f = lambda k: form.get(k, "")  # noqa: E731
        m = re.fullmatch(r"/t/([^/]+)(/structure|/edit|/delete)?", path)
        if path == "/" and method == "GET":
            return self.home(h)
        if path == "/quarry.css" and method == "GET":
            return self.send(h, 200, CSS, "text/css; charset=utf-8")
        if path == "/sql":
            return self.sql_form(h) if method == "GET" else self.sql_run(h, f)
        if m:
            name, part = urllib.parse.unquote(m.group(1)), m.group(2) or ""
            if part == "" and method == "GET":
                return self.browse(h, name, q)
            if part == "/structure" and method == "GET":
                return self.structure(h, name)
            if part == "/edit":
                return self.edit_form(h, name, q) if method == "GET" else self.save(h, name, f)
            if part == "/delete":
                return self.delete_form(h, name, q) if method == "GET" else self.delete(h, name, f)
        if path in ("/", "/quarry.css") or m:
            return self.error(h, 405, "Method Not Allowed")
        return self.error(h, 404, "404 page not found")

    def table(self, h, name):
        try:
            if name in self.c.tables():
                return self.c.describe(name)
        except QuarryError:
            pass
        self.error(h, 404, t("Unknown table."))
        return None

    def editable(self, h, tb):
        if tb.read_only:
            self.error(h, 403, t("SEHA tables are read-only here."))
        elif not tb.pk():
            self.error(h, 403, t("Editing needs a single-column primary key."))
        else:
            return True
        return False

    # pages

    def home(self, h):
        err, list_ = "", []
        try:
            list_ = [self.c.describe(n) for n in self.c.tables()]
        except QuarryError as ex:
            err = str(ex)
        self.render(h, {"title": t("Tables"), "tables": [x.name for x in list_], "error": err}, page_home(list_))

    def browse(self, h, name, q):
        tb = self.table(h, name)
        if tb is None:
            return
        c = self.c
        b = {"t": tb, "page": 1, "dir": "asc", "sort": "", "filter_col": "", "q": "", "rows": [], "keys": [],
             "prev": "", "next": "", "matched": 0, "pages": 1, "cols": [x for x in tb.columns if not x.secret]}
        err = ""
        try:
            try:
                p = int(q("page"))
                if 1 < p < 1_000_000:
                    b["page"] = p
            except ValueError:
                pass
            if q("dir") == "desc":
                b["dir"] = "desc"
            sc = tb.col(q("sort"))
            if sc is not None and not sc.secret:
                b["sort"] = sc.name
            pk = tb.pk()
            where, args = "", []
            fc = tb.col(q("col"))
            if fc is not None and not fc.secret and q("q") != "":
                b["filter_col"], b["q"] = fc.name, q("q")
                esc = b["q"].replace("!", "!!").replace("%", "!%").replace("_", "!_")
                where = " WHERE " + c.text_cast(fc.name) + " LIKE " + c.ph(1) + " ESCAPE '!'"
                args.append("%" + esc + "%")
            b["matched"] = int(c.query("SELECT COUNT(*) FROM " + c.quote(tb.name) + where, args)[1][0][0])
            b["pages"] = max(1, (b["matched"] + PAGE_SIZE - 1) // PAGE_SIZE)
            order = ""
            if b["sort"]:
                order = " ORDER BY " + c.quote(b["sort"]) + " " + b["dir"].upper()
                if pk and pk != b["sort"]:
                    order += ", " + c.quote(pk)
            elif pk:
                order = " ORDER BY " + c.quote(pk)
            key_at = next((i for i, x in enumerate(b["cols"]) if x.name == pk), -1)
            if b["cols"]:
                sel = ", ".join(c.quote(x.name) for x in b["cols"])
                rows = c.query("SELECT " + sel + " FROM " + c.quote(tb.name) + where + order +
                               " LIMIT %d OFFSET %d" % (PAGE_SIZE, (b["page"] - 1) * PAGE_SIZE), args)[1]
                b["rows"] = [[display(v, 80) for v in r] for r in rows]
                if key_at >= 0:
                    b["keys"] = [r[key_at].text for r in b["rows"]]

            def link(page):
                u = {"page": str(page)}
                if b["sort"]:
                    u.update(sort=b["sort"], dir=b["dir"])
                if b["q"]:
                    u.update(col=b["filter_col"], q=b["q"])
                return "?" + urllib.parse.urlencode(sorted(u.items()))
            if b["page"] > 1:
                b["prev"] = link(b["page"] - 1)
            if b["page"] < b["pages"]:
                b["next"] = link(b["page"] + 1)
        except QuarryError as ex:
            err = str(ex)
        self.render(h, {"title": name, "current": name, "error": err}, page_browse(b))

    def structure(self, h, name):
        tb = self.table(h, name)
        if tb is not None:
            self.render(h, {"title": tb.name, "current": tb.name}, page_structure(tb))

    def load_row(self, tb, key):
        c = self.c
        cols = [x for x in tb.columns if not x.secret]
        rows = c.query("SELECT " + ", ".join(c.quote(x.name) for x in cols) + " FROM " + c.quote(tb.name) +
                       " WHERE " + c.key_expr(tb.pk(), 1), (key,))[1]
        if len(rows) != 1:
            raise QuarryError(t("Row not found."))
        return [{"col": x, "value": display(v, 0).text, "null": v is None} for x, v in zip(cols, rows[0])]

    def edit_form(self, h, name, q):
        tb = self.table(h, name)
        if tb is None or not self.editable(h, tb):
            return
        b = {"t": tb, "key": q("pk"), "new": q("pk") == "", "fields": []}
        err = ""
        if b["new"]:
            b["fields"] = [{"col": x, "value": "", "null": False} for x in tb.columns if not x.secret]
        else:
            try:
                b["fields"] = self.load_row(tb, b["key"])
            except QuarryError as ex:
                err = str(ex)
        self.render(h, {"title": name, "current": name, "error": err,
                        "notice": t("Saved.") if q("saved") == "1" else ""}, page_edit(b, self.csrf))

    def save(self, h, name, f):
        tb = self.table(h, name)
        if tb is None or not self.editable(h, tb):
            return
        c = self.c
        b = {"t": tb, "key": f("pk"), "new": f("pk") == "", "fields": []}
        pk = tb.pk()
        cols, vals, args = [], [], []
        target = ""
        try:
            for x in tb.columns:
                if x.secret:
                    continue
                fl = {"col": x, "value": f("v_" + x.name), "null": f("null_" + x.name) == "1"}
                b["fields"].append(fl)
                if b["new"]:
                    if not fl["null"] and fl["value"] == "":
                        continue
                else:
                    if x.name == pk:
                        continue
                    was_null = f("onull_" + x.name) == "1"
                    if fl["null"] == was_null and (fl["null"] or fl["value"] == f("o_" + x.name)):
                        continue
                vals.append(c.param(x, len(args) + 1))
                cols.append(c.quote(x.name))
                args.append(None if fl["null"] else fl["value"])
            if b["new"]:
                if not cols:
                    raise QuarryError(t("Fill at least one field."))
                c.query("INSERT INTO " + c.quote(tb.name) + " (" + ", ".join(cols) + ") VALUES (" + ", ".join(vals) + ")",
                        args)
                self.log.write(t("quarry: row added to %s\n") % tb.name)
                key = f("v_" + pk)
                target = ("/t/" + tb.name + "/edit?" + urllib.parse.urlencode({"pk": key, "saved": "1"})) if key \
                    else "/t/" + tb.name
            else:
                target = "/t/" + tb.name + "/edit?" + urllib.parse.urlencode({"pk": b["key"], "saved": "1"})
                if cols:
                    args.append(b["key"])
                    n = c.query("UPDATE " + c.quote(tb.name) + " SET " +
                                ", ".join(a + " = " + v for a, v in zip(cols, vals)) +
                                " WHERE " + c.key_expr(pk, len(args)), args)[2]
                    if n > 1:
                        raise QuarryError("more than one row updated")
                    self.log.write(t("quarry: row %s updated in %s\n") % (b["key"], tb.name))
        except QuarryError as ex:
            return self.render(h, {"title": name, "current": name, "error": str(ex)}, page_edit(b, self.csrf))
        self.redirect(h, target)

    def delete_form(self, h, name, q):
        tb = self.table(h, name)
        if tb is None or not self.editable(h, tb):
            return
        b = {"t": tb, "key": q("pk"), "fields": []}
        err = ""
        try:
            b["fields"] = self.load_row(tb, b["key"])
        except QuarryError as ex:
            err = str(ex)
        self.render(h, {"title": name, "current": name, "error": err}, page_delete(b, self.csrf))

    def delete(self, h, name, f):
        tb = self.table(h, name)
        if tb is None or not self.editable(h, tb):
            return
        c = self.c
        try:
            n = c.query("DELETE FROM " + c.quote(tb.name) + " WHERE " + c.key_expr(tb.pk(), 1), (f("pk"),))[2]
            if n == 0:
                raise QuarryError(t("Row not found."))
            self.log.write(t("quarry: row %s deleted from %s\n") % (f("pk"), tb.name))
        except QuarryError as ex:
            return self.render(h, {"title": name, "current": name, "error": str(ex)},
                               '<p><a href="/">%s</a></p>' % e(t("Tables")))
        self.redirect(h, "/t/" + tb.name)

    def sql_form(self, h):
        b = {"query": "", "write": False, "cols": [], "rows": [], "more": False, "affected": 0, "ran": False, "took": ""}
        self.render(h, {"title": "SQL", "current": "/sql"}, page_sql(b, self.csrf))

    def sql_run(self, h, f):
        b = {"query": f("q"), "write": f("write") == "1", "cols": [], "rows": [], "more": False, "affected": 0,
             "ran": False, "took": ""}
        err = ""
        try:
            q = single(b["query"])
            if verb(q) not in READ_VERBS and not b["write"]:
                raise QuarryError(t("This statement can change data: tick the confirmation box."))
            start = time.monotonic()
            try:
                cols, rows, n = self.c.query(q)
                if verb(q) in READ_VERBS:
                    b["cols"] = cols
                    b["more"] = len(rows) > SQL_ROWS
                    b["rows"] = [[display(v, 500) for v in r] for r in rows[:SQL_ROWS]]
                else:
                    b["affected"] = max(n, 0)
                    self.log.write(t("quarry: SQL statement run (%s)\n") % verb(q))
                b["ran"] = True
            finally:
                b["took"] = "%dms" % round((time.monotonic() - start) * 1000)
        except QuarryError as ex:
            err = str(ex)
        self.render(h, {"title": "SQL", "current": "/sql", "error": err}, page_sql(b, self.csrf))
