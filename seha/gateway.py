"""The HTTP gateway: contract routing, security headers, CORS, rate limits,
authentication, scopes, CSRF, strict input and output validation, envelope.
Same behaviour as the Go and PHP gateways; a route without a handler refuses the start."""

import importlib.util
import ipaddress
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from urllib.parse import unquote_to_bytes

from . import data, i18n, schema, strictjson, toml, welcome_page
from .config import Config
from .contract import Contract, is_api_path
from .log import Logger
from .pages import PagesMixin
from .i18n import t
from .unit import Request, UnitError

CATALOG = {
    "request.malformed": ("SEHA-REQ-0001", 400, "Malformed request."),
    "request.param_repeated": ("SEHA-REQ-0002", 400, "Repeated query parameter."),
    "request.method_denied": ("SEHA-REQ-0003", 405, "Method not allowed on this resource."),
    "request.too_large": ("SEHA-REQ-0004", 413, "Request body too large."),
    "request.media_type": ("SEHA-REQ-0005", 415, "Unsupported content type."),
    "auth.missing": ("SEHA-AUTH-0001", 401, "Authentication required."),
    "auth.invalid": ("SEHA-AUTH-0002", 401, "Invalid authentication."),
    "auth.expired": ("SEHA-AUTH-0003", 401, "Authentication expired."),
    "auth.revoked": ("SEHA-AUTH-0004", 401, "Authentication revoked."),
    "authz.scope_missing": ("SEHA-AUTHZ-0001", 403, "Insufficient rights."),
    "csrf.invalid": ("SEHA-CSRF-0001", 403, "Invalid CSRF token."),
    "cors.origin_denied": ("SEHA-CORS-0001", 403, "Origin not allowed."),
    "resource.not_found": ("SEHA-RES-0001", 404, "Resource not found."),
    "resource.conflict": ("SEHA-RES-0002", 409, "Conflict with the state of the resource."),
    "idempotency.mismatch": ("SEHA-IDEM-0001", 409, "Idempotency key already used for another request."),
    "input.invalid": ("SEHA-VAL-0001", 422, "The request contains invalid fields."),
    "rate.exceeded": ("SEHA-RATE-0001", 429, "Request rate limit exceeded."),
    "system.fault": ("SEHA-SYS-0001", 500, "Internal error."),
    "system.unavailable": ("SEHA-SYS-0002", 503, "Service temporarily unavailable."),
}
CORS_HEADERS = ("authorization", "content-type", "idempotency-key", "seha-csrf")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_BAD_QUERY = re.compile(r"%(?![0-9A-Fa-f]{2})|;")


class GatewayError(Exception):
    """An error answered with the catalogue entry of its kind."""

    def __init__(self, kind, message="", fields=None, retry_after=0, cause=None):
        super().__init__(message)
        self.kind, self.message = kind, message
        self.fields, self.retry_after, self.cause = fields or [], retry_after, cause

    @classmethod
    def wrap(cls, e):
        if isinstance(e, cls):
            return e
        if isinstance(e, UnitError):
            return cls(e.kind, "" if e.message == e.kind else e.message, fields=e.fields, cause=e)
        return cls("system.fault", cause=e)


class Principal:
    __slots__ = ("subject", "scopes", "token_id", "expires_at")

    def __init__(self, subject, scopes, token_id, expires_at):
        self.subject, self.scopes, self.token_id, self.expires_at = subject, list(scopes), token_id, expires_at

    def has_scope(self, s):
        return s in self.scopes


class HttpRequest:
    """An HTTP request, independent of the server (tests build it directly). Header names are lower case."""

    def __init__(self, method, target, headers, body=b"", remote_addr="", body_too_large=False):
        self.method, self.target, self.headers = method, target, headers
        self.body, self.remote_addr, self.body_too_large = body, remote_addr, body_too_large

    @classmethod
    def from_environ(cls, env, body_limit):
        headers = {}
        for k, v in env.items():
            if k.startswith("HTTP_") and isinstance(v, str):
                headers.setdefault(k[5:].lower().replace("_", "-"), []).append(v)
        for k, name in (("CONTENT_TYPE", "content-type"), ("CONTENT_LENGTH", "content-length")):
            if env.get(k):
                headers[name] = [env[k]]
        try:
            length = int(env.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = -1
        body, too_large = b"", False
        if length < 0:
            too_large = True
        elif length > body_limit:
            too_large = True
        elif length > 0:
            body = env["wsgi.input"].read(length)
        target = env.get("RAW_URI") or env.get("REQUEST_URI") or _rebuild_target(env)
        return cls(env.get("REQUEST_METHOD", "GET").upper(), target, headers, body,
                   env.get("REMOTE_ADDR", ""), too_large)

    def header(self, name):
        v = self.headers.get(name.lower())
        return v[0] if v else ""

    def header_values(self, name):
        return self.headers.get(name.lower(), [])

    def path(self):
        return self.target.split("?", 1)[0]

    def query(self):
        """Query parameters in request order; None when the query string is malformed."""
        if "?" not in self.target:
            return {}
        out = {}
        for pair in self.target.split("?", 1)[1].split("&"):
            if pair == "":
                continue
            if _BAD_QUERY.search(pair):
                return None
            k, _, v = pair.partition("=")
            try:
                k = unquote_to_bytes(k.replace("+", " ")).decode("utf-8")
                v = unquote_to_bytes(v.replace("+", " ")).decode("utf-8")
            except UnicodeDecodeError:
                return None
            out.setdefault(k, []).append(v)
        return out

    def cookie(self, name):
        for line in self.header_values("cookie"):
            for part in line.split(";"):
                k, sep, v = part.strip().partition("=")
                if k == name and sep:
                    return v.strip('"')
        return None

    def has_cookies(self):
        return bool(self.header_values("cookie"))


def _rebuild_target(env):
    from urllib.parse import quote
    path = quote(env.get("PATH_INFO", "/").encode("latin-1").decode("utf-8", "surrogateescape")
                 .encode("utf-8", "surrogateescape"), safe="/%:@!$&'()*+,=-._~")
    q = env.get("QUERY_STRING", "")
    return path + ("?" + q if q else "")


class HttpResponse:
    def __init__(self):
        self.headers = []
        self.status = 200
        self.body = b""

    def set(self, name, value):
        self.remove(name)
        self.headers.append((name, value))

    def add(self, name, value):
        self.headers.append((name, value))

    def remove(self, name):
        self.headers = [h for h in self.headers if h[0].lower() != name.lower()]

    def get(self, name):
        for n, v in self.headers:
            if n.lower() == name.lower():
                return v
        return None

    def json(self, status, value):
        self.status = status
        try:
            self.body = (strictjson.encode(value) + "\n").encode("utf-8")
        except (TypeError, ValueError):
            self.status = 500
            self.body = ('{"ok":false,"error":{"code":"SEHA-SYS-0001","kind":"system.fault",'
                         '"message":' + strictjson.encode(t("Internal error.")) + '}}\n').encode("utf-8")
        self.set("Content-Type", "application/json; charset=utf-8")
        self.set("Content-Length", str(len(self.body)))


class State:
    """Rate counters and login lockouts, shared by every process of the gateway
    through a SQLite file under var/run (or memory in tests). Fixed windows."""

    LOCK_FREE = 5
    LOCK_MAX = 900
    LOCK_FORGET = 3600

    def __init__(self, path):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        self._db = sqlite3.connect(path, timeout=2.0, isolation_level=None, check_same_thread=False)
        self._mu = threading.Lock()
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode = WAL")
            os.chmod(path, 0o600)
        self._db.execute("CREATE TABLE IF NOT EXISTS hits (k TEXT PRIMARY KEY, win INTEGER NOT NULL, n INTEGER NOT NULL)")
        self._db.execute("CREATE TABLE IF NOT EXISTS locks (k TEXT PRIMARY KEY, fails INTEGER NOT NULL, "
                         "seen REAL NOT NULL, until REAL NOT NULL)")

    def _tx(self, fn):
        with self._mu:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                out = fn(self._db)
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")
            return out

    def hit(self, key, rate, now):
        win = int(now) // rate.period * rate.period

        def run(db):
            row = db.execute("SELECT win, n FROM hits WHERE k = ?", (key,)).fetchone()
            n = row[1] if row is not None and row[0] == win else 0
            allowed = n < rate.count
            if allowed:
                n += 1
                db.execute("INSERT INTO hits (k, win, n) VALUES (?, ?, ?) ON CONFLICT (k) DO UPDATE "
                           "SET win = excluded.win, n = excluded.n", (key, win, n))
            if secrets.randbelow(1000) == 0:
                db.execute("DELETE FROM hits WHERE win < ?", (int(now) - 86400,))
            return allowed, n

        allowed, n = self._tx(run)
        reset = max(1, int(math.ceil(win + rate.period - now)))
        return {"allowed": allowed, "remaining": max(0, rate.count - n), "reset": reset,
                "retry": 0 if allowed else reset}

    def lock_wait(self, key, now):
        with self._mu:
            row = self._db.execute("SELECT until FROM locks WHERE k = ?", (key,)).fetchone()
        return int(math.ceil(row[0] - now)) if row is not None and row[0] > now else 0

    def lock_fail(self, key, now):
        def run(db):
            row = db.execute("SELECT fails, seen FROM locks WHERE k = ?", (key,)).fetchone()
            fails = 0 if row is None or now - row[1] > self.LOCK_FORGET else row[0]
            fails += 1
            until = 0.0
            if fails >= self.LOCK_FREE:
                until = now + min(1 << min(fails - self.LOCK_FREE, 10), self.LOCK_MAX)
            db.execute("INSERT INTO locks (k, fails, seen, until) VALUES (?, ?, ?, ?) ON CONFLICT (k) DO UPDATE "
                       "SET fails = excluded.fails, seen = excluded.seen, until = excluded.until",
                       (key, fails, now, until))

        self._tx(run)

    def lock_reset(self, key):
        with self._mu:
            self._db.execute("DELETE FROM locks WHERE k = ?", (key,))


_CURSOR = re.compile(r"[A-Za-z0-9_.-]*")


def bad_page(p):
    """Checks a page set by a handler before it leaves the server."""
    limit = p.get("limit")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
        return "limit out of range 1..100"
    nxt = p.get("next", "")
    if not isinstance(nxt, str) or len(nxt) > 512 or not _CURSOR.fullmatch(nxt):
        return 'cursor outside base64url and "."'
    return None


class Call:
    """One validated call, given to a gateway handler."""

    def __init__(self, route, trace, params, query, input, client_ip, principal, http):
        self.route, self.trace, self.params, self.query = route, trace, params, query
        self.input, self.client_ip, self.principal, self.http = input, client_ip, principal, http
        self.cookies = []
        self.page = None
        self.list = None

    def paginate(self, next, limit):
        """Adds meta.page to the response: the page size and the cursor of the
        next page (empty on the last page)."""
        self.list = {"limit": limit} if next == "" else {"limit": limit, "next": next}

    def _set_list(self, p):
        self.list = p

    def input_dict(self):
        return self.input if isinstance(self.input, dict) else {}

    def request(self):
        """The same request object unit handlers receive."""
        p = self.principal
        r = Request.from_message({
            "op": self.route.handler, "trace": self.trace, "params": self.params, "query": self.query,
            "input": self.input,
            "principal": None if p is None else {"sub": p.subject, "scopes": list(p.scopes)},
        })
        r.bind_pager(self._set_list)
        if self.page is not None:
            r.bind_page(self.sign_in, self.sign_out)
        return r

    def sign_in(self, email, password):
        """Checks the credentials and opens a page session, closing the one the
        request carried. Bad credentials come back as a form error on the field
        "password". Page routes only."""
        if self.page is None or self.page[0] is None:
            raise RuntimeError("SignIn is only available on page routes with page sessions")
        ps, value = self.page
        try:
            sub = ps.page_verify(self.client_ip, email, password)
        except GatewayError as e:
            if e.kind == "auth.invalid":
                raise GatewayError("input.invalid", fields=[{"path": "/password", "rule": "credentials"}]) from None
            raise
        if value:
            ps.page_close(value)
        value = ps.page_open(sub)
        self.page = (ps, value)
        self.set_cookie("__Host-seha_page=%s; Path=/; HttpOnly; Secure; SameSite=Lax" % value)

    def sign_out(self):
        """Closes the page session of the request, if any."""
        if self.page is None or self.page[0] is None:
            raise RuntimeError("SignOut is only available on page routes with page sessions")
        ps, value = self.page
        if value:
            ps.page_close(value)
            self.page = (ps, "")
        self.set_cookie("__Host-seha_page=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")

    def set_cookie(self, value):
        self.cookies.append(value)


def trace(now):
    """128-bit trace: 48-bit milliseconds then random, as 26 Crockford base32 characters."""
    n = ((int(math.floor(now * 1000)) & 0xFFFFFFFFFFFF) << 80) | int.from_bytes(secrets.token_bytes(10), "big")
    return "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in range(25, -1, -1))


def base_headers(res):
    """Headers that do not depend on the configuration, also sent when the gateway cannot start."""
    res.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
    res.set("X-Frame-Options", "DENY")
    res.set("X-Content-Type-Options", "nosniff")
    res.set("Referrer-Policy", "no-referrer")
    res.set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()")
    res.set("Cross-Origin-Opener-Policy", "same-origin")
    res.set("Cross-Origin-Resource-Policy", "same-origin")
    res.set("Cache-Control", "no-store")


def json_media_type(v):
    parts = [p.strip() for p in v.split(";")]
    if parts[0].lower() != "application/json":
        return False
    for p in parts[1:]:
        k, _, val = p.partition("=")
        if k.strip().lower() != "charset" or val.strip(' "').lower() != "utf-8":
            return False
    return True


def _ip(s):
    try:
        a = ipaddress.ip_address(s.strip("[]"))
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        return a.ipv4_mapped
    return a


class Gateway(PagesMixin):
    def __init__(self, root, config, contract, state, log, clock=None):
        self.root, self.config, self.contract, self.state, self.log = root, config, contract, state, log
        self._clock = clock or time.time
        self._handlers = {}
        self._reg_errors = []
        self.auth = None

    @classmethod
    def boot(cls, root, env=None, clock=None, state_path=None):
        """Loads the configuration and the contract of the project at root; fails closed."""
        root = root.rstrip("/")
        env = os.environ.get("SEHA_ENV", "") if env is None else env
        i18n.set_locale(i18n.project(root))
        cfg = Config.load(root, env)
        contract = Contract.load(root)
        state = State(state_path or (":memory:" if env == "test" else os.path.join(root, "var", "run", "gateway.sqlite")))
        gw = cls(root, cfg, contract, state, Logger(cfg.get("log", "level", "info")), clock)
        gw.setup_pages()
        return gw

    def now(self):
        return self._clock()

    def db_settings(self):
        """(driver, url, timeout_ms) from database.url or the variable named by database.url_env."""
        url = self.config.get("database", "url", "")
        env_name = self.config.get("database", "url_env", "")
        if env_name and os.environ.get(env_name):
            url = os.environ[env_name]
        if not url:
            raise RuntimeError(t("database: set %s or database.url") % env_name)
        driver = self.config.get("database", "driver", "")
        if driver == "sqlite" and not url.startswith("sqlite::memory:"):
            path = url[7:]
            if not path.startswith("/"):
                path = os.path.join(self.root, path)
                url = "sqlite:" + path
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        if url.startswith("sqlite::memory:"):
            url = "sqlite::memory:"
        timeout = max(1, int(round(1000 * self.config.get("database", "statement_timeout", 5.0))))
        return driver, url, timeout

    def open_db(self):
        driver, url, timeout = self.db_settings()
        return data.Db.connect(driver, url, timeout)

    def handle(self, hid, fn):
        if not any(r.handler == hid for r in self.contract.routes.values()):
            self._reg_errors.append("handler %s: no route declares it" % hid)
            return
        if hid in self._handlers:
            self._reg_errors.append("handler %s: registered twice" % hid)
            return
        self._handlers[hid] = fn

    def load_handlers(self, directory):
        """Registers every handler module of directory. Each module defines OP,
        INPUT ("schemas/x.json" or None) and handle(r), the same form as a unit
        handler: the code moves between gateway and unit unchanged. Modules of
        the sibling lib/ directory can be imported (searched after the standard library)."""
        if not os.path.isdir(directory):
            return
        lib = os.path.join(os.path.dirname(directory), "lib")
        if os.path.isdir(lib) and lib not in sys.path:
            sys.path.append(lib)
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".py") or name.startswith("_"):
                continue
            path = os.path.join(directory, name)
            spec = importlib.util.spec_from_file_location("seha_handler_" + name[:-3].replace(".", "_"), path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            op, fn = getattr(mod, "OP", None), getattr(mod, "handle", None)
            if not isinstance(op, str) or not callable(fn):
                self._reg_errors.append("%s: must define OP (str) and handle(r)" % name)
                continue
            route = next((r for r in self.contract.routes.values() if r.handler == op), None)
            inp = getattr(mod, "INPUT", None)
            if route is not None and inp != route.input_file:
                self._reg_errors.append("%s: INPUT must be %r as in the contract" % (name, route.input_file))
                continue
            self.handle(op, lambda c, fn=fn: fn(c.request()))

    def check(self, signing=True):
        """Fails unless every route of the contract has exactly one handler (and,
        with signing, page forms have their signing key)."""
        errs = list(self._reg_errors)
        from .mvc import units
        declared, me = units(self.root)
        for r in self.contract.routes.values():
            owner = self._owner(r, me)
            if owner != me:
                if owner not in declared:
                    errs.append(i18n.gofmt(t("route %s: unit %q is not declared in seha.toml"), r.id, owner))
                    continue
                self._handlers[r.handler] = self._delegate(r, owner)
                continue
            if r.handler not in self._handlers:
                errs.append("route %s: no handler %s" % (r.id, r.handler))
        if signing:
            errs.extend(self.check_pages())
        if errs:
            raise RuntimeError("start refused:\n  " + "\n  ".join(errs))

    @staticmethod
    def _owner(r, me):
        return me if r.unit in ("", "gateway") else r.unit

    def route_owners(self):
        """Route id -> owning unit."""
        from .mvc import units
        me = units(self.root)[1]
        return {r.id: self._owner(r, me) for r in self.contract.routes.values()}

    def _delegate(self, r, owner):
        """Forwards a fully checked call to the owning unit: the gateway has
        authenticated, authorized and validated the input; the output is
        validated again by the pipeline."""
        from .unit import Client, token_from_env
        timeout = max(float(self.config.get("server", "write_timeout", 10.0)) - 1.0, 1.0)
        holder = []

        def run(c):
            if not holder:
                holder.append(Client(os.path.join(self.root, "var", "run", owner + ".sock"), token_from_env()))
            p = c.principal
            principal = None if p is None else {
                "sub": p.subject, "scopes": list(p.scopes),
                "exp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(p.expires_at)))}
            res = holder[0].request(r.id, c.trace, principal, c.params, c.query, c.input, timeout)
            if isinstance(res.get("page"), dict):
                c.list = res["page"]
            return res.get("data")
        return run

    # ── serving ──────────────────────────────────────────────────────

    def serve(self, req):
        res = HttpResponse()
        start = self.now()
        tr = trace(start)
        self._security_headers(res)
        res.set("Seha-Trace", tr)
        ip = self.client_ip(req)
        matched = ["-"]
        page = self.views is not None and not is_api_path(req.path())
        fail = (lambda e: self.fail_page(req, res, tr, e)) if page else (lambda e: self.fail(res, tr, e))
        try:
            if self._welcome(req, res):
                matched[0] = "local.welcome"
            elif page:
                self._pages(req, res, tr, ip, matched)
            else:
                self._pipeline(req, res, tr, ip, matched)
        except (GatewayError, UnitError) as e:
            fail(GatewayError.wrap(e))
        except Exception as e:  # noqa: BLE001 - answered as system.fault, detail in the log
            self.log.error("unhandled failure", trace=tr, route=matched[0], error="%s: %s" % (type(e).__name__, e))
            fail(GatewayError.wrap(e))
        self.log.info("request", trace=tr, method=req.method, route=matched[0], status=res.status,
                      duration_ms=int(round((self.now() - start) * 1000)), ip=ip)
        return res

    def _pages(self, req, res, tr, ip, matched):
        """Serves a page request; matched[0] receives the route id as soon as
        it is known, so that the log names it even when the page fails."""
        if req.path().startswith("/assets/"):
            matched[0] = "assets"
            self.serve_asset(req, res, tr)
            return
        route, params, allowed = self.contract.match(req.method, req.path())
        if route is not None and not route.is_page():
            self._pipeline(req, res, tr, ip, matched)
            return
        if route is None:
            if allowed:
                res.set("Allow", ", ".join(allowed))
                self.fail_page(req, res, tr, GatewayError("request.method_denied"))
            else:
                self.fail_page(req, res, tr, GatewayError("resource.not_found"))
            return
        matched[0] = route.id
        self.serve_page(req, res, route, params, tr, ip)

    def _pipeline(self, req, res, tr, ip, matched):
        route, params, allowed = self.contract.match(req.method, req.path())
        if route is not None:
            matched[0] = route.id
        origin = req.header("origin")
        if req.method == "OPTIONS" and origin and req.header("access-control-request-method"):
            self._preflight(req, res, tr, origin)
            return "-"
        if route is None:
            if allowed:
                res.set("Allow", ", ".join(allowed))
                self.fail(res, tr, GatewayError("request.method_denied"))
            else:
                self.fail(res, tr, GatewayError("resource.not_found"))
            return "-"
        if origin:
            res.add("Vary", "Origin")
            if origin not in self.config.origins and not self._local_same_origin(req, origin):
                self.fail(res, tr, GatewayError("cors.origin_denied"))
                return route.id
            res.set("Access-Control-Allow-Origin", origin)
            res.set("Access-Control-Allow-Credentials", "true")
            res.set("Access-Control-Expose-Headers", "Seha-Trace, RateLimit, RateLimit-Policy, Retry-After")
        if not self._allow(res, tr, "global", ip, self.config.get("rate", "global")):
            return route.id
        rate = self._route_rate(route)
        if rate is not None and rate.scope != "user" and not self._allow(res, tr, route.id, ip, rate):
            return route.id
        principal = None
        if route.access != "public":
            principal = self._authenticate(req)
            auth = self.config.get("rate", "authenticated")
            if auth is not None and not self._allow(res, tr, "authenticated", "u:" + principal.subject, auth):
                return route.id
            for s in route.scopes:
                if not principal.has_scope(s):
                    raise GatewayError("authz.scope_missing")
        if self.auth is not None and req.method != "GET":
            self.auth.check_csrf(req, route.id)
        q = req.query()
        if q is None:
            raise GatewayError("request.malformed")
        query, ferrs, repeated = schema.coerce_query(route.query, q)
        if repeated:
            raise GatewayError("request.param_repeated")
        if ferrs is not None:
            raise GatewayError("input.invalid", fields=ferrs)
        if rate is not None and rate.scope == "user" and not self._allow(
                res, tr, route.id, "u:" + principal.subject if principal is not None else ip, rate):
            return route.id
        inp = self._read_body(req, route)
        call = Call(route, tr, params, query, inp, ip, principal, req)
        out = self._handlers[route.handler](call)
        body = self._check_output(route, out, tr)
        meta = {"trace": tr}
        if call.list is not None:
            bad = bad_page(call.list)
            if bad is not None:
                self.log.error("invalid page", trace=tr, route=route.id, error=bad)
                raise GatewayError("system.fault", cause=RuntimeError("invalid page: " + bad))
            meta["page"] = call.list
        for c in call.cookies:
            res.add("Set-Cookie", c)
        res.json(route.status, {"ok": True, "data": body, "meta": meta})
        return route.id

    def _route_rate(self, r):
        if r.rate is not None:
            return r.rate
        return self.config.get("rate", "auth") if r.id.startswith("auth.") else None

    def _allow(self, res, tr, name, key, rate):
        if rate is None:
            return True
        d = self.state.hit("%s|%s" % (name, key), rate, self.now())
        res.set("RateLimit-Policy", '"%s";q=%d;w=%d' % (name, rate.count, rate.period))
        res.set("RateLimit", '"%s";r=%d;t=%d' % (name, d["remaining"], d["reset"]))
        if d["allowed"]:
            return True
        res.set("Retry-After", str(max(1, d["retry"])))
        self.fail(res, tr, GatewayError("rate.exceeded"))
        return False

    def _authenticate(self, req):
        if self.auth is None:
            raise GatewayError("auth.missing" if not req.header("authorization") and not req.has_cookies()
                               else "auth.invalid")
        return self.auth.authenticate(req)

    def _read_body(self, req, route):
        if route.input is None:
            if req.body or req.body_too_large or _int(req.header("content-length")) > 0:
                raise GatewayError("request.malformed", "This route accepts no body.")
            return None
        if not json_media_type(req.header("content-type")):
            raise GatewayError("request.media_type")
        if req.body_too_large or len(req.body) > self.config.get("server", "body_limit"):
            raise GatewayError("request.too_large")
        try:
            v = strictjson.decode(req.body, self.config.get("server", "json_max_depth"))
        except strictjson.Rejected:
            raise GatewayError("request.malformed") from None
        out, ferrs = route.input.validate(v)
        if ferrs is not None:
            raise GatewayError("input.invalid", fields=ferrs)
        return out

    def _check_output(self, route, value, tr):
        if value is None or value == []:
            value = {}
        try:
            v = strictjson.decode(strictjson.encode(value), 64)
        except (TypeError, ValueError):
            v, ferrs = None, [{"path": "", "rule": "json"}]
        else:
            v, ferrs = route.output.validate(v)
        if ferrs is not None:
            msg = ", ".join("%s:%s" % (f["path"], f["rule"]) for f in ferrs)
            self.log.error("output contract violated", trace=tr, route=route.id, error=msg)
            raise GatewayError("system.fault", cause=RuntimeError("output contract violated: " + msg))
        return v

    def _preflight(self, req, res, tr, origin):
        res.add("Vary", "Origin")
        res.add("Vary", "Access-Control-Request-Method")
        res.add("Vary", "Access-Control-Request-Headers")
        if origin not in self.config.origins:
            self.fail(res, tr, GatewayError("cors.origin_denied"))
            return
        want = req.header("access-control-request-method")
        route, _, allowed = self.contract.match(want, req.path())
        if route is None:
            self.fail(res, tr, GatewayError("request.method_denied" if allowed else "resource.not_found"))
            return
        for h in req.header("access-control-request-headers").split(","):
            h = h.strip().lower()
            if h and h not in CORS_HEADERS:
                self.fail(res, tr, GatewayError("cors.origin_denied", t("Header not allowed: %s") % h))
                return
        res.set("Access-Control-Allow-Origin", origin)
        res.set("Access-Control-Allow-Credentials", "true")
        res.set("Access-Control-Allow-Methods", want)
        res.set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, Seha-CSRF")
        res.set("Access-Control-Max-Age", "600")
        res.status = 204

    def _welcome(self, req, res):
        """Answers GET / in the local environment, to a loopback peer, when no page claims "/"."""
        peer = _ip(req.remote_addr)
        if self.config.env != "local" or req.path() != "/" or req.method not in ("GET", "HEAD") \
                or peer is None or not peer.is_loopback or self.contract.match("GET", "/")[0] is not None:
            return False
        routes = [{"method": r.method, "path": r.path, "access": r.access, "id": r.id}
                  for r in self.contract.routes.values()]
        manifest = os.path.join(self.root, "seha.toml")
        name = (toml.load(manifest) if os.path.isfile(manifest) else {}).get("project", {}).get("name") \
            or os.path.basename(self.root.rstrip("/"))
        body = welcome_page.page(req.header("accept-language"), name, req.header("host"), "Python", "python",
                                 int(self.config.get("password", "min_length", 12)),
                                 "auth.login" in self.contract.routes, "auth.register" in self.contract.routes, routes)
        res.status = 200
        res.set("Content-Security-Policy", welcome_page.CSP)
        res.set("Content-Type", "text/html; charset=utf-8")
        res.body = body.encode("utf-8") if req.method == "GET" else b""
        return True

    def _local_same_origin(self, req, origin):
        peer = _ip(req.remote_addr)
        if self.config.env != "local" or peer is None or not peer.is_loopback \
                or origin != "http://" + req.header("host"):
            return False
        host = re.sub(r":[0-9]+\Z", "", req.header("host"))
        a = _ip(host)
        return host == "localhost" or (a is not None and a.is_loopback)

    def fail(self, res, tr, e):
        kind = e.kind
        if kind not in CATALOG:
            self.log.error("unknown error kind", trace=tr, kind=kind)
            kind = "system.fault"
        code, status, default = CATALOG[kind]
        body = {"code": code, "kind": kind, "message": t(default if not e.message or status >= 500 else e.message)}
        if e.fields:
            body["fields"] = e.fields
        if e.retry_after > 0:
            res.set("Retry-After", str(max(1, e.retry_after)))
        if status >= 500:
            cause = "" if e.cause is None else "%s: %s" % (type(e.cause).__name__, e.cause)
            self.log.error("server error", trace=tr, cause=cause)
            if self.config.env == "local" and self.config.get("server", "debug", False) and e.cause is not None:
                body["debug"] = cause
        res.json(status, {"ok": False, "error": body, "meta": {"trace": tr}})

    def _security_headers(self, res):
        base_headers(res)
        if self.config.get("security", "hsts", False):
            res.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains"
                    + ("; preload" if self.config.get("security", "hsts_preload", False) else ""))

    def client_ip(self, req):
        """The peer, or the first untrusted hop of X-Forwarded-For when the peer is a trusted proxy."""
        peer = _ip(req.remote_addr)
        if peer is None:
            return req.remote_addr
        if not self._trusted(peer):
            return str(peer)
        hops = ",".join(req.header_values("x-forwarded-for")).split(",")
        last = peer
        for h in reversed(hops):
            a = _ip(h.strip())
            if a is None:
                return str(last)
            if not self._trusted(a):
                return str(a)
            last = a
        return str(last)

    def _trusted(self, a):
        return any(a.version == n.version and a in n for n in self.config.proxies)


def _int(s):
    try:
        return int(s)
    except ValueError:
        return 0
