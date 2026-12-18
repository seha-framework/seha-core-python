"""HTML pages of the gateway: matcho views, urlencoded forms with a CSRF token
bound to a pre-session cookie, assets from public/ and HTML error pages.
Tokens and cookies are interchangeable with the Go gateway."""

import base64
import email.utils
import hashlib
import hmac
import os
import posixpath
import secrets
import stat
from urllib.parse import quote, unquote_to_bytes, urlsplit

from . import schema, toml
from .contract import ContractError
from .i18n import errorf, locale, t
from .matcho import MatchoError, Use, Views

PRE_SESSION_COOKIE = "__Host-seha_pre"
PAGE_COOKIE = "__Host-seha_page"
PAGE_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
            "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
CSRF_FIELD = "_csrf"
ERROR_PAGE_CODES = (400, 403, 404, 405, 413, 415, 429, 500, 503)

RULE_MESSAGES = {
    "required": "This field is required.",
    "type": "This value has the wrong type.",
    "enum": "This value is not one of the allowed choices.",
    "minLength": "This value is too short.",
    "maxLength": "This value is too long.",
    "pattern": "This value has an invalid format.",
    "format": "This value has an invalid format.",
    "minimum": "This value is too small.",
    "maximum": "This value is too large.",
    "range": "This value is too large.",
    "minItems": "Too few values.",
    "maxItems": "Too many values.",
    "control_char": "This value contains forbidden characters.",
    "unknown_field": "This field is not expected.",
    "credentials": "Invalid email or password.",
}

ASSET_TYPES = {
    ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".gif": "image/gif", ".webp": "image/webp", ".svg": "image/svg+xml", ".ico": "image/x-icon",
    ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8",
}

_ERROR_OUTPUT = schema.Schema.compile({
    "type": "object", "additionalProperties": False,
    "properties": {"status": {"type": "integer"}, "message": {"type": "string", "maxLength": 4096}},
})


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(s):
    if not isinstance(s, str) or "=" in s or not s.isascii():
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        return None
    return raw if b64(raw) == s else None


def html_escape(s):
    """As Go's html.EscapeString."""
    return s.replace("&", "&amp;").replace("'", "&#39;").replace("<", "&lt;").replace(">", "&gt;") \
        .replace('"', "&#34;")


def ui_kind(root):
    try:
        ui = toml.load(os.path.join(root, "seha.toml")).get("ui", {})
    except (OSError, toml.TomlError):
        return ""
    k = ui.get("kind", "") if isinstance(ui, dict) else ""
    return k if isinstance(k, str) else ""


def _parse_form(body):
    """Form fields in request order, as url.ParseQuery; None when malformed."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    out = {}
    for pair in text.split("&"):
        if pair == "":
            continue
        if ";" in pair:
            return None
        k, _, v = pair.partition("=")
        try:
            k = _unescape(k)
            v = _unescape(v)
        except ValueError:
            return None
        out.setdefault(k, []).append(v)
    return out


def _unescape(s):
    i = s.find("%")
    while i >= 0:
        h = s[i + 1:i + 3]
        if len(h) != 2 or any(c not in "0123456789abcdefABCDEF" for c in h):
            raise ValueError("bad escape")
        i = s.find("%", i + 3)
    return unquote_to_bytes(s.replace("+", " ")).decode("utf-8")


class PagesMixin:
    """Page handling of the Gateway."""

    views = None
    page_key = b""
    page_sessions = None

    def use_page_key(self, key):
        self.page_key = key

    def use_page_sessions(self, store):
        """Attaches the store of signed-in page sessions (page_verify, page_open, page_lookup, page_close)."""
        self.page_sessions = store

    def setup_pages(self):
        """Loads app/views when the contract declares pages and checks every view
        against the schemas of the routes that use it."""
        uses = {}
        for r in self.contract.routes.values():
            if not r.is_page():
                continue
            u = Use(output=r.output) if r.method == "GET" else Use(input=r.input)
            uses.setdefault(r.view, []).append(u)
        if not uses:
            return
        kind = ui_kind(self.root)
        if kind != "matcho":
            raise ContractError(errorf(
                'the contract declares pages: set [ui] kind = "matcho" in seha.toml (now %q)', kind))
        try:
            views = Views.load(os.path.join(self.root, "app", "views"), self.contract.models)
        except (MatchoError, OSError) as e:
            raise ContractError(errorf("app/views: %w", e)) from None
        errs = []
        for view in sorted(uses):
            if not views.has(view):
                errs.append(errorf("view %q: app/views/%s.matcho is missing", view, view))
                continue
            try:
                views.check(view, uses[view])
            except MatchoError as e:
                errs.append(str(e))
        for code in ERROR_PAGE_CODES:
            v = "errors/%d" % code
            if views.has(v):
                try:
                    views.check(v, [Use(output=_ERROR_OUTPUT)])
                except MatchoError as e:
                    errs.append(str(e))
        if errs:
            raise ContractError("\n".join(errs))
        self.views = views

    def check_pages(self):
        if self.views is None:
            return []
        for r in self.contract.routes.values():
            if r.is_page() and r.method == "POST" and len(self.page_key) < 32:
                return [errorf("route %s: page forms need a signing key (register the auth service)", r.id)]
            if r.is_page() and r.access != "public" and self.page_sessions is None:
                return [errorf("route %s: pages with access %q need page sessions (register the auth service)",
                               r.id, r.access)]
        return []

    # ── tokens ───────────────────────────────────────────────────────

    def _page_mac(self, nonce, pre):
        return hmac.new(self.page_key, nonce + hashlib.sha256(pre.encode()).digest(), hashlib.sha256).digest()

    def _check_page_csrf(self, req, token, bind):
        """The token is bound to the session cookie when the visitor is signed in,
        otherwise to the pre-session cookie."""
        if not self.page_key:
            return False
        pre = bind or req.cookie(PRE_SESSION_COOKIE)
        if pre is None:
            return False
        raw = unb64(token)
        if raw is None or len(raw) != 16 + 32:
            return False
        return hmac.compare_digest(raw[16:], self._page_mac(raw[:16], pre))

    # ── rendering ────────────────────────────────────────────────────

    def page_session(self, req):
        """(principal, cookie value) of the signed-in visitor, or (None, "")."""
        value = req.cookie(PAGE_COOKIE)
        if value is None or self.page_sessions is None:
            return None, ""
        p = self.page_sessions.page_lookup(value)
        return (None, "") if p is None else (p, value)

    def render_page(self, req, res, status, view, data, user=None, bind=""):
        """Writes a page; a page with a post form gets a pre-session cookie when
        it has none (and no session), and the token bound to it."""
        data = dict(data or {})
        data["user"] = None if user is None else {"id": user.subject, "scopes": list(user.scopes)}
        token = ""
        if self.views.forms(view) and self.page_key:
            pre = bind or req.cookie(PRE_SESSION_COOKIE)
            if not bind and (pre is None or len(pre) != 43):
                pre = b64(secrets.token_bytes(32))
                res.add("Set-Cookie", "%s=%s; Path=/; HttpOnly; Secure; SameSite=Lax" % (PRE_SESSION_COOKIE, pre))
            nonce = secrets.token_bytes(16)
            token = b64(nonce + self._page_mac(nonce, pre))
        body = self.views.render(view, data, token)
        _write_html(res, status, body)

    def fail_page(self, req, res, tr, e):
        """Answers an error with app/views/errors/<code>.matcho when present,
        otherwise a plain built-in page."""
        from .gateway import CATALOG
        kind = e.kind
        if kind not in CATALOG:
            self.log.error("unknown error kind", trace=tr, kind=kind)
            kind = "system.fault"
        _, status, default = CATALOG[kind]
        msg = t(default if not e.message or status >= 500 else e.message)
        if status >= 500:
            cause = "" if e.cause is None else "%s: %s" % (type(e.cause).__name__, e.cause)
            self.log.error("server error", trace=tr, cause=cause)
        if e.retry_after > 0:
            res.set("Retry-After", str(max(1, e.retry_after)))
        view = "errors/%d" % status
        if self.views is not None and self.views.has(view):
            try:
                self.render_page(req, res, status, view, {"status": status, "message": msg})
                return
            except MatchoError as err:
                self.log.error("error page failed", trace=tr, view=view, error=str(err))
        code = str(status)
        body = ('<!doctype html>\n<html lang="' + locale() + '">\n<head><meta charset="utf-8"><title>' + code +
                "</title></head>\n<body>\n<h1>" + code + "</h1>\n<p>" + html_escape(msg) +
                "</p>\n</body>\n</html>\n")
        _write_html(res, status, body.encode("utf-8"))

    # ── serving ──────────────────────────────────────────────────────

    def _quota(self, res, name, key, rate):
        from .gateway import GatewayError
        if rate is None:
            return
        d = self.state.hit("%s|%s" % (name, key), rate, self.now())
        res.set("RateLimit-Policy", '"%s";q=%d;w=%d' % (name, rate.count, rate.period))
        res.set("RateLimit", '"%s";r=%d;t=%d' % (name, d["remaining"], d["reset"]))
        if not d["allowed"]:
            raise GatewayError("rate.exceeded", retry_after=d["retry"])

    def serve_page(self, req, res, route, params, tr, ip):
        """Runs a page route: session, quotas, query, form, handler, output, view."""
        from .gateway import Call, GatewayError
        self._quota(res, "global", ip, self.config.get("rate", "global"))
        try:
            user, bind = self.page_session(req)
        except Exception as e:  # noqa: BLE001 - the session store is unreachable
            raise GatewayError("system.unavailable", cause=e)
        if route.access != "public":
            if user is None:
                raise GatewayError("auth.missing")
            self._quota(res, "authenticated", "u:" + user.subject, self.config.get("rate", "authenticated"))
            for sc in route.scopes:
                if not user.has_scope(sc):
                    raise GatewayError("authz.scope_missing")
        rate = self._route_rate(route)
        if rate is not None:
            self._quota(res, route.id, "u:" + user.subject if rate.scope == "user" and user is not None else ip, rate)
        q = req.query()
        if q is None:
            raise GatewayError("request.malformed")
        query, ferrs, repeated = schema.coerce_query(route.query, q)
        if repeated:
            raise GatewayError("request.param_repeated")
        if ferrs is not None:
            raise GatewayError("input.invalid", fields=ferrs)
        def reshow(fields):
            try:
                self.render_page(req, res, 422, route.view, {"form": _form_data(route, vals, fields)}, user, bind)
            except MatchoError as e:
                raise GatewayError("system.fault", cause=e)

        inp, vals = None, {}
        if route.method == "POST":
            inp, vals, ferrs = self._read_form(req, route, bind)
            if ferrs is not None:
                reshow(ferrs)
                return
        elif req.body or req.body_too_large or _int(req.header("content-length")) > 0:
            raise GatewayError("request.malformed", "This route accepts no body.")
        call = Call(route, tr, params, query, inp, ip, user, req)
        call.page = (self.page_sessions, bind)
        try:
            out = self._handlers[route.handler](call)
        except GatewayError as e:
            if route.method == "POST" and e.kind == "input.invalid" and e.fields:
                reshow(e.fields)
                return
            raise
        body = self._check_output(route, out, tr)
        for c in call.cookies:
            res.add("Set-Cookie", c)
        if route.method == "POST":
            res.set("Location", _redirect_to(route, params, body))
            res.status = 303
            return
        try:
            self.render_page(req, res, 200, route.view, body, user, bind)
        except MatchoError as e:
            raise GatewayError("system.fault", cause=e)

    def _read_form(self, req, route, bind):
        """(input, values, field errors) of an urlencoded form."""
        from .gateway import GatewayError
        if not _same_site(req):
            raise GatewayError("csrf.invalid")
        if req.header("content-type").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            raise GatewayError("request.media_type")
        if req.body_too_large or len(req.body) > self.config.get("server", "body_limit"):
            raise GatewayError("request.too_large")
        vals = _parse_form(req.body)
        if vals is None:
            raise GatewayError("request.malformed")
        tok = vals.pop(CSRF_FIELD, [])
        if len(tok) != 1 or not self._check_page_csrf(req, tok[0], bind):
            raise GatewayError("csrf.invalid")
        props = route.input.properties
        for name, p in props.items():
            if name not in vals and "boolean" in p.types and "array" not in p.types:
                vals[name] = ["false"]
        inp, ferrs, repeated = schema.coerce_query(route.input, vals)
        if repeated:
            raise GatewayError("request.param_repeated")
        return inp, vals, ferrs

    def serve_asset(self, req, res, tr):
        """Serves public/ under /assets/: no hidden file, no link, no listing, closed list of types."""
        from .gateway import GatewayError
        if req.method not in ("GET", "HEAD"):
            res.set("Allow", "GET, HEAD")
            self.fail_page(req, res, tr, GatewayError("request.method_denied"))
            return
        found = self._asset(req.path()[len("/assets/"):])
        if found is None:
            self.fail_page(req, res, tr, GatewayError("resource.not_found"))
            return
        path, ctype, st = found
        res.set("Content-Type", ctype)
        res.set("Cache-Control", "public, max-age=3600")
        if ctype == "image/svg+xml":
            res.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
        mtime = int(st.st_mtime)
        res.set("Last-Modified", email.utils.formatdate(mtime, usegmt=True))
        since = req.header("if-modified-since")
        if since:
            try:
                ts = email.utils.parsedate_to_datetime(since).timestamp()
            except (TypeError, ValueError, IndexError):
                ts = None
            if ts is not None and mtime <= ts:
                res.remove("Content-Type")
                res.status = 304
                return
        with open(path, "rb") as f:
            body = f.read()
        res.set("Accept-Ranges", "bytes")
        res.set("Content-Length", str(len(body)))
        res.status = 200
        res.body = b"" if req.method == "HEAD" else body

    def _asset(self, escaped):
        try:
            rel = unquote_to_bytes(escaped).decode("utf-8")
        except UnicodeDecodeError:
            return None
        ctype = ASSET_TYPES.get(posixpath.splitext(rel)[1].lower())
        if ctype is None or rel == "" or posixpath.normpath(rel) != rel or "\\" in rel or "\x00" in rel:
            return None
        segs = rel.split("/")
        if any(s == "" or s.startswith(".") for s in segs):
            return None
        path = os.path.join(self.root, "public")
        try:
            st = os.stat(path)
            if not stat.S_ISDIR(st.st_mode):
                return None
            for s in segs:
                path = os.path.join(path, s)
                st = os.lstat(path)
                if stat.S_ISLNK(st.st_mode):
                    return None
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        return path, ctype, st


def _form_data(route, vals, ferrs):
    """form.values, form.errors and form.messages; secret fields are never shown again."""
    props = route.input.properties
    values, errs, msgs = {}, {}, {}
    for name, p in props.items():
        v = vals.get(name)
        if v and (p.raw or {}).get("x-seha-secret") is not True:
            values[name] = v[0]
    for f in ferrs:
        name = f["path"][1:] if f["path"].startswith("/") else f["path"]
        name = name.split("/", 1)[0].replace("~1", "/").replace("~0", "~")
        if name in errs or name not in props:
            continue
        errs[name] = f["rule"]
        msgs[name] = t(RULE_MESSAGES.get(f["rule"], "This value is invalid."))
    return {"values": values, "errors": errs, "messages": msgs}


def _write_html(res, status, body):
    res.set("Content-Security-Policy", PAGE_CSP)
    # no-referrer would make browsers send "Origin: null" on form posts.
    res.set("Referrer-Policy", "same-origin")
    res.set("Content-Type", "text/html; charset=utf-8")
    res.set("Content-Length", str(len(body)))
    res.status = status
    res.body = body


def _same_site(req):
    """A page form must come from the site itself."""
    o = req.header("origin")
    if not o:
        return False
    try:
        host = urlsplit(o).netloc.rpartition("@")[2]
    except ValueError:
        return False
    if host == "" or host.lower() != req.header("host").lower():
        return False
    site = req.header("sec-fetch-site")
    return site in ("", "same-origin")


def _redirect_to(route, params, out):
    loc = route.redirect
    for name in route.redirect_names():
        v = params.get(name)
        if v is None:
            x = (out or {}).get(name)
            if isinstance(x, str):
                v = x
            elif isinstance(x, int) and not isinstance(x, bool):
                v = str(x)
            else:
                raise RuntimeError("redirect: no value for {%s}" % name)
        if v == "":
            raise RuntimeError("redirect: empty value for {%s}" % name)
        loc = loc.replace("{" + name + "}", quote(v, safe="$&+,:;=@"), 1)
    return loc


def _int(s):
    try:
        return int(s)
    except ValueError:
        return 0
