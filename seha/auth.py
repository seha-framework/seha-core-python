"""Sessions: PASETO v4.public access tokens, rotating refresh tokens with reuse
detection, revocation, CSRF for cookie transport, login lockout. Tables, token
format and hashes are the Go core's: every core serves the same accounts."""

import hashlib
import hmac
import math
import os
import re
import secrets
import time

from . import data, strictjson
from .data import db_time, parse_time, rfc3339
from .gateway import GatewayError, Principal
from .keys import Keys, Password, b64, paseto_footer, paseto_sign, paseto_verify, unb64

REFRESH_COOKIE = "__Host-seha_rt"
ROUTES = ("auth.login", "auth.refresh", "auth.logout", "auth.logout_all", "auth.register")
MAX_TOKEN = 4096
MAX_FOOTER = 256
REFRESH_PREFIX = "seha_rt_"
MAX_REFRESH = 64
CSRF_NONCE = 16
_B64CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_BEARER = re.compile(r"\Abearer (\S+)\Z", re.I)
_RFC3339 = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})\Z")


def new_id(now=None):
    """UUIDv7."""
    ms = int(math.floor((time.time() if now is None else now) * 1000)) & 0xFFFFFFFFFFFF
    b = bytearray(ms.to_bytes(6, "big") + secrets.token_bytes(10))
    b[6] = (b[6] & 0x0F) | 0x70
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def _random_token(n):
    return b64(secrets.token_bytes(n))


def _strict_object(raw, allowed):
    try:
        v = strictjson.decode(raw)
    except strictjson.Rejected:
        return None
    if not isinstance(v, dict) or any(k not in allowed for k in v):
        return None
    return v


def _parse_rfc3339(s):
    return parse_time(s) if isinstance(s, str) and _RFC3339.match(s) else None


def _cookie(value, max_age):
    out = "%s=%s; Path=/; Max-Age=%d" % (REFRESH_COOKIE, value, 0 if value == "" else max_age)
    if value == "":
        out += "; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    return out + "; HttpOnly; Secure; SameSite=Strict"


def _valid_refresh(t):
    return len(t) <= MAX_REFRESH and t.startswith(REFRESH_PREFIX)


def _presented(c, body):
    ck = c.http.cookie(REFRESH_COOKIE)
    if ck is not None and body:
        raise GatewayError("request.malformed", "A single refresh token is expected.")
    if ck is not None:
        return ck, "cookie"
    return (body, "body") if body else ("", "")


class Service:
    def __init__(self, gw, db=None):
        self.gw = gw
        cfg = gw.config
        d = cfg.get("tokens", "key_dir")
        self.keys = Keys.load(d if d.startswith("/") else os.path.join(gw.root, d))
        self.hasher = Password(cfg.get("password", "memory_kib"), cfg.get("password", "iterations"),
                               cfg.get("password", "parallelism"), cfg.get("password", "min_length"),
                               cfg.get("password", "max_length"))
        self._refresh_key = self.keys.derive("refresh")
        self._csrf_key = self.keys.derive("csrf")
        self._page_key = self.keys.derive("page-session")
        self._db = db

    @property
    def db(self):
        return self._db if self._db is not None else data.shared()

    def register(self):
        """Attaches the auth.* handlers declared by the contract."""
        self.gw.auth = self
        self.gw.use_page_key(self.keys.derive("page-csrf"))
        self.gw.use_page_sessions(self)
        handlers = {"auth.login": self.login, "auth.refresh": self.refresh, "auth.logout": self.logout,
                    "auth.logout_all": self.logout_all, "auth.register": self.register_account}
        for r in self.gw.contract.routes.values():
            if r.handler in handlers:
                self.gw.handle(r.handler, handlers.pop(r.handler))

    # ── access tokens ────────────────────────────────────────────────

    def _implicit(self):
        return ("seha:" + self.gw.config.get("tokens", "audience")).encode()

    def issue_access(self, sub, scopes):
        cfg = self.gw.config
        now = self.gw.now()
        exp = now + cfg.get("tokens", "access_ttl")
        msg = strictjson.encode({
            "iss": cfg.get("tokens", "issuer"), "aud": cfg.get("tokens", "audience"), "sub": sub,
            "iat": rfc3339(now, True), "nbf": rfc3339(now, True), "exp": rfc3339(exp, True),
            "jti": _random_token(16), "scp": list(scopes),
        }).encode()
        kid, sk = self.keys.active()
        return paseto_sign(sk, msg, strictjson.encode({"kid": kid}).encode(), self._implicit())

    def authenticate(self, req):
        h = req.header_values("authorization")
        if not h:
            raise GatewayError("auth.missing")
        m = _BEARER.match(h[0]) if len(h) == 1 else None
        if m is None:
            raise GatewayError("auth.invalid")
        return self.verify_access(m.group(1))

    def verify_access(self, token):
        invalid = GatewayError("auth.invalid")
        if len(token) > MAX_TOKEN:
            raise invalid
        fraw = paseto_footer(token, MAX_FOOTER)
        f = None if fraw is None else _strict_object(fraw, ("kid",))
        if f is None or not isinstance(f.get("kid"), str):
            raise invalid
        pk = self.keys.public_key(f["kid"])
        msg = None if pk is None else paseto_verify(pk, token, self._implicit())
        c = None if msg is None else _strict_object(msg, ("iss", "aud", "sub", "iat", "nbf", "exp", "jti", "scp"))
        cfg = self.gw.config
        scp = c.get("scp", []) if c is not None else None
        if (c is None or c.get("iss") != cfg.get("tokens", "issuer") or c.get("aud") != cfg.get("tokens", "audience")
                or not isinstance(c.get("sub"), str) or not c["sub"] or not isinstance(c.get("jti"), str)
                or not c["jti"] or not isinstance(scp, list) or not all(isinstance(s, str) for s in scp)):
            raise invalid
        iat, nbf, exp = _parse_rfc3339(c.get("iat")), _parse_rfc3339(c.get("nbf")), _parse_rfc3339(c.get("exp"))
        if iat is None or nbf is None or exp is None:
            raise invalid
        now = self.gw.now()
        skew = cfg.get("tokens", "clock_skew", 0.0)
        if iat > now + skew or nbf > now + skew or exp - iat > 3600:
            raise invalid
        if not now - skew < exp:
            raise GatewayError("auth.expired")
        try:
            revoked = self._revoked(c["jti"], c["sub"], iat)
        except Exception as e:  # noqa: BLE001 - fail closed when the store is unreachable
            raise GatewayError("system.unavailable", cause=e) from None
        if revoked:
            raise GatewayError("auth.revoked")
        return Principal(c["sub"], scp, c["jti"], exp)

    def _revoked(self, jti, sub, iat):
        row = self.db.first('SELECT "until" FROM seha_revoked_tokens WHERE jti = ?', (jti,))
        if row is not None:
            until = parse_time(row["until"])
            if until is None or until > time.time():
                return True
        row = self.db.first("SELECT revoked_before FROM seha_revoked_subjects WHERE subject = ?", (sub,))
        if row is None:
            return False
        before = parse_time(row["revoked_before"])
        return before is None or iat < before

    # ── accounts ─────────────────────────────────────────────────────

    def _account(self, col, value):
        sql = ("SELECT id, email, password_hash, scopes, disabled FROM accounts WHERE email = ?" if col == "email"
               else "SELECT id, email, password_hash, scopes, disabled FROM accounts WHERE id = ?")
        r = self.db.first(sql, (value,))
        if r is None:
            return None
        return {"id": str(r["id"]), "email": r["email"], "hash": r["password_hash"],
                "scopes": [s for s in (r["scopes"] or "").split(" ") if s], "disabled": bool(r["disabled"])}

    def create_account(self, email, password, scopes=()):
        i = new_id(self.gw.now())
        self.db.exec("INSERT INTO accounts (id, email, password_hash, scopes, disabled) VALUES (?, ?, ?, ?, ?)",
                     (i, email.lower(), self.hasher.hash(password), " ".join(scopes), False))
        return i

    # ── handlers ─────────────────────────────────────────────────────

    def _rate_check(self, key):
        rate = self.gw.config.get("rate", "auth_account")
        if rate is None:
            return
        d = self.gw.state.hit(key, rate, self.gw.now())
        if not d["allowed"]:
            raise GatewayError("rate.exceeded", retry_after=d["retry"])

    def login(self, c):
        i = c.input_dict()
        transport = i.get("transport") or "cookie"
        acct = self._check_credentials(c.client_ip, str(i.get("email", "")), str(i.get("password", "")))
        return self._issue(c, acct, _random_token(16), transport,
                           self.gw.now() + self.gw.config.get("tokens", "refresh_ttl_absolute"))

    def _check_credentials(self, ip, email, pw):
        """The account matching the credentials, with the quotas, lockout and timing of the login route."""
        email = email.lower()
        now = self.gw.now()
        self._rate_check("account|" + email)
        lock_key = "%s|%s" % (email, ip)
        w = self.gw.state.lock_wait(lock_key, now)
        if w > 0:
            raise GatewayError("rate.exceeded", retry_after=w)
        acct = self._account("email", email)
        if acct is None or acct["disabled"]:
            self.hasher.dummy(pw)
            self.gw.state.lock_fail(lock_key, now)
            raise GatewayError("auth.invalid", "Invalid credentials.")
        ok, rehash = self.hasher.verify(acct["hash"], pw)
        if not ok:
            self.gw.state.lock_fail(lock_key, now)
            raise GatewayError("auth.invalid", "Invalid credentials.")
        self.gw.state.lock_reset(lock_key)
        if rehash and self.hasher.check_policy(pw):
            try:
                self.db.exec("UPDATE accounts SET password_hash = ? WHERE id = ?", (self.hasher.hash(pw), acct["id"]))
            except Exception:  # noqa: BLE001 - the old hash stays valid
                pass
        return acct

    # ── page sessions ────────────────────────────────────────────────

    def _page_hash(self, value):
        return hmac.new(self._page_key, value.encode(), hashlib.sha256).hexdigest()

    def page_verify(self, ip, email, pw):
        """The subject of the credentials; raises auth.invalid like the login route."""
        return self._check_credentials(ip, email, pw)["id"]

    def page_open(self, subject):
        """Starts a page session for subject and returns the cookie value."""
        now = self.gw.now()
        value = _random_token(32)
        absolute = now + self.gw.config.get("tokens", "refresh_ttl_absolute")
        exp = min(now + self.gw.config.get("tokens", "refresh_ttl_sliding"), absolute)
        self.db.exec("INSERT INTO seha_page_sessions (hash, subject, expires_at, absolute_expires_at) "
                     "VALUES (?, ?, ?, ?)", (self._page_hash(value), subject, db_time(self.db, exp),
                                             db_time(self.db, absolute)))
        return value

    def page_lookup(self, value):
        """The principal of a page session, or None when the session is unknown,
        expired, or its account is disabled."""
        if len(value) != 43 or value.strip(_B64CHARS) != "":
            return None
        h = self._page_hash(value)
        r = self.db.first("SELECT subject, expires_at, absolute_expires_at FROM seha_page_sessions WHERE hash = ?",
                          (h,))
        if r is None:
            return None
        now = self.gw.now()
        exp, absolute = parse_time(r["expires_at"]), parse_time(r["absolute_expires_at"])
        if exp is None or absolute is None or now >= exp or now >= absolute:
            self.page_close(value)
            return None
        acct = self._account("id", r["subject"])
        if acct is None or acct["disabled"]:
            self.page_close(value)
            return None
        sliding = self.gw.config.get("tokens", "refresh_ttl_sliding")
        if exp - now < sliding / 2:
            self.db.exec("UPDATE seha_page_sessions SET expires_at = ? WHERE hash = ?",
                         (db_time(self.db, min(now + sliding, absolute)), h))
        return Principal(acct["id"], acct["scopes"], "", absolute)

    def page_close(self, value):
        """Ends a page session and drops the expired ones."""
        self.db.exec("DELETE FROM seha_page_sessions WHERE hash = ?", (self._page_hash(value),))
        self.db.exec("DELETE FROM seha_page_sessions WHERE absolute_expires_at < ?", (db_time(self.db),))

    def _issue(self, c, acct, family, transport, family_exp):
        access = self.issue_access(acct["id"], acct["scopes"])
        now = self.gw.now()
        rt = REFRESH_PREFIX + _random_token(32)
        exp = min(now + self.gw.config.get("tokens", "refresh_ttl_sliding"), family_exp)
        self.db.exec("INSERT INTO seha_refresh (hash, family, subject, transport, expires_at, family_expires_at, "
                     "used, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                     (self._hash_refresh(rt), family, acct["id"], transport, db_time(self.db, exp),
                      db_time(self.db, family_exp), False, False))
        out = {"access_token": access, "token_type": "Bearer",
               "expires_in": int(self.gw.config.get("tokens", "access_ttl"))}
        if transport == "cookie":
            c.set_cookie(_cookie(rt, int(math.floor(exp - now))))
            out["csrf_token"] = self._csrf_token(rt)
        else:
            out["refresh_token"] = rt
        return out

    def _hash_refresh(self, tok):
        return hmac.new(self._refresh_key, tok.encode(), hashlib.sha256).hexdigest()

    def _consume(self, h):
        """Marks a refresh token used. Returns (record, outcome); outcome is "" on
        success, or unknown, revoked, reused, expired."""
        now = self.gw.now()

        def run(db):
            sql = ("SELECT family, subject, transport, expires_at, family_expires_at, used, revoked "
                   "FROM seha_refresh WHERE hash = ?") + (" FOR UPDATE" if db.lock_rows() else "")
            r = db.first(sql, (h,))
            if r is None:
                return None, "unknown"
            if r["revoked"]:
                return r, "revoked"
            if r["used"]:
                db.exec("UPDATE seha_refresh SET revoked = ? WHERE family = ?", (True, r["family"]))
                return r, "reused"
            exp = parse_time(r["expires_at"]) or 0.0
            fexp = parse_time(r["family_expires_at"]) or 0.0
            if not (now < exp and now < fexp):
                return r, "expired"
            db.exec("UPDATE seha_refresh SET used = ? WHERE hash = ?", (True, h))
            return r, ""

        rec, outcome = self.db.transaction(run)
        if outcome == "":
            try:
                self.db.exec("DELETE FROM seha_refresh WHERE family_expires_at < ?", (db_time(self.db, now),))
            except Exception:  # noqa: BLE001 - cleanup only
                pass
        return rec, outcome

    def refresh(self, c):
        rt, transport = _presented(c, str(c.input_dict().get("refresh_token", "")))
        if rt == "":
            raise GatewayError("auth.missing")
        if not _valid_refresh(rt):
            raise GatewayError("auth.invalid")
        rec, outcome = self._consume(self._hash_refresh(rt))
        if outcome == "reused":
            self._revoke_subject(rec["subject"])
            raise GatewayError("auth.revoked")
        if outcome == "revoked":
            raise GatewayError("auth.revoked")
        if outcome == "expired":
            raise GatewayError("auth.expired")
        if outcome == "unknown":
            raise GatewayError("auth.invalid")
        if rec["transport"] != transport:
            self.db.exec("UPDATE seha_refresh SET revoked = ? WHERE family = ?", (True, rec["family"]))
            raise GatewayError("auth.invalid")
        acct = self._account("id", rec["subject"])
        if acct is None or acct["disabled"]:
            self.db.exec("UPDATE seha_refresh SET revoked = ? WHERE family = ?", (True, rec["family"]))
            raise GatewayError("auth.revoked")
        fexp = parse_time(rec["family_expires_at"])
        return self._issue(c, acct, rec["family"], rec["transport"], self.gw.now() if fexp is None else fexp)

    def _revoke_subject(self, sub):
        sql = ("INSERT INTO seha_revoked_subjects (subject, revoked_before) VALUES (?, ?) "
               "ON DUPLICATE KEY UPDATE revoked_before = VALUES(revoked_before)") if self.db.driver == "mysql" else (
            "INSERT INTO seha_revoked_subjects (subject, revoked_before) VALUES (?, ?) ON CONFLICT (subject) "
            "DO UPDATE SET revoked_before = excluded.revoked_before")
        self.db.exec(sql, (sub, db_time(self.db, self.gw.now())))

    def logout(self, c):
        p = c.principal
        sql = ('INSERT INTO seha_revoked_tokens (jti, "until") VALUES (?, ?) '
               'ON DUPLICATE KEY UPDATE "until" = VALUES("until")') if self.db.driver == "mysql" else (
            "INSERT INTO seha_revoked_tokens (jti, until) VALUES (?, ?) ON CONFLICT (jti) "
            "DO UPDATE SET until = excluded.until")
        self.db.exec(sql, (p.token_id, db_time(self.db, p.expires_at)))
        rt, transport = _presented(c, str(c.input_dict().get("refresh_token", "")))
        if rt and _valid_refresh(rt):
            rec, outcome = self._consume(self._hash_refresh(rt))
            if outcome != "unknown" and rec is not None and rec["subject"] == p.subject:
                self.db.exec("UPDATE seha_refresh SET revoked = ? WHERE family = ?", (True, rec["family"]))
        if transport == "cookie":
            c.set_cookie(_cookie("", 0))
        return {"revoked": True}

    def logout_all(self, c):
        sub = c.principal.subject
        self._revoke_subject(sub)
        self.db.exec("UPDATE seha_refresh SET revoked = ? WHERE subject = ?", (True, sub))
        self.db.exec("DELETE FROM seha_page_sessions WHERE subject = ?", (sub,))
        if c.http.cookie(REFRESH_COOKIE) is not None:
            c.set_cookie(_cookie("", 0))
        return {"revoked": True}

    def register_account(self, c):
        """Always answers "accepted": the response never tells whether the address exists."""
        i = c.input_dict()
        email = str(i.get("email", "")).lower()
        pw = str(i.get("password", ""))
        self._rate_check("register|" + email)
        if not self.hasher.check_policy(pw):
            raise GatewayError("input.invalid", fields=[{"path": "/password", "rule": "password_policy"}])
        h = self.hasher.hash(pw)
        if self._account("email", email) is None:
            try:
                self.db.exec("INSERT INTO accounts (id, email, password_hash, scopes, disabled) VALUES (?, ?, ?, ?, ?)",
                             (new_id(self.gw.now()), email, h, "", False))
            except Exception:
                if self._account("email", email) is None:
                    raise
        return {"accepted": True}

    # ── CSRF ─────────────────────────────────────────────────────────

    def _csrf_token(self, refresh):
        nonce = secrets.token_bytes(CSRF_NONCE)
        return b64(nonce + self._csrf_mac(nonce, refresh))

    def _csrf_mac(self, nonce, refresh):
        return hmac.new(self._csrf_key, nonce + hashlib.sha256(refresh.encode()).digest(), hashlib.sha256).digest()

    def check_csrf(self, req, route_id):
        ck = req.cookie(REFRESH_COOKIE)
        if ck is None:
            return
        deny = GatewayError("csrf.invalid")
        origin = req.header("origin")
        if not origin or origin not in self.gw.config.origins:
            raise deny
        site = req.header("sec-fetch-site")
        if site and site not in ("same-origin", "same-site", "none"):
            raise deny
        if route_id in ("auth.login", "auth.refresh"):
            return
        raw = unb64(req.header("seha-csrf"))
        if raw is None or len(raw) != CSRF_NONCE + 32 or not hmac.compare_digest(
                self._csrf_mac(raw[:CSRF_NONCE], ck), raw[CSRF_NONCE:]):
            raise deny
