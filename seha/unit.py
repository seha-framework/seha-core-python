"""SEHA unit protocol v1 server: serves operations to an authenticated
gateway over a Unix socket."""

import base64
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import selectors
import signal
import socket
import stat
import struct
import sys
import time

from . import strictjson
from .schema import Schema

VERSION = 1
MAX_FRAME = 1 << 20
HANDSHAKE_SECONDS = 2.0
_TOKEN_RE = re.compile(r"\A[A-Za-z0-9_-]{43}\Z")
_SCHEMA_PATH = re.compile(r"\Aschemas/[a-z0-9_.-]+\.json\Z")


class UnitError(Exception):
    """An error whose kind belongs to the SEHA catalogue; forwarded to the gateway."""

    def __init__(self, kind, message="", fields=None):
        super().__init__(message or kind)
        self.kind = kind
        self.message = message or kind
        self.fields = fields or []


class Request:
    """A call received from the gateway. The input was validated by the gateway."""

    __slots__ = ("op", "trace", "subject", "scopes", "params", "query", "input", "_page", "_pager", "list_page")

    def __init__(self, op, trace, subject, scopes, params, query, input):
        self.op, self.trace, self.subject = op, trace, subject
        self.scopes, self.params, self.query, self.input = scopes, params, query, input
        self._page = None
        self._pager = None
        self.list_page = None

    def bind_page(self, sign_in, sign_out):
        self._page = (sign_in, sign_out)

    def bind_pager(self, pager):
        self._pager = pager

    def paginate(self, next, limit):
        """Adds meta.page to the response: the page size and the cursor of the
        next page (empty on the last page)."""
        self.list_page = {"limit": limit} if next == "" else {"limit": limit, "next": next}
        if self._pager is not None:
            self._pager(self.list_page)

    def sign_in(self, email, password):
        """Checks the credentials and opens a page session. Bad credentials come
        back as a form error on the field "password". Page routes of the gateway only."""
        if self._page is None:
            raise RuntimeError("SignIn is only available on page routes with page sessions")
        self._page[0](email, password)

    def sign_out(self):
        """Closes the page session of the request, if any."""
        if self._page is None:
            raise RuntimeError("SignOut is only available on page routes with page sessions")
        self._page[1]()

    @classmethod
    def from_message(cls, m):
        p = m.get("principal")
        params = m.get("params") if isinstance(m.get("params"), dict) else {}
        for k, v in params.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise UnitError("request.malformed", "invalid params")
        sub = p.get("sub") if isinstance(p, dict) and isinstance(p.get("sub"), str) else None
        scopes = [s for s in p.get("scopes", [])] if isinstance(p, dict) and isinstance(p.get("scopes"), list) else []
        return cls(
            m.get("op") if isinstance(m.get("op"), str) else "",
            m.get("trace") if isinstance(m.get("trace"), str) else "",
            sub,
            [s for s in scopes if isinstance(s, str)],
            params,
            m.get("query") if isinstance(m.get("query"), dict) else {},
            m.get("input"),
        )

    def has_scope(self, scope):
        return scope in self.scopes

    def require_scope(self, scope):
        if not self.has_scope(scope):
            raise UnitError("authz.scope_missing", "missing scope")

    def require_subject(self):
        if self.subject is None:
            raise UnitError("auth.missing", "authentication required")
        return self.subject


def token_from_env():
    raw = os.environ.get("SEHA_UNIT_TOKEN", "")
    if not _TOKEN_RE.match(raw):
        raise RuntimeError("SEHA_UNIT_TOKEN must be 32 bytes, base64url")
    b = base64.urlsafe_b64decode(raw + "=")
    if len(b) != 32:
        raise RuntimeError("SEHA_UNIT_TOKEN must be 32 bytes, base64url")
    return b


class _Conn:
    __slots__ = ("sock", "buf", "state", "nonce", "since")

    def __init__(self, sock, nonce):
        self.sock, self.buf, self.state, self.nonce, self.since = sock, b"", "hello", nonce, time.monotonic()


class Server:
    def __init__(self, token):
        if not isinstance(token, (bytes, bytearray)) or len(token) != 32:
            raise ValueError("unit token must be 32 bytes")
        self._token = bytes(token)
        self._handlers = {}
        self._inputs = {}
        self._running = True
        self._conns = {}

    def handle(self, op, fn, input=None):
        """Registers fn for op. The input is validated again here against input."""
        self._handlers[op] = fn
        if input is not None:
            self._inputs[op] = input

    def load_handlers(self, directory, contract_dir):
        """Registers every handler module of directory (sorted by name). Each
        module defines OP, INPUT ("schemas/x.json" or None) and handle(r)."""
        contract = os.path.realpath(contract_dir)
        if not os.path.isdir(contract):
            raise RuntimeError("contract directory %s not found" % contract_dir)
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".py") or name.startswith("_"):
                continue
            path = os.path.join(directory, name)
            spec = importlib.util.spec_from_file_location("seha_handler_" + name[:-3], path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            op = getattr(mod, "OP", None)
            fn = getattr(mod, "handle", None)
            if not isinstance(op, str) or not callable(fn):
                raise RuntimeError("%s: must define OP (str) and handle(r)" % name)
            if op in self._handlers:
                raise RuntimeError("%s: operation %s registered twice" % (name, op))
            schema = None
            inp = getattr(mod, "INPUT", None)
            if inp is not None:
                if not isinstance(inp, str) or not _SCHEMA_PATH.match(inp):
                    raise RuntimeError("%s: INPUT must be schemas/<name>.json" % name)
                full = os.path.realpath(os.path.join(contract, inp))
                if not full.startswith(contract + os.sep) or not os.path.isfile(full):
                    raise RuntimeError("%s: %s not found in the contract" % (name, inp))
                schema = Schema.from_file(full)
            self.handle(op, fn, schema)

    def serve_models(self, root, unit_name=None, db=None):
        """Serves model:<m>.find|list|create|update|delete for the models of
        contract/models/ that name this unit (unit = "..."): the repository of
        another unit's controllers. Inputs are validated again here with the
        derived schemas; list cursors are signed with the project's key ring."""
        from .config import Config
        from .data import Db
        from .keys import Keys
        from .model import ModelSet
        from .repo import Repo
        name = unit_name or os.environ.get("SEHA_UNIT_NAME", "")
        models = ModelSet.load(root)
        mine = [m for m in sorted(models) if models[m].unit == name]
        if not mine:
            return []
        cfg = Config.load(root, os.environ.get("SEHA_ENV", "local") or "local")
        d = cfg.get("tokens", "key_dir")
        key = Keys.load(d if d.startswith("/") else os.path.join(root, d)).derive("page-cursor")
        conn = db or Db.from_env()
        for m in mine:
            self._model_ops(Repo(models, m, conn, key), Schema.compile(models.schema(m, "create")),
                            Schema.compile(models.schema(m, "update")))
        return mine

    def _model_ops(self, repo, create, update):
        def payload(r, *keys):
            p = r.input if isinstance(r.input, dict) else None
            if p is None or set(p) - set(keys):
                raise UnitError("request.malformed", "invalid model operation")
            return p

        def checked(schema, v):
            clean, errs = schema.validate(v)
            if errs:
                raise UnitError("input.invalid", "invalid input", errs)
            return clean

        def ident(v):
            if isinstance(v, bool) or not isinstance(v, (str, int)):
                raise UnitError("request.malformed", "invalid id")
            return v

        def find(r):
            return repo.find(ident(payload(r, "id").get("id")))

        def list_(r):
            p = payload(r, "filter", "order", "desc", "cursor", "limit")
            rows, nxt = repo.list(p.get("filter") or {}, p.get("order") or "", bool(p.get("desc")),
                                  p.get("cursor") or "", p.get("limit") or 0)
            return {"items": rows, "next": nxt}

        def create_(r):
            p = payload(r, "input", "fixed")
            return repo.create(checked(create, p.get("input")), p.get("fixed") or {})

        def update_(r):
            p = payload(r, "id", "input")
            return repo.update(ident(p.get("id")), checked(update, p.get("input")))

        def delete(r):
            return repo.delete(ident(payload(r, "id").get("id")))

        prefix = "model:%s." % repo.name
        for op, fn in (("find", find), ("list", list_), ("create", create_), ("update", update_), ("delete", delete)):
            self.handle(prefix + op, fn)

    def operations(self):
        return sorted(self._handlers)

    def stop(self, *_):
        self._running = False

    def serve(self, path):
        """Listens on path: owner-only directory, 0600 socket."""
        d = os.path.dirname(path)
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
        if stat.S_ISLNK(st.st_mode) or st.st_mode & 0o077:
            raise RuntimeError("%s must be a directory with mode 0700" % d)
        if os.path.lexists(path):
            os.unlink(path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            srv.bind(path)
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
        srv.listen(64)
        srv.setblocking(False)
        signal.signal(signal.SIGINT, self.stop)
        signal.signal(signal.SIGTERM, self.stop)
        sel = selectors.DefaultSelector()
        sel.register(srv, selectors.EVENT_READ, None)
        try:
            while self._running:
                for key, _ in sel.select(timeout=0.2):
                    if key.data is None:
                        self._accept(srv, sel)
                    else:
                        self._readable(key.fileobj, sel)
                self._expire(sel)
        finally:
            for c in list(self._conns.values()):
                self._drop(c.sock, sel)
            sel.close()
            srv.close()
            try:
                os.unlink(path)
            except OSError:
                pass

    def _accept(self, srv, sel):
        try:
            s, _ = srv.accept()
        except (BlockingIOError, InterruptedError):
            return
        s.setblocking(True)
        s.settimeout(5)
        nonce = secrets.token_bytes(32)
        c = _Conn(s, nonce)
        self._conns[s.fileno()] = c
        sel.register(s, selectors.EVENT_READ, c)
        if not self._write(s, {"t": "challenge", "v": VERSION,
                               "nonce": base64.urlsafe_b64encode(nonce).rstrip(b"=").decode()}):
            self._drop(s, sel)

    def _expire(self, sel):
        now = time.monotonic()
        for c in list(self._conns.values()):
            if c.state == "hello" and now - c.since > HANDSHAKE_SECONDS:
                self._drop(c.sock, sel)

    def _drop(self, s, sel):
        c = self._conns.pop(s.fileno(), None) if s.fileno() >= 0 else None
        if c is not None:
            try:
                sel.unregister(s)
            except (KeyError, ValueError):
                pass
            s.close()

    def _readable(self, s, sel):
        c = self._conns.get(s.fileno())
        if c is None:
            return
        try:
            chunk = s.recv(65536)
        except OSError:
            chunk = b""
        if not chunk:
            self._drop(s, sel)
            return
        c.buf += chunk
        while s.fileno() in self._conns:
            if len(c.buf) < 4:
                return
            n = struct.unpack(">I", c.buf[:4])[0]
            if n == 0 or n > MAX_FRAME:
                self._drop(s, sel)
                return
            if len(c.buf) < 4 + n:
                return
            raw, c.buf = c.buf[4:4 + n], c.buf[4 + n:]
            try:
                msg = strictjson.decode(raw)
            except strictjson.Rejected:
                msg = None
            if not isinstance(msg, dict) or not self._frame(c, msg):
                self._drop(s, sel)
                return

    def _proof(self, role, nonce):
        return hmac.new(self._token, b"seha-unit/" + role.encode() + nonce, hashlib.sha256).hexdigest()

    def _frame(self, c, msg):
        if c.state == "ready" and msg.get("t") == "ops":
            mid = msg.get("id")
            if not isinstance(mid, int) or isinstance(mid, bool):
                return False
            return self._write(c.sock, {"t": "ops", "id": mid, "ops": self.operations()})
        if c.state == "hello":
            proof = msg.get("proof")
            if msg.get("t") != "hello" or not isinstance(proof, str) \
                    or not hmac.compare_digest(self._proof("gateway", c.nonce), proof):
                return False
            c.state = "ready"
            return self._write(c.sock, {"t": "ready", "proof": self._proof("unit", c.nonce)})
        mid = msg.get("id")
        if msg.get("t") != "call" or not isinstance(mid, int) or isinstance(mid, bool):
            return False
        return self._write(c.sock, self._dispatch(msg))

    def _dispatch(self, msg):
        out = {"t": "result", "id": msg["id"], "ok": False}
        op = msg.get("op")
        h = self._handlers.get(op) if isinstance(op, str) else None
        if h is None:
            out["error"] = {"kind": "resource.not_found", "message": "unknown operation"}
            return out
        deadline = msg.get("deadline_ms")
        if not isinstance(deadline, int) or isinstance(deadline, bool) or deadline <= 0 or deadline > 60000:
            out["error"] = {"kind": "request.malformed", "message": "invalid deadline"}
            return out
        schema = self._inputs.get(op)
        if schema is not None:
            clean, errs = schema.validate(msg.get("input"))
            if errs is not None:
                out["error"] = {"kind": "input.invalid", "message": "invalid input", "fields": errs}
                return out
            msg["input"] = clean
        try:
            req = Request.from_message(msg)
            data = h(req)
            res = {"t": "result", "id": msg["id"], "ok": True, "data": data}
            if req.list_page is not None:
                res["page"] = req.list_page
            return res
        except UnitError as e:
            out["error"] = {"kind": e.kind, "message": e.message}
            if e.fields:
                out["error"]["fields"] = e.fields
            return out
        except Exception as e:  # noqa: BLE001 - details stay in the unit's log
            sys.stderr.write("seha unit: handler %s failed: %s\n" % (op, type(e).__name__))
            out["error"] = {"kind": "system.fault", "message": "unit handler failed"}
            return out

    def _write(self, s, msg):
        try:
            body = strictjson.encode(msg).encode("utf-8")
        except (TypeError, ValueError):
            body = strictjson.encode({"t": "result", "id": msg.get("id"), "ok": False,
                                      "error": {"kind": "system.fault", "message": "unserializable result"}}).encode()
        if len(body) > MAX_FRAME:
            return False
        try:
            s.sendall(struct.pack(">I", len(body)) + body)
            return True
        except OSError:
            return False


def _proof(token, role, nonce):
    return hmac.new(token, b"seha-unit/" + role.encode() + nonce, hashlib.sha256).hexdigest()


class Client:
    """Calls the operations of another unit through its socket, after the
    mutual handshake (the caller takes the gateway's side)."""

    def __init__(self, path, token):
        if not isinstance(token, (bytes, bytearray)) or len(token) != 32:
            raise ValueError("unit token must be 32 bytes")
        self.path, self.token, self._next = path, bytes(token), 0

    @staticmethod
    def _recv(s, n):
        b = b""
        while len(b) < n:
            chunk = s.recv(n - len(b))
            if not chunk:
                raise ConnectionError("unit closed the connection")
            b += chunk
        return b

    def _read(self, s):
        n = struct.unpack(">I", self._recv(s, 4))[0]
        if n > MAX_FRAME:
            raise ConnectionError("frame too large")
        return strictjson.decode(self._recv(s, n))

    @staticmethod
    def _send(s, msg):
        body = strictjson.encode(msg).encode("utf-8")
        s.sendall(struct.pack(">I", len(body)) + body)

    def _connect(self):
        """An authenticated connection; raises OSError or ConnectionError."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.settimeout(HANDSHAKE_SECONDS)
            s.connect(self.path)
            ch = self._read(s)
            nonce = base64.urlsafe_b64decode(str(ch.get("nonce", "")) + "=")
            if ch.get("t") != "challenge" or ch.get("v") != 1 or len(nonce) != 32:
                raise ConnectionError("bad challenge")
            self._send(s, {"t": "hello", "proof": _proof(self.token, "gateway", nonce)})
            ready = self._read(s)
            if ready.get("t") != "ready" or not hmac.compare_digest(
                    str(ready.get("proof", "")), _proof(self.token, "unit", nonce)):
                raise ConnectionError("bad proof")
            return s
        except BaseException:
            s.close()
            raise

    def operations(self, timeout=2.0):
        """The operations the unit serves; raises OSError, ValueError or
        ConnectionError when it cannot tell."""
        s = self._connect()
        try:
            self._next += 1
            s.settimeout(timeout)
            self._send(s, {"t": "ops", "id": self._next})
            res = self._read(s)
            ops = res.get("ops")
            if res.get("t") != "ops" or res.get("id") != self._next or not isinstance(ops, list):
                raise ConnectionError("unit protocol violation")
            return [o for o in ops if isinstance(o, str)]
        finally:
            s.close()

    def call(self, op, input=None, timeout=10.0, trace=""):
        """Returns the data of the operation; a refused call raises UnitError
        (system.unavailable when the unit cannot be reached)."""
        return self.request(op, trace, None, {}, {}, input, timeout).get("data")

    def request(self, op, trace, principal, params, query, input, timeout):
        """Sends one call and returns the result message (data, page)."""
        try:
            s = self._connect()
        except (OSError, ValueError, ConnectionError):
            raise UnitError("system.unavailable", "unit unreachable") from None
        try:
            self._next += 1
            s.settimeout(timeout)
            self._send(s, {"t": "call", "id": self._next, "op": op, "trace": trace,
                           "deadline_ms": int(timeout * 1000), "principal": principal, "params": params,
                           "query": query, "input": input})
            res = self._read(s)
            if res.get("t") != "result" or res.get("id") != self._next:
                raise ConnectionError("unit protocol violation")
        except (OSError, ValueError, ConnectionError):
            raise UnitError("system.unavailable", "unit unreachable") from None
        finally:
            s.close()
        if not res.get("ok"):
            e = res.get("error") or {}
            raise UnitError(str(e.get("kind") or "system.fault"), "", e.get("fields") or [])
        return res


MODEL_OPS = ("find", "list", "create", "update", "delete")


def check_units(root, models, me, wait=10.0, routes=None):
    """Asks every unit serving one of models (other than me), or given a route
    (routes: id -> owning unit), for its operations, waiting up to wait seconds
    for it to answer. Returns the errors: an unreachable unit, or one missing
    a route given to it or an operation of its models."""
    from .i18n import t
    want = {}
    for rid, owner in sorted((routes or {}).items()):
        if owner and owner != me:
            want.setdefault(owner, []).append(rid)
    for name in sorted(models):
        owner = models[name].unit
        if owner and owner != me:
            want.setdefault(owner, []).extend("model:%s.%s" % (name, op) for op in MODEL_OPS)
    if not want:
        return []
    token = token_from_env()
    errs = []
    for owner, ops in sorted(want.items()):
        cl = Client(os.path.join(root, "var", "run", owner + ".sock"), token)
        deadline, served, last = time.monotonic() + wait, None, None
        while served is None:
            try:
                served = cl.operations()
            except (OSError, ValueError, ConnectionError) as e:
                last = e
                if time.monotonic() > deadline:
                    break
                time.sleep(0.1)
        if served is None:
            errs.append(t("unit %s is unreachable: %v").replace("%v", "%s") % (owner, last or "-"))
            continue
        missing = [o for o in ops if o not in served]
        if missing:
            errs.append(t("unit %s does not serve %s") % (owner, ", ".join(missing)))
    return errs
