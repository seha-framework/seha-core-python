"""Entry of a Python project: a WSGI application (app.py at the project root
exposes `application`) and the threaded server started by ./lode run."""

import http
import os
import socket
import socketserver
import sys
import time
from wsgiref import simple_server

from . import auth, data, mvc, strata, vault
from .i18n import gofmt, t
from .gateway import CATALOG, Gateway, HttpRequest, HttpResponse, base_headers, trace


def models_agree(gw, root):
    """Refuses the start when a model and the table its strata build disagree."""
    if not gw.contract.models:
        return
    try:
        laid = strata.Strata.load(None, root).strata
    except strata.StrataError as e:
        gw._reg_errors.append(str(e))
        return
    gw._reg_errors.extend(gw.contract.models.check_strata(laid))
    from . import typed
    if typed.is_python_project(root):
        old = typed.stale(root, gw.contract.models)
        if old:
            gw._reg_errors.append(gofmt(t("generated model code is out of date: %s (run ./lode cut model <name> --sync)"),
                                        ", ".join(old)))


def boot(root, env=None, clock=None, state_path=None):
    """The gateway of the project at root with its database, sessions and handlers; fails closed."""
    e = os.environ.get("SEHA_ENV", "") if env is None else env
    vault.apply(root, e == "local")
    gw = Gateway.boot(root, env, clock, state_path)
    data.share(gw.open_db)
    data.shared()
    sessions = auth.Service(gw)
    sessions.register()
    gw.load_handlers(os.path.join(root, "app", "handlers"))
    mvc.mount(gw, os.path.join(root, "app", "controllers"), sessions.keys.derive("page-cursor"))
    models_agree(gw, root)
    gw.check()
    return gw


def check(root, env):
    """Checks configuration, contract and handlers without opening the database or reading signing keys."""
    gw = Gateway.boot(root, env, None, ":memory:")

    def refuse(_c):
        raise RuntimeError("check only")

    for r in gw.contract.routes.values():
        if r.handler in auth.ROUTES:
            gw.handle(r.handler, refuse)
    gw.load_handlers(os.path.join(root, "app", "handlers"))
    mvc.mount(gw, os.path.join(root, "app", "controllers"))
    models_agree(gw, root)
    gw.check(signing=False)
    from . import haul
    haul.load(root)
    return gw


def _reason(status):
    try:
        return http.HTTPStatus(status).phrase
    except ValueError:
        return ""


def _send(res, start_response):
    start_response("%d %s" % (res.status, _reason(res.status)), list(res.headers))
    return [res.body]


def unavailable():
    res = HttpResponse()
    base_headers(res)
    res.json(503, {"ok": False, "error": {"code": "SEHA-SYS-0002", "kind": "system.unavailable",
                                          "message": t(CATALOG["system.unavailable"][2])},
                   "meta": {"trace": trace(time.time())}})
    return res


def application_for(gw):
    """WSGI application serving gw; None answers 503 to every request."""

    def application(environ, start_response):
        if gw is None:
            return _send(unavailable(), start_response)
        req = HttpRequest.from_environ(environ, gw.config.get("server", "body_limit"))
        return _send(gw.serve(req), start_response)

    return application


def wsgi(root):
    """WSGI application of the project at root. A refused start answers 503 to every request."""
    try:
        gw = boot(root)
    except Exception as e:  # noqa: BLE001 - logged, then every request gets 503
        sys.stderr.write("seha: start refused: %s\n" % e)
        gw = None
    return application_for(gw)


class _Handler(simple_server.WSGIRequestHandler):
    server_version = "seha"
    sys_version = ""

    def get_environ(self):
        env = super().get_environ()
        env["REQUEST_URI"] = self.path
        return env

    def log_message(self, *args):
        pass

    def handle(self):
        self.raw_requestline = self.rfile.readline(65537)
        if len(self.raw_requestline) > 65536:
            self.send_error(414)
            return
        if not self.parse_request():
            return
        h = _ServerHandler(self.rfile, self.wfile, self.get_stderr(), self.get_environ(), multithread=True)
        h.request_handler = self
        h.run(self.server.get_app())


class _ServerHandler(simple_server.ServerHandler):
    server_software = "seha"

    def log_exception(self, exc_info):
        sys.stderr.write("seha: response failed: %s\n" % exc_info[1])


class _Server(socketserver.ThreadingMixIn, simple_server.WSGIServer):
    daemon_threads = True
    request_queue_size = 128


def serve(gw, host, port, read_timeout=10.0):
    """Threaded HTTP server for gw, until interrupted. Refuses to start when
    a unit serving one of the models does not serve its operations."""
    from .mvc import units
    from .unit import check_units
    errs = check_units(gw.root, gw.contract.models, units(gw.root)[1], routes=gw.route_owners())
    if errs:
        raise RuntimeError("start refused:\n  " + "\n  ".join(errs))
    app = application_for(gw)
    if ":" in host:
        _Server.address_family = socket.AF_INET6
    _Handler.timeout = read_timeout
    srv = simple_server.make_server(host, port, app, server_class=_Server, handler_class=_Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
