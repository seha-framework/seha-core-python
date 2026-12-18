"""The Python gateway served in-process on a copy of examples/forum
(SEHA_ENV=test, SQLite in memory). Skipped when libsodium is missing."""

import io
import itertools
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha import auth, data, sodium  # noqa: E402
from seha.deposits import Deposits  # noqa: E402
from seha.gateway import Gateway, HttpRequest  # noqa: E402
from seha.keys import Keys, Password  # noqa: E402
from seha.log import Logger  # noqa: E402
from seha.strata import Strata  # noqa: E402

FORUM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "examples", "forum")
PW = "motdepasse-solide-42"


@unittest.skipUnless(sodium.available(), "libsodium missing")
class GatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="seha-gw-")
        for d in ("config", "contract", "data"):
            shutil.copytree(os.path.join(FORUM, d), os.path.join(cls.root, d))
        shutil.copy(os.path.join(FORUM, "seha.toml"), cls.root)
        os.mkdir(os.path.join(cls.root, "var"), 0o700)
        Keys.rotate(os.path.join(cls.root, "var", "keys"))
        gw = Gateway.boot(cls.root, "test", None, ":memory:")
        db = gw.open_db()
        data.share(lambda: db)
        cls.steps = Strata.load(db, cls.root).lay()
        s = Deposits.load(cls.root)
        cls.rows = s.run(db, s.order(["reference"]), False, 7)
        auth.Service(gw).register()
        gw.handle("system.health", lambda c: {"status": "up"})
        gw.handle("forum.me", lambda c: {"name": None, "moderator": c.request().has_scope("forum:moderate")})
        gw.handle("forum.categories", lambda c: {"categories": []})
        gw.handle("community.stats", lambda c: {"members": "many"})
        h = Password(8192, 1, 1, 12, 128)
        db.exec("INSERT INTO accounts (id, email, password_hash, scopes, disabled) VALUES (?, ?, ?, ?, ?)",
                (auth.new_id(), "ana@example.org", h.hash(PW), "forum:moderate", False))
        gw.log = Logger("error", io.StringIO())
        cls.gw, cls.db = gw, db
        cls.ips = ("10.0.%d.%d" % (n // 250, n % 250 + 1) for n in itertools.count())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root)
        data.share(None)

    def call(self, method, target, body=None, headers=None):
        hs = {k.lower(): [v] for k, v in (headers or {}).items()}
        raw = b""
        if body is not None:
            hs["content-type"] = ["application/json"]
            raw = json.dumps(body).encode()
        res = self.gw.serve(HttpRequest(method, target, hs, raw, next(self.ips)))
        return res.status, json.loads(res.body), res

    def login(self):
        s, b, _ = self.call("POST", "/v1/auth/login", {"email": "ana@example.org", "password": PW,
                                                       "transport": "body"})
        self.assertEqual(s, 200, b)
        return b["data"]

    def test_setup(self):
        self.assertEqual(len(self.steps), 2)
        self.assertGreater(self.rows.get("reference", 0), 0)

    def test_health_and_headers(self):
        s, b, res = self.call("GET", "/v1/health")
        self.assertEqual((s, b["data"]["status"]), (200, "up"))
        self.assertEqual(res.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.get("Cache-Control"), "no-store")
        self.assertEqual(res.get("Referrer-Policy"), "no-referrer")
        self.assertRegex(res.get("Seha-Trace"), r"\A[0-9A-HJKMNP-TV-Z]{26}\Z")

    def test_routing(self):
        self.assertEqual(self.call("GET", "/v1/nope")[0], 404)
        s, _, res = self.call("DELETE", "/v1/health")
        self.assertEqual((s, res.get("Allow")), (405, "GET"))
        self.assertEqual(self.call("GET", "/v1/forum/topics/%zz")[0], 404)

    def test_log_names_failed_route(self):
        out, old = io.StringIO(), self.gw.log
        self.gw.log = Logger("info", out)
        try:
            self.call("GET", "/v1/forum/me")
            self.call("GET", "/v1/nope")
        finally:
            self.gw.log = old
        routes = [json.loads(line)["route"] for line in out.getvalue().splitlines()
                  if json.loads(line)["msg"] == "request"]
        self.assertEqual(routes, ["forum.me", "-"])

    def test_auth_required(self):
        self.assertEqual(self.call("GET", "/v1/forum/me")[1]["error"]["kind"], "auth.missing")
        b = self.call("GET", "/v1/forum/me", headers={"Authorization": "Bearer v4.public.AAAA"})[1]
        self.assertEqual(b["error"]["kind"], "auth.invalid")

    def test_login_flow(self):
        s, b, _ = self.call("POST", "/v1/auth/login", {"email": "ana@example.org", "password": "mauvais-mot-de-passe"})
        self.assertEqual((s, b["error"]["kind"]), (401, "auth.invalid"))
        s, b, _ = self.call("POST", "/v1/auth/login", {"email": "ana@example.org", "password": PW, "role": "admin"})
        self.assertEqual((s, b["error"]["fields"][0]["path"]), (422, "/role"))
        tok = self.login()
        hdr = {"Authorization": "Bearer " + tok["access_token"]}
        s, b, _ = self.call("GET", "/v1/forum/me", headers=hdr)
        self.assertEqual((s, b["data"]["moderator"]), (200, True))
        # refresh rotates; the old refresh token then revokes the family and the subject
        s, b, _ = self.call("POST", "/v1/auth/refresh", {"refresh_token": tok["refresh_token"]})
        self.assertEqual(s, 200, b)
        s, b, _ = self.call("POST", "/v1/auth/refresh", {"refresh_token": tok["refresh_token"]})
        self.assertEqual(b["error"]["kind"], "auth.revoked")
        self.assertEqual(self.call("GET", "/v1/forum/me", headers=hdr)[1]["error"]["kind"], "auth.revoked")
        self.db.exec("DELETE FROM seha_revoked_subjects")

    def test_logout(self):
        tok = self.login()
        hdr = {"Authorization": "Bearer " + tok["access_token"]}
        self.assertEqual(self.call("POST", "/v1/auth/logout", {}, hdr)[0], 200)
        self.assertEqual(self.call("GET", "/v1/forum/me", headers=hdr)[1]["error"]["kind"], "auth.revoked")

    def test_query(self):
        b = self.call("GET", "/v1/forum/topics?page=1&page=2")[1]
        self.assertEqual(b["error"]["kind"], "request.param_repeated")
        self.assertEqual(self.call("GET", "/v1/forum/topics?page=0")[1]["error"]["kind"], "input.invalid")
        self.assertEqual(self.call("GET", "/v1/forum/topics?a=%zz")[1]["error"]["kind"], "request.malformed")

    def test_body_rules(self):
        s, b, res = self.gw.serve(HttpRequest("POST", "/v1/auth/login", {"content-type": ["text/plain"]},
                                              b"{}", "127.0.0.1")).status, None, None
        self.assertEqual(s, 415)
        res = self.gw.serve(HttpRequest("POST", "/v1/auth/login", {"content-type": ["application/json"]},
                                        b'{"email":"a@b.c","email":"x@y.z"}', "127.0.0.1"))
        self.assertEqual(res.status, 400)
        res = self.gw.serve(HttpRequest("GET", "/v1/health", {"content-length": ["2"]}, b"{}", "127.0.0.1"))
        self.assertEqual(res.status, 400)

    def test_paginate(self):
        orig = self.gw._handlers["forum.categories"]
        try:
            for nxt, limit, want in (("abc.def", 20, {"limit": 20, "next": "abc.def"}), ("", 50, {"limit": 50})):
                def h(c, nxt=nxt, limit=limit):
                    c.request().paginate(nxt, limit)
                    return {"categories": []}
                self.gw._handlers["forum.categories"] = h
                s, b, _ = self.call("GET", "/v1/forum/categories")
                self.assertEqual((s, b["meta"].get("page")), (200, want), b)
            for nxt, limit in (("a", 0), ("a", 101), ("a b", 10), ("a" * 513, 10)):
                def bad(c, nxt=nxt, limit=limit):
                    c.paginate(nxt, limit)
                    return {"categories": []}
                self.gw._handlers["forum.categories"] = bad
                self.assertEqual(self.call("GET", "/v1/forum/categories")[0], 500)
        finally:
            self.gw._handlers["forum.categories"] = orig
        self.assertNotIn("page", self.call("GET", "/v1/forum/categories")[1]["meta"])

    def test_output_checked(self):
        s, b, _ = self.call("GET", "/v1/community/stats")
        self.assertEqual(s, 500)
        self.assertNotIn("many", json.dumps(b))

    def test_cors(self):
        s, _, res = self.call("OPTIONS", "/v1/forum/topics", headers={
            "Origin": "http://localhost:18800", "Access-Control-Request-Method": "POST"})
        self.assertEqual(s, 403)
        self.assertIsNone(res.get("Access-Control-Allow-Origin"))

    def test_csrf_with_cookie(self):
        b = self.call("POST", "/v1/auth/login", {"email": "ana@example.org", "password": PW},
                      {"Cookie": "__Host-seha_rt=seha_rt_x"})[1]
        self.assertEqual(b["error"]["kind"], "csrf.invalid")

    def test_handler_registration(self):
        gw = Gateway.boot(self.root, "test", None, ":memory:")
        gw.handle("nope.nothing", lambda c: {})
        with self.assertRaises(RuntimeError) as e:
            gw.check()
        self.assertIn("no route declares it", str(e.exception))
        self.assertTrue(re.search(r"route system\.health: no handler", str(e.exception)))


if __name__ == "__main__":
    unittest.main()
