"""Controllers: default actions, a written action and the start refusals."""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha import data, mvc  # noqa: E402
from seha.gateway import Gateway, HttpRequest  # noqa: E402
from seha.log import Logger  # noqa: E402
from seha.model import ModelSet  # noqa: E402
from seha.strata import Strata  # noqa: E402

FORUM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "examples", "forum")

NOTE = """model = "note"
timestamps = true
order = ["rank"]
filter = ["rank"]

[[field]]
name = "title"
type = "string"
length = 80
required = true

[[field]]
name = "rank"
type = "int"
min = 0
max = 9
default = 0
"""

RESOURCE = """
[[resource]]
name = "notes"
model = "note"
path = "/v1/notes"
access = "public"
public_reason = "Notes are public in this test."
public_write_reason = "Anyone may write notes in this test."
actions = ["index", "show", "create", "update", "delete"]
"""


def project(extra_model=""):
    root = tempfile.mkdtemp(prefix="seha-mvc-")
    for d in ("config", "contract", "data"):
        shutil.copytree(os.path.join(FORUM, d), os.path.join(root, d))
    shutil.copy(os.path.join(FORUM, "seha.toml"), root)
    os.makedirs(os.path.join(root, "contract", "models"), exist_ok=True)
    with open(os.path.join(root, "contract", "models", "note.toml"), "w") as fh:
        fh.write(NOTE + extra_model)
    with open(os.path.join(root, "contract", "routes.toml"), "a") as fh:
        fh.write(RESOURCE)
    sid = "29991231_000000_create_notes"
    os.makedirs(os.path.join(root, "data", "strata", sid))
    with open(os.path.join(root, "data", "strata", sid, "strata.toml"), "w") as fh:
        fh.write(ModelSet.load(root).stratum_toml("note", sid))
    os.makedirs(os.path.join(root, "app", "controllers"))
    os.mkdir(os.path.join(root, "var"), 0o700)
    return root


def controller(root, name, body=""):
    with open(os.path.join(root, "app", "controllers", name + ".py"), "w") as fh:
        fh.write(body)


class MvcTest(unittest.TestCase):
    def boot(self, root):
        gw = Gateway.boot(root, "test", None, ":memory:")
        gw.log = Logger("error", io.StringIO())
        db = gw.open_db()
        Strata.load(db, root).lay()
        mvc.mount(gw, os.path.join(root, "app", "controllers"), b"k" * 32, lambda: db)
        self.addCleanup(shutil.rmtree, root)
        return gw

    def call(self, gw, method, target, body=None):
        hs = {}
        raw = b""
        if body is not None:
            hs["content-type"] = ["application/json"]
            raw = json.dumps(body).encode()
        res = gw.serve(HttpRequest(method, target, hs, raw, "10.0.0.1"))
        return res.status, json.loads(res.body)

    def test_default_actions(self):
        root = project()
        controller(root, "notes")
        gw = self.boot(root)
        self.assertEqual([e for e in gw._reg_errors if "notes" in e], [])
        ids = []
        for i, title in enumerate("abc"):
            s, b = self.call(gw, "POST", "/v1/notes", {"title": title, "rank": i})
            self.assertEqual(s, 201, b)
            ids.append(b["data"]["id"])
        s, b = self.call(gw, "GET", "/v1/notes?limit=2&order=rank")
        self.assertEqual((s, len(b["data"]["items"]), b["meta"]["page"]["limit"]), (200, 2, 2), b)
        s, b = self.call(gw, "GET", "/v1/notes?limit=2&order=rank&cursor=" + b["meta"]["page"]["next"])
        self.assertEqual([x["title"] for x in b["data"]["items"]], ["c"])
        self.assertEqual(b["meta"]["page"], {"limit": 2})
        s, b = self.call(gw, "GET", "/v1/notes?rank=1")
        self.assertEqual([x["title"] for x in b["data"]["items"]], ["b"])
        self.assertEqual(self.call(gw, "GET", "/v1/notes/" + ids[1])[1]["data"]["title"], "b")
        self.assertEqual(self.call(gw, "PATCH", "/v1/notes/" + ids[1], {"title": "B"})[1]["data"]["title"], "B")
        self.assertEqual(self.call(gw, "DELETE", "/v1/notes/" + ids[1])[1]["data"], {"id": ids[1]})
        self.assertEqual(self.call(gw, "GET", "/v1/notes/" + ids[1])[0], 404)
        s, b = self.call(gw, "GET", "/v1/notes?order=title")
        self.assertEqual((s, b["error"]["fields"]), (422, [{"path": "/order", "rule": "enum"}]))

    def test_written_action(self):
        root = project()
        controller(root, "notes", "def show(r):\n    return {'id': r.params['id'], 'title': 'written', 'rank': 0,"
                                  " 'created_at': '2026-12-17T00:00:00Z', 'updated_at': '2026-12-17T00:00:00Z'}\n")
        gw = self.boot(root)
        s, b = self.call(gw, "GET", "/v1/notes/0193a000-0000-7000-8000-000000000001")
        self.assertEqual(b["data"]["title"], "written", b)

    def test_refusals(self):
        root = project()
        gw = self.boot(root)
        self.assertTrue(any("no controller" in e for e in gw._reg_errors))
        root = project()
        controller(root, "notes")
        controller(root, "ghosts")
        self.assertTrue(any("ghosts" in e for e in self.boot(root)._reg_errors))
        root = project('\n[[field]]\nname = "token"\ntype = "string"\nlength = 40\nsecret = true\n')
        controller(root, "notes")
        self.assertTrue(any("token" in e for e in self.boot(root)._reg_errors))
        root = project()
        with open(os.path.join(root, "contract", "routes.toml")) as fh:
            src = fh.read()
        with open(os.path.join(root, "contract", "routes.toml"), "w") as fh:
            fh.write(src.replace('actions = ["index", "show", "create", "update", "delete"]', 'actions = ["index"]'))
        controller(root, "notes", "def delete(r):\n    return {}\n")
        self.assertTrue(any("not declared" in e for e in self.boot(root)._reg_errors))


class ModelUnitTest(unittest.TestCase):
    def test_model_operations(self):
        from seha.data import Db
        from seha.keys import Keys
        from seha.unit import Request, Server, UnitError
        root = project()
        self.addCleanup(shutil.rmtree, root)
        p = os.path.join(root, "contract", "models", "note.toml")
        with open(p) as fh:
            src = fh.read()
        with open(p, "w") as fh:
            fh.write(src.replace('timestamps = true', 'timestamps = true\nunit = "data"', 1))
        Keys.rotate(os.path.join(root, "var", "keys"))
        db = Db.connect("sqlite", "sqlite::memory:")
        Strata.load(db, root).lay()
        srv = Server(b"t" * 32)
        os.environ["SEHA_ENV"] = "test"
        self.assertEqual(srv.serve_models(root, "data", db), ["note"])
        self.assertEqual(srv.serve_models(root, "other", db), [])

        def call(op, inp):
            return srv._handlers["model:note." + op](Request.from_message({"op": op, "input": inp}))

        row = call("create", {"input": {"title": "a", "rank": 2}, "fixed": {}})
        self.assertEqual((row["title"], row["rank"]), ("a", 2))
        with self.assertRaises(UnitError) as e:
            call("create", {"input": {"title": "a", "rank": 99}, "fixed": {}})
        self.assertEqual((e.exception.kind, e.exception.fields[0]["path"]), ("input.invalid", "/rank"))
        call("create", {"input": {"title": "b"}, "fixed": {}})
        page = call("list", {"filter": {}, "order": "rank", "desc": False, "cursor": "", "limit": 1})
        self.assertEqual(len(page["items"]), 1)
        self.assertNotEqual(page["next"], "")
        self.assertEqual(call("find", {"id": row["id"]})["title"], "a")
        self.assertEqual(call("update", {"id": row["id"], "input": {"title": "A"}})["title"], "A")
        self.assertEqual(call("delete", {"id": row["id"]}), {"id": row["id"]})
        with self.assertRaises(UnitError):
            call("find", {"id": row["id"], "extra": 1})


VOLATILE = __import__("re").compile(r'[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}|\d{4}-\d\d-\d\dT[0-9:.]+Z|"trace": ?"[0-9A-Z]{26}"|"next": ?"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"')


class PolyglotTest(MvcTest):
    """A Python controller gives the same answers whether its model is served
    here or by a Python or PHP unit."""

    def scenario(self, gw):
        out, ids = [], []

        def add(r):
            out.append("%d %s" % (r[0], VOLATILE.sub("~", json.dumps(r[1], sort_keys=True))))
            return r

        for i, title in enumerate("abc"):
            ids.append(add(self.call(gw, "POST", "/v1/notes", {"title": title, "rank": i}))[1]["data"]["id"])
        nxt = add(self.call(gw, "GET", "/v1/notes?limit=2&order=rank"))[1]["meta"]["page"]["next"]
        add(self.call(gw, "GET", "/v1/notes?limit=2&order=rank&cursor=" + nxt))
        add(self.call(gw, "GET", "/v1/notes?order=title"))
        add(self.call(gw, "GET", "/v1/notes?rank=1"))
        add(self.call(gw, "POST", "/v1/notes", {"title": "x", "rank": 12}))
        add(self.call(gw, "GET", "/v1/notes/" + ids[1]))
        add(self.call(gw, "PATCH", "/v1/notes/" + ids[1], {"title": "B"}))
        add(self.call(gw, "DELETE", "/v1/notes/" + ids[1]))
        add(self.call(gw, "GET", "/v1/notes/" + ids[1]))
        return out

    def test_model_in_unit(self):
        import base64
        import secrets
        import subprocess
        import time
        from seha.data import Db
        from seha.keys import Keys
        local = project()
        controller(local, "notes")
        want = self.scenario(self.boot(local))
        cores = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
        mains = {
            "python": (["python3", "-I"], "import os, sys\nsys.path.insert(0, sys.argv[1])\n"
                       "from seha.unit import Server, token_from_env\nu = Server(token_from_env())\n"
                       "u.serve_models(sys.argv[2], 'data')\nu.serve(os.environ['SEHA_UNIT_SOCKET'])\n"),
            "php": (["php"], "<?php\nrequire $argv[1] . '/src/autoload.php';\n"
                    "$u = new Seha\\Unit\\Server(Seha\\Unit\\Server::tokenFromEnv());\n"
                    "$u->serveModels($argv[2], 'data');\n$u->serve((string) getenv('SEHA_UNIT_SOCKET'));\n"),
        }
        for lang, (cmd, main) in mains.items():
            if shutil.which(cmd[0]) is None:
                continue
            with self.subTest(lang=lang):
                root = project()
                controller(root, "notes")
                p = os.path.join(root, "contract", "models", "note.toml")
                with open(p) as fh:
                    src = fh.read()
                with open(p, "w") as fh:
                    fh.write(src.replace("timestamps = true", 'timestamps = true\nunit = "data"', 1))
                with open(os.path.join(root, "seha.toml"), "a") as fh:
                    fh.write('\n[[unit]]\nname = "web"\nlang = "python"\ngateway = true\n\n'
                             '[[unit]]\nname = "data"\nlang = "%s"\n' % lang)
                Keys.rotate(os.path.join(root, "var", "keys"))
                dbfile = os.path.join(root, "unit.db")
                Strata.load(Db.connect("sqlite", "sqlite:" + dbfile), root).lay()
                token = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
                os.environ["SEHA_UNIT_TOKEN"] = token
                sock = os.path.join(root, "var", "run", "data.sock")
                os.makedirs(os.path.dirname(sock), 0o700, exist_ok=True)
                script = os.path.join(root, "main." + ("py" if lang == "python" else "php"))
                with open(script, "w") as fh:
                    fh.write(main)
                env = dict(os.environ, SEHA_UNIT_SOCKET=sock, SEHA_ENV="test", SEHA_DB_DRIVER="sqlite",
                           SEHA_DB_URL="sqlite:" + dbfile)
                proc = subprocess.Popen(cmd + [script, os.path.join(cores, lang), root], env=env)
                self.addCleanup(lambda p=proc: (p.terminate(), p.wait()))
                for _ in range(200):
                    if os.path.exists(sock):
                        break
                    time.sleep(0.025)
                gw = self.boot(root)
                got = self.scenario(gw)
                self.assertEqual(got, want)
                rows = Db.connect("sqlite", "sqlite:" + dbfile).select('SELECT "title" FROM "notes"')
                self.assertEqual(sorted(r["title"] for r in rows), ["a", "c"])


class CutTest(unittest.TestCase):
    def test_views_match_go(self):
        from seha.cut import ACTIONS, page_view
        d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "spec", "conformance", "cut")
        m = ModelSet.load(d)["post"]
        for a in ACTIONS:
            with open(os.path.join(d, "expected", a + ".matcho"), encoding="utf-8") as fh:
                self.assertEqual(page_view("posts", "/posts", m, a, list(ACTIONS)), fh.read(), a)

    def test_model_matches_go(self):
        import datetime
        from seha.cut import model
        d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "spec", "conformance", "cut")
        with open(os.path.join(d, "case.json")) as fh:
            case = json.load(fh)
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        now = datetime.datetime(2026, 12, 17, 1, 2, 3, tzinfo=datetime.timezone.utc)
        files = model(root, case["model"], case["fields"], now)
        for rel, exp in zip(files, ("article.toml", "strata.toml")):
            with open(os.path.join(root, rel)) as a, open(os.path.join(d, "expected", exp)) as b:
                self.assertEqual(a.read(), b.read(), rel)
        with self.assertRaises(Exception):
            model(root, "article", ["title:string:10"], now)

    def test_controller(self):
        from seha.cut import controller
        root = project()
        self.addCleanup(shutil.rmtree, root)
        manifest = os.path.join(root, "seha.toml")
        with open(manifest) as fh:
            src = fh.read()
        with open(manifest, "w") as fh:
            fh.write(src.replace('kind = "none"', 'kind = "matcho"'))
        with open(os.path.join(root, "contract", "routes.toml")) as fh:
            before = fh.read()
        with self.assertRaises(Exception):
            controller(root, "ghosts")
        with open(os.path.join(root, "contract", "routes.toml")) as fh:
            self.assertEqual(fh.read(), before)
        files = controller(root, "pages", model="note", page=True, path="/notes", access="public",
                           reason="Public note pages.", write_reason="Anyone may write a note.")
        self.assertEqual(files[:2], ["contract/routes.toml", "app/controllers/pages.py"])
        self.assertIn("app/views/pages/show.matcho", files)


if __name__ == "__main__":
    data.share(None)
    unittest.main()
