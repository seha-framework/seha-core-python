"""Shared delegation cases (spec/conformance/routes): Python gateway, PHP unit."""

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha.gateway import Gateway, HttpRequest  # noqa: E402
from seha.unit import check_units  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(HERE, "..", "..", "..", "spec", "conformance", "routes")


@unittest.skipIf(shutil.which("php") is None, "php not installed")
class RelayTest(unittest.TestCase):
    def test_cases(self):
        with open(os.path.join(SPEC, "cases.json"), encoding="utf-8") as f:
            cs = json.load(f)
        for extra in ("", cs["missing_check"]["extra_route"]):
            root = tempfile.mkdtemp(prefix="r")
            self.addCleanup(shutil.rmtree, root, True)
            shutil.copytree(os.path.join(SPEC, "project"), root, dirs_exist_ok=True)
            with open(os.path.join(root, "contract", "routes.toml"), "a", encoding="utf-8") as f:
                f.write(extra)
            os.makedirs(os.path.join(root, "var", "run"), mode=0o700)
            os.environ["SEHA_UNIT_TOKEN"] = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
            env = dict(os.environ, SEHA_UNIT_SOCKET=os.path.join(root, "var", "run", cs["unit"] + ".sock"))
            p = subprocess.Popen(["php", os.path.join(HERE, "..", "..", "php", "tests", "conformance_unit.php")], env=env)
            self.addCleanup(p.wait)
            self.addCleanup(p.kill)
            gw = Gateway.boot(root, "test")
            gw.check()
            errs = check_units(root, {}, "web", routes=gw.route_owners())
            if extra:
                self.assertIn(cs["missing_check"]["error_contains"], "\n".join(errs))
                continue
            self.assertEqual(errs, [])
            for c in cs["cases"]:
                body = json.dumps(c["body"]).encode() if "body" in c else b""
                res = gw.serve(HttpRequest(c["method"], c["path"], {"content-type": ["application/json"]}, body,
                                           "127.0.0.1"))
                out = json.loads(res.body)
                self.assertEqual(res.status, c["status"], (c["name"], res.body))
                if "data" in c:
                    self.assertEqual(out.get("data"), c["data"], c["name"])
                if "kind" in c:
                    self.assertEqual(out["error"]["kind"], c["kind"], c["name"])
                if "page" in c:
                    self.assertEqual(out["meta"].get("page"), c["page"], c["name"])
                if "absent" in c:
                    self.assertNotIn(c["absent"], res.body.decode(), c["name"])


if __name__ == "__main__":
    unittest.main()
