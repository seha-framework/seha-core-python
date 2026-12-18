"""contract:emit, cut and assay on a copy of examples/forum."""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha import assay, cut, toml  # noqa: E402
from seha.contract import Contract  # noqa: E402
from seha.emit import Emit  # noqa: E402

FORUM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "examples", "forum")


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="seha-tools-")
        for d in ("config", "contract", "data"):
            shutil.copytree(os.path.join(FORUM, d), os.path.join(self.root, d))
        shutil.copy(os.path.join(FORUM, "seha.toml"), self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def read(self, rel):
        with open(os.path.join(self.root, rel), encoding="utf-8", newline="") as f:
            return f.read()

    def test_emit_matches_go(self):
        m = toml.load(os.path.join(self.root, "seha.toml"))["project"]
        e = Emit(self.root, Contract.load(self.root))
        self.assertEqual(e.openapi(m["name"], m.get("version", "0.1.0")), self.read("contract/emitted/openapi.json"))
        self.assertEqual(e.typescript(), self.read("contract/emitted/client.d.ts"))

    def test_cut_route_and_undo(self):
        files = cut.route(self.root, "notes.create", "post", "/v1/notes", "session", status=201)
        self.assertIn("app/handlers/notes_create.py", files)
        r = Contract.load(self.root).routes["notes.create"]
        self.assertEqual((r.method, r.status, r.input_file), ("POST", 201, "schemas/notes.create.in.json"))
        self.assertIn('INPUT = "schemas/notes.create.in.json"', self.read("app/handlers/notes_create.py"))
        after = self.read("contract/routes.toml")
        with self.assertRaises(Exception):
            cut.route(self.root, "notes.read", "GET", "/v1/notes/{id}", "public")
        self.assertEqual(self.read("contract/routes.toml"), after)
        self.assertFalse(os.path.exists(os.path.join(self.root, "contract/schemas/notes.read.out.json")))
        with self.assertRaises(cut.CutError):
            cut.route(self.root, "notes.create", "POST", "/v1/notes2", "session")

    def test_assay(self):
        os.makedirs(os.path.join(self.root, "app/handlers"))
        with open(os.path.join(self.root, "app/handlers/_leak.py"), "w") as f:
            f.write('cur.execute(f"SELECT * FROM t WHERE id = {i}")\napi_key = "Zk3p9QwX7tLm2Rv8"\n')
        with open(os.path.join(self.root, "requirements.txt"), "w") as f:
            f.write("seha-core\n")
        got = {(x.control, x.file) for x in assay.run(self.root) if x.level == assay.FAIL}
        self.assertIn(("sql", "app/handlers/_leak.py"), got)
        self.assertIn(("secrets", "app/handlers/_leak.py"), got)
        self.assertIn(("deps", "requirements.lock"), got)
        self.assertNotIn("routes", {c for c, _ in got})


if __name__ == "__main__":
    unittest.main()
