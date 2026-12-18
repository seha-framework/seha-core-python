"""lode cut gallery on the shared case of spec/conformance/gallery."""

import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from seha import i18n  # noqa: E402
from seha.contract import Contract, ContractError  # noqa: E402
from seha.cut import CutError  # noqa: E402
from seha.gallery import gallery  # noqa: E402

CASES = os.path.join(HERE, "..", "..", "..", "spec", "conformance", "gallery", "cases.json")


class GalleryShared(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "contract", "models"))
        os.makedirs(os.path.join(self.root, "app", "handlers"))
        with open(os.path.join(self.root, "seha.toml"), "w") as f:
            f.write('[project]\nname = "demo"\n[ui]\nkind = "matcho"\n')
        open(os.path.join(self.root, "contract", "routes.toml"), "w").close()
        i18n.set_locale("en")

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_shared_case(self):
        with open(CASES, encoding="utf-8") as f:
            c = json.load(f)
        for name, body in c["models"].items():
            with open(os.path.join(self.root, "contract", "models", name + ".toml"), "w", encoding="utf-8") as f:
                f.write(body)
        for name in c["order"]:
            gallery(self.root, name)
        with self.assertRaises((CutError, ContractError)):
            gallery(self.root, c["order"][0])
        with self.assertRaises(CutError):
            gallery(self.root, "ghost")

        ct = Contract.load(self.root)
        got = []
        for r in ct.routes.values():
            if not (r.id.startswith("gallery.") or r.id.startswith("gallery_")):
                continue
            g = {"id": r.id, "method": r.method, "path": r.path, "access": r.access}
            if r.scopes:
                g["scopes"] = list(r.scopes)
            if r.view:
                g["view"] = r.view
            if r.redirect:
                g["redirect"] = r.redirect
            got.append(g)
        got.sort(key=lambda g: g["id"])
        self.assertEqual(got, c["routes"])

        files = {}
        for top in ("app/views", "public"):
            for d, _, names in os.walk(os.path.join(self.root, top)):
                for n in names:
                    if n.endswith((".matcho", ".css")):
                        p = os.path.join(d, n)
                        with open(p, encoding="utf-8") as f:
                            files[os.path.relpath(p, self.root).replace(os.sep, "/")] = f.read()
        for n in os.listdir(os.path.join(self.root, "contract", "schemas")):
            if n.startswith("gallery."):
                with open(os.path.join(self.root, "contract", "schemas", n), encoding="utf-8") as f:
                    files["contract/schemas/" + n] = f.read()
        self.assertEqual(sorted(files), sorted(c["files"]))
        for rel, body in c["files"].items():
            self.assertEqual(files[rel], body, rel)
        for h in ("gallery_sign_in", "gallery_sign_in_send", "gallery_home", "gallery_sign_out"):
            self.assertTrue(os.path.isfile(os.path.join(self.root, "app", "handlers", h + ".py")))


if __name__ == "__main__":
    unittest.main()
