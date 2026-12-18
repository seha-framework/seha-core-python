"""Typed model code (app/models/) on the shared case of spec/conformance/typed."""

import dataclasses
import inspect
import datetime
import json
import os
import shutil
import sys
import tempfile
import typing
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from seha import typed  # noqa: E402
from seha.model import ModelSet  # noqa: E402

CASES = os.path.join(HERE, "..", "..", "..", "spec", "conformance", "typed", "cases.json")
PY = {"string": str, "int": int, "bool": bool, "time": datetime.datetime}


class TypedShared(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "contract", "models"))
        with open(os.path.join(self.root, "seha.toml"), "w") as f:
            f.write('[project]\nname = "demo"\nlang = "python"\n')
        with open(CASES, encoding="utf-8") as f:
            self.c = json.load(f)
        with open(os.path.join(self.root, "contract", "account.toml"), "w", encoding="utf-8") as f:
            f.write(self.c["account"])
        for name, body in self.c["models"].items():
            with open(os.path.join(self.root, "contract", "models", name + ".toml"), "w", encoding="utf-8") as f:
                f.write(body)
        self.models = ModelSet.load(self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_shape_and_digest(self):
        for name, want in self.c["want"].items():
            self.assertEqual(typed.digest(self.root, name), want["digest"], name)
            self.assertEqual(typed.shape(self.models, name), want["shape"], name)

    def test_generated_code(self):
        for name, want in self.c["want"].items():
            src = typed.source(self.models, name, want["digest"])
            self.assertEqual(typed.source_digest(src), want["digest"])
            ns = {}
            exec(compile(src, name + ".py", "exec"), ns)  # noqa: S102 - code written by the generator under test
            cls = ns[want["shape"]["type"]]
            self.assertEqual(ns["TABLE"], want["shape"]["table"])
            fields = {f.name: f for f in dataclasses.fields(cls)}
            hints = {k: eval(v, ns) if isinstance(v, str) else v  # noqa: S307 - generated annotations
                     for k, v in cls.__annotations__.items() if k not in {r["name"] for r in want["shape"]["relations"]}}
            self.assertEqual(set(fields), {f["name"] for f in want["shape"]["fields"]} |
                             {r["name"] for r in want["shape"]["relations"]})
            for r in want["shape"]["relations"]:
                self.assertIsNone(fields[r["name"]].default, r["name"])
            for s in want["shape"]["seams"]:
                fn = ns["%s_seam_%s" % (name, s["name"])]
                self.assertEqual(list(inspect.signature(fn).parameters), [p["name"] for p in s["params"]])
            for f in want["shape"]["fields"]:
                t = PY[f["kind"]]
                self.assertEqual(hints[f["name"]], typing.Optional[t] if f["optional"] else t, f["name"])
                self.assertEqual(fields[f["name"]].repr, not f["hidden"], f["name"])
                self.assertEqual(f["name"] in ns["HIDDEN"], f["hidden"])

    def test_stale(self):
        self.assertEqual(typed.stale(self.root, self.models), ["app/models/author.py", "app/models/blog_post.py"])
        for name in self.models:
            typed.write(self.root, self.models, name)
        self.assertEqual(typed.stale(self.root, self.models), [])
        with open(os.path.join(self.root, "contract", "models", "author.toml"), "a") as f:
            f.write("\n")
        self.assertEqual(typed.stale(self.root, self.models), ["app/models/author.py"])


if __name__ == "__main__":
    unittest.main()
