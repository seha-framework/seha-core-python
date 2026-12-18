"""Model layer against the shared cases of spec/conformance/models."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha import schema as sch  # noqa: E402
from seha.model import KINDS, ModelError, ModelSet, canonical, parse_ref, ref  # noqa: E402

CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "spec", "conformance", "models")


class ModelConformanceTest(unittest.TestCase):
    def test_cases(self):
        names = sorted(n for n in os.listdir(CASES) if os.path.isdir(os.path.join(CASES, n)))
        self.assertGreater(len(names), 0)
        for name in names:
            d = os.path.join(CASES, name)
            with open(os.path.join(d, "case.json")) as fh:
                case = json.load(fh)
            with self.subTest(case=name):
                if case.get("refused"):
                    with self.assertRaises(ModelError):
                        ModelSet.load(d)
                    continue
                s = ModelSet.load(d)
                got = {}
                for m in sorted(s):
                    for kind in KINDS:
                        doc = s.schema(m, kind)
                        sch.Schema.compile(doc)
                        got[ref(m, kind).replace(":", ".", 1) + ".json"] = canonical(doc)
                    got["stratum.%s.toml" % m] = s.stratum_toml(m, "20261217_000000_create_" + s[m].table)
                exp = os.path.join(d, "expected")
                self.assertEqual(sorted(os.listdir(exp)), sorted(got))
                for f, body in got.items():
                    with open(os.path.join(exp, f), encoding="utf-8") as fh:
                        self.assertEqual(body, fh.read(), f)

    def test_parse_ref(self):
        for r, ok in {"model:post": True, "model:post.create": True, "model:post.other": False,
                      "model:": False, "schemas/x.json": False, "model:Post": False}.items():
            self.assertEqual(parse_ref(r) is not None, ok, r)


class ResourceConformanceTest(unittest.TestCase):
    def test_cases(self):
        from seha.contract import Contract, ContractError
        from seha.emit import Emit
        base = os.path.join(CASES, "..", "resources")
        names = sorted(n for n in os.listdir(base) if os.path.isdir(os.path.join(base, n)))
        self.assertGreater(len(names), 0)
        for name in names:
            d = os.path.join(base, name)
            with open(os.path.join(d, "case.json")) as fh:
                case = json.load(fh)
            with self.subTest(case=name):
                if case.get("refused"):
                    with self.assertRaises(ContractError):
                        Contract.load(d)
                    continue
                c = Contract.load(d)
                e = Emit(d, c)
                for f, body in (("openapi.json", e.openapi("conformance", "1.0.0")), ("client.d.ts", e.typescript()),
                                ("routes.json", route_table(c))):
                    with open(os.path.join(d, "expected", f), encoding="utf-8") as fh:
                        self.assertEqual(body, fh.read(), f)


class AgreeConformanceTest(unittest.TestCase):
    def test_cases(self):
        from seha.strata import Strata
        base = os.path.join(CASES, "..", "agree")
        names = sorted(n for n in os.listdir(base) if os.path.isdir(os.path.join(base, n)))
        self.assertGreater(len(names), 0)
        for name in names:
            d = os.path.join(base, name)
            got = ModelSet.load(d).disagreements(Strata.load(None, d).strata)
            got = [{k: v for k, v in x.items() if k != "table"} for x in got]
            with open(os.path.join(d, "expected.json")) as fh:
                self.assertEqual(got, json.load(fh), name)


def route_table(c):
    rows = []
    for r in c.routes.values():
        row = {"id": r.id, "method": r.method, "path": r.path, "access": r.access, "status": r.status}
        for k, v in (("query", r.query_file), ("input", r.input_file), ("output", r.output_file),
                     ("view", r.view), ("redirect", r.redirect)):
            if v:
                row[k] = v
        if r.scopes:
            row["scopes"] = list(r.scopes)
        if r.params:
            row["params"] = dict(r.params)
        rows.append(row)
    return json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"


if __name__ == "__main__":
    unittest.main()
