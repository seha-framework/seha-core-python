"""Relations and named filters against the shared cases of spec/conformance/vein."""
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from seha.model import ModelError, ModelSet, parse_ref  # noqa: E402
from seha.repo import Repo  # noqa: E402
from seha.unit import UnitError  # noqa: E402

DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "spec", "conformance", "vein")


class Recorder:
    def __init__(self):
        self.stmts = []

    def select(self, sql, params=()):
        self.stmts.append({"params": list(params), "sql": sql})
        return []


def numbered(sql):
    n = [0]

    def one(_):
        n[0] += 1
        return "$%d" % n[0]

    return re.sub(r"\?", one, sql)


BASE = ('model = "post"\ntable = "posts"\nkey = "serial"\norder = ["rank"]\n\n[[field]]\nname = "rank"\ntype = "int"\n'
        'min = 0\nmax = 9\nrequired = true\n\n[[field]]\nname = "title"\ntype = "string"\nlength = 40\nrequired = true\n\n'
        '[[field]]\nname = "token"\ntype = "string"\nlength = 40\nsecret = true\n')

REFUSED = {
    '[[seam]]\nname = "s"\nwhere = [{ field = "rank", like = "1" }]\n': "unknown operator",
    '[[seam]]\nname = "s"\nwhere = [{ field = "rank", eq = 1, ne = 2 }]\n': "exactly one operator",
    '[[seam]]\nname = "s"\nwhere = [{ field = "token", eq = "x" }]\n': "non-secret",
    '[[seam]]\nname = "s"\nwhere = [{ field = "rank", eq = 10 }]\n': "does not match",
    '[[seam]]\nname = "s"\nwhere = [{ field = "rank", eq = "$p" }, { field = "title", eq = "$p" }]\n': "two types",
    '[[seam]]\nname = "s"\nwhere = []\n': "must not be empty",
    '[[has]]\nname = "rank"\nmodel = "post"\nby = "x"\n': "invalid name",
    '[[has]]\nname = "kids"\nmodel = "nope"\nby = "x"\n': "unknown model",
    '[[has]]\nname = "kids"\nmodel = "post"\nby = "title"\n': "must be a ref field",
    '[[has]]\nname = "kids"\nmodel = "post"\nby = "x"\nlimit = 101\n': "between 1 and 100",
}


class VeinTest(unittest.TestCase):
    def test_cases(self):
        with open(os.path.join(DIR, "case.json"), encoding="utf-8") as fh:
            case = json.load(fh)
        key = bytes.fromhex(case["key_hex"])
        models = ModelSet.load(DIR)
        for dialect in ("postgres", "sqlite", "mysql"):
            with open(os.path.join(DIR, "expected", dialect + ".json"), encoding="utf-8") as fh:
                want = json.load(fh)
            self.assertEqual(len(want), len(case["ops"]))
            for i, op in enumerate(case["ops"]):
                rec = Recorder()
                r = Repo(models, op["model"], rec, key)
                out = {}
                try:
                    if op["op"] == "load":
                        r.load(op["rows"], op["with"])
                    else:
                        o = op["options"]
                        r.list(o.get("filter"), o.get("order", ""), with_=o.get("with"), seams=o.get("seams"),
                               args=o.get("args"))
                except UnitError as e:
                    out["error"] = e.kind
                    if e.fields:
                        out["field"] = e.fields[0]["path"] + ":" + e.fields[0]["rule"]
                out["statements"] = [{"params": s["params"],
                                      "sql": numbered(s["sql"]) if dialect == "postgres" else s["sql"]}
                                     for s in rec.stmts]
                self.assertEqual(json.dumps(out, sort_keys=True), json.dumps(want[i], sort_keys=True),
                                 "%s op %d" % (dialect, i))

    def test_refused(self):
        for extra, want in REFUSED.items():
            with tempfile.TemporaryDirectory() as root:
                os.makedirs(os.path.join(root, "contract", "models"))
                with open(os.path.join(root, "contract", "models", "post.toml"), "w", encoding="utf-8") as fh:
                    fh.write(BASE + "\n" + extra)
                with self.assertRaises(ModelError) as cm:
                    ModelSet.load(root)
                self.assertIn(want, str(cm.exception), extra)

    def test_schemas(self):
        self.assertEqual(parse_ref("model:topic.list+board"), ("topic", "list+board"))
        self.assertIsNone(parse_ref("model:topic+b+a"))
        self.assertIsNone(parse_ref("model:topic.create+board"))
        models = ModelSet.load(DIR)
        s = models.schema("board", "list+topics")
        self.assertEqual(s["$id"], "model:board.list+topics")
        self.assertEqual(s["properties"]["items"]["items"]["properties"]["topics"]["maxItems"], 2)
        q = models.schema("topic", "query+ranked")
        self.assertEqual(q["required"], ["min"])
        for k in ("query+picked", "+nope"):
            with self.assertRaises(ModelError):
                models.schema("topic", k)

    def test_cut_account(self):
        import datetime
        from seha import cut
        now = datetime.datetime(2026, 12, 18, 10, 21, 21, tzinfo=datetime.timezone.utc)
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "contract"))
            files = cut.account(root, ["display_name:string:60:public"], now)
            with open(os.path.join(root, files[0]), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "# Columns added to the account; public = true lets a relation show them.\n\n[[field]]\nname = \"display_name\"\ntype = \"string\"\nlength = 60\npublic = true\n")
            with open(os.path.join(root, files[1]), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "# Generated by lode cut account from contract/account.toml.\nid          = \"20261218_102121_account_columns\"\ndescription = \"Account columns\"\nreversible  = true\n\n[[op]]\nadd_column = \"accounts\"\ncolumn = { name = \"display_name\", type = \"string\", length = 60, nullable = true }\n")
            with self.assertRaises(ModelError):
                cut.account(root, ["email:string:60"], now + datetime.timedelta(seconds=1))
            self.assertFalse(os.path.exists(os.path.join(root, "data", "strata", "20261218_102122_account_columns")))


if __name__ == "__main__":
    unittest.main()
