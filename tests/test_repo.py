"""The repository against the shared cases of spec/conformance/repo, then on SQLite."""

import datetime
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha.data import Db  # noqa: E402
from seha.model import ModelSet  # noqa: E402
from seha.repo import Repo, parse_time  # noqa: E402
from seha.strata import Strata  # noqa: E402
from seha.unit import UnitError  # noqa: E402

CASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "spec", "conformance", "repo")


class Recorder:
    def __init__(self):
        self.stmts = []

    def select(self, sql, params=()):
        self.stmts.append({"sql": sql, "params": list(params)})
        return []

    def exec(self, sql, params=()):
        self.stmts.append({"sql": sql, "params": list(params)})
        return 1

    def insert_id(self, sql, params=()):
        self.stmts.append({"sql": sql, "params": list(params)})
        return 7


def numbered(sql):
    n = [0]

    def nxt(_):
        n[0] += 1
        return "$%d" % n[0]
    return re.sub(r"\?", nxt, sql)


class RepoConformanceTest(unittest.TestCase):
    def test_cases(self):
        with open(os.path.join(CASE, "case.json")) as fh:
            case = json.load(fh)
        key = bytes.fromhex(case["key_hex"])
        models = ModelSet.load(CASE)
        for dialect in ("postgres", "sqlite"):
            with open(os.path.join(CASE, "expected", dialect + ".json")) as fh:
                want = json.load(fh)
            self.assertEqual(len(want), len(case["ops"]))
            for op, exp in zip(case["ops"], want):
                rec = Recorder()
                r = Repo(models, op["model"], rec, key)
                if op.get("now"):
                    t = parse_time(op["now"])
                    r.now = lambda t=t: t
                if isinstance(op.get("id"), str):
                    r.new_id = lambda _now, s=op["id"]: s
                out = {}
                try:
                    if op["op"] == "find":
                        r.find(op["id"])
                    elif op["op"] == "list":
                        o = op["options"]
                        cur = o.get("raw_cursor", "")
                        if "cursor" in o:
                            cur = out["cursor"] = r.sign(o["cursor"])
                        r.list(o.get("filter"), o.get("order", ""), o.get("desc", False), cur, o.get("limit", 0))
                    elif op["op"] == "create":
                        r.create(op["input"], op.get("fixed"))
                    elif op["op"] == "update":
                        r.update(op["id"], op["input"])
                    else:
                        r.delete(op["id"])
                except UnitError as e:
                    out["error"] = e.kind
                    if e.fields:
                        out["field"] = e.fields[0]["path"] + ":" + e.fields[0]["rule"]
                out["statements"] = [{"sql": numbered(s["sql"]) if dialect == "postgres" else s["sql"],
                                      "params": s["params"]} for s in rec.stmts]
                with self.subTest(dialect=dialect, op=op):
                    self.assertEqual(out, exp)


class RepoSqliteTest(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "contract", "models"))
            for n in ("board", "topic"):
                with open(os.path.join(CASE, "contract", "models", n + ".toml")) as src, \
                        open(os.path.join(root, "contract", "models", n + ".toml"), "w") as dst:
                    dst.write(src.read())
            models = ModelSet.load(root)
            for i, n in enumerate(("board", "topic")):
                sid = "20261217_00000%d_create_%s" % (i, models[n].table)
                d = os.path.join(root, "data", "strata", sid)
                os.makedirs(d)
                with open(os.path.join(d, "strata.toml"), "w") as fh:
                    fh.write(models.stratum_toml(n, sid))
            db = Db.connect("sqlite", "sqlite:" + os.path.join(root, "t.db"))
            Strata.load(db, root).lay()
            key = b"k" * 32
            boards, topics = Repo(models, "board", db, key), Repo(models, "topic", db, key)
            b = boards.create({"name": "News"})
            self.assertEqual(b, {"id": 1, "name": "News"})
            with self.assertRaises(UnitError) as e:
                boards.create({"name": "News"})
            self.assertEqual(e.exception.kind, "resource.conflict")
            with self.assertRaises(UnitError) as e:
                topics.create({"title": "x"}, {"board_id": 99})
            self.assertEqual(e.exception.kind, "input.invalid")
            base = datetime.datetime(2026, 12, 17, 9, 0, 0, tzinfo=datetime.timezone.utc)
            ids = []
            for i, title in enumerate("abcde"):
                topics.now = lambda i=i: base + datetime.timedelta(milliseconds=100 * i)
                row = topics.create({"title": title, "rank": i % 2}, {"board_id": 1})
                ids.append(row["id"])
            self.assertEqual(row["open"], True)
            self.assertEqual(row["created_at"], "2026-12-17T09:00:00.4Z")
            seen, cur = [], ""
            while True:
                rows, cur = topics.list({"board_id": 1}, "rank", False, cur, 2)
                seen += [r["title"] for r in rows]
                if not cur:
                    break
            self.assertEqual(seen, ["a", "c", "e", "b", "d"])
            rows, cur = topics.list(None, "created_at", True, "", 2)
            self.assertEqual([r["title"] for r in rows], ["e", "d"])
            rows, _ = topics.list(None, "created_at", True, cur, 2)
            self.assertEqual([r["title"] for r in rows], ["c", "b"])
            with self.assertRaises(UnitError):
                topics.list(None, "rank", False, cur, 2)
            topics.now = lambda: base + datetime.timedelta(hours=1)
            self.assertEqual(topics.update(ids[0], {"title": "A"})["updated_at"], "2026-12-17T10:00:00Z")
            self.assertEqual(topics.delete(ids[0]), {"id": ids[0]})
            with self.assertRaises(UnitError) as e:
                topics.find(ids[0])
            self.assertEqual(e.exception.kind, "resource.not_found")
            boards.delete(1)
            self.assertEqual(topics.list()[0], [])
            db.close()


if __name__ == "__main__":
    unittest.main()
