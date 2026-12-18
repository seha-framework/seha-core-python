"""Tests for the Python core. Run: python3 -m unittest discover -s tests"""

import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha import strictjson  # noqa: E402
from seha.data import Db  # noqa: E402
from seha.log import Logger  # noqa: E402
from seha.schema import Schema, SchemaError  # noqa: E402
from seha.unit import Request, Server, UnitError  # noqa: E402


def rules(errs):
    return "ok" if errs is None else ",".join(e["path"] + ":" + e["rule"] for e in errs)


class SchemaTest(unittest.TestCase):
    s = Schema.compile(strictjson.decode('''{"type":"object","additionalProperties":false,"required":["title"],
      "properties":{"title":{"type":"string","minLength":1,"maxLength":5},
      "id":{"type":"string","format":"uuid"},"n":{"type":"integer","minimum":1,"maximum":10},
      "tags":{"type":"array","items":{"type":"string","enum":["a","b"]},"maxItems":2}}}'''))

    def test_cases(self):
        cases = {
            '{"title":"abc"}': "ok",
            '{"title":"abc","role":"admin"}': "/role:unknown_field",
            "{}": "/title:required",
            '{"title":"abcdef"}': "/title:maxLength",
            '{"title":"a\\u0001"}': "/title:control_char",
            '{"title":"a","id":"not-a-uuid"}': "/id:format",
            '{"title":"a","n":0}': "/n:minimum",
            '{"title":"a","n":1.5}': "/n:type",
            '{"title":"a","n":9007199254740993}': "/n:range",
            '{"title":"a","tags":["a","c"]}': "/tags/1:enum",
            '{"title":"a","tags":["a","b","a"]}': "/tags:maxItems",
            '{"title":123}': "/title:type",
            '{"title":true}': "/title:type",
            "[]": ":type",
        }
        for raw, want in cases.items():
            _, errs = self.s.validate(strictjson.decode(raw))
            self.assertEqual(rules(errs), want, raw)

    def test_nfc(self):
        out, _ = self.s.validate({"title": "é"})
        self.assertEqual(out["title"], "é")

    def test_compile_refusals(self):
        for doc, msg in {
            '{"type":"string"}': "strings require maxLength",
            '{"type":"object","properties":{}}': "additionalProperties",
            '{"type":"array","items":{"type":"null"}}': "maxItems",
            '{"type":"string","maxLength":3,"oneOf":[]}': "unknown keyword",
            '{"maxLength":3}': "type is required",
        }.items():
            with self.assertRaises(SchemaError) as cm:
                Schema.compile(strictjson.decode(doc))
            self.assertIn(msg, str(cm.exception))

    def test_formats(self):
        s = Schema.compile({"type": "object", "additionalProperties": False, "properties": {
            "d": {"type": "string", "format": "date"}, "t": {"type": "string", "format": "date-time"},
            "e": {"type": "string", "format": "email"}}})
        self.assertIsNone(s.validate({"d": "2026-02-28", "t": "2026-12-16T03:00:00Z", "e": "a@b.co"})[1])
        self.assertEqual(rules(s.validate({"d": "2026-02-30"})[1]), "/d:format")
        self.assertEqual(rules(s.validate({"t": "2026-12-16T25:00:00Z"})[1]), "/t:format")
        self.assertEqual(rules(s.validate({"e": "a b@c.d"})[1]), "/e:format")


class StrictJsonTest(unittest.TestCase):
    def test_rejects(self):
        for raw in [b'{"a":1,"a":2}', b'{"a":{"b":1,"b":2}}', b"\xff", b"[NaN]", b"[" * 70 + b"]" * 70, b"{"]:
            with self.assertRaises(strictjson.Rejected, msg=raw):
                strictjson.decode(raw)
        self.assertEqual(strictjson.decode(b'[{"a":1},{"a":2}]'), [{"a": 1}, {"a": 2}])


class DataTest(unittest.TestCase):
    def setUp(self):
        self.db = Db.connect("sqlite", "sqlite::memory:")
        self.db.exec("CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT NOT NULL, owner TEXT)")
        self.notes = self.db.table("notes", ["id", "title", "owner"])

    def test_builder(self):
        n = self.notes
        n.insert({"title": "Robert'); DROP TABLE notes;--", "owner": "a"})
        n.insert({"title": "b", "owner": "a"})
        n.insert({"title": "c", "owner": "z"})
        self.assertEqual(n.count(), 3)
        self.assertEqual(n.where("owner", "a").count(), 2)
        self.assertEqual(n.first()["title"], "Robert'); DROP TABLE notes;--")
        self.assertEqual(len(n.where("id", [1, 3], "in").get()), 2)
        self.assertEqual(n.order_by("id", "desc").first()["title"], "c")
        self.assertEqual(n.where("owner", "z").update({"title": "C"}), 1)
        self.assertEqual(self.db.first("SELECT title FROM notes WHERE id = ?", (3,))["title"], "C")
        self.assertEqual(n.where("id", 1).delete(), 1)

    def test_refusals(self):
        n = self.notes
        for fn in [lambda: n.update({"title": "x"}), lambda: n.delete(), lambda: n.where("secret", 1),
                   lambda: n.order_by("id; drop"), lambda: n.where("id", 1, "like"), lambda: n.where("id", [], "in"),
                   lambda: n.limit(5000), lambda: self.db.select("SELECT * FROM notes WHERE title = 'b'"),
                   lambda: self.db.select("SELECT 1; DROP TABLE notes"), lambda: self.db.select("SELECT 1 -- x"),
                   lambda: self.db.select("SELECT ?", ([1],))]:
            with self.assertRaises((ValueError, RuntimeError, TypeError)):
                fn()

    def test_transactions(self):
        n = self.notes

        def boom(db):
            n.insert({"title": "tx"})
            raise KeyError("boom")

        with self.assertRaises(KeyError):
            self.db.transaction(boom)
        self.assertEqual(n.where("title", "tx").count(), 0)

        def outer(db):
            n.insert({"title": "outer"})

            def inner(db):
                n.insert({"title": "inner"})
                raise KeyError("inner")

            try:
                db.transaction(inner)
            except KeyError:
                pass

        self.db.transaction(outer)
        self.assertEqual(n.where("title", "outer").count(), 1)
        self.assertEqual(n.where("title", "inner").count(), 0)


class HandlersTest(unittest.TestCase):
    def test_load(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "handlers"))
            os.makedirs(os.path.join(d, "contract", "schemas"))
            with open(os.path.join(d, "contract", "schemas", "notes.create.in.json"), "w") as f:
                f.write('{"type":"object","additionalProperties":false,"properties":{"title":{"type":"string","maxLength":5}}}')
            with open(os.path.join(d, "handlers", "notes_create.py"), "w") as f:
                f.write('OP = "notes.create"\nINPUT = "schemas/notes.create.in.json"\n\ndef handle(r):\n    return {}\n')
            s = Server(b"k" * 32)
            s.load_handlers(os.path.join(d, "handlers"), os.path.join(d, "contract"))
            self.assertEqual(s.operations(), ["notes.create"])
            with open(os.path.join(d, "handlers", "z.py"), "w") as f:
                f.write('OP = "x.y"\nINPUT = "schemas/../../etc.json"\n\ndef handle(r):\n    return {}\n')
            with self.assertRaises(RuntimeError):
                Server(b"k" * 32).load_handlers(os.path.join(d, "handlers"), os.path.join(d, "contract"))

    def test_request_scopes(self):
        r = Request.from_message({"op": "a.b", "principal": {"sub": "u", "scopes": ["notes:read", 3]}})
        self.assertEqual(r.scopes, ["notes:read"])
        r.require_scope("notes:read")
        with self.assertRaises(UnitError):
            r.require_scope("notes:write")
        with self.assertRaises(UnitError):
            Request.from_message({"op": "a.b", "principal": None}).require_subject()


class LogTest(unittest.TestCase):
    def test_mask(self):
        out = io.StringIO()
        Logger("info", out).info("login", email="a@b", password="hunter2", nested={"api_key": "k", "n": 1})
        line = out.getvalue()
        self.assertNotIn("hunter2", line)
        self.assertNotIn('"k"', line)
        self.assertIn("a@b", line)


if __name__ == "__main__":
    unittest.main()
