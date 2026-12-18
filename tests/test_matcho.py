"""The matcho engine against the shared suite spec/conformance/views/, byte for byte."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha import strictjson  # noqa: E402
from seha.matcho import MatchoError, Use, Views, format_float  # noqa: E402
from seha.model import ModelSet  # noqa: E402
from seha.schema import Schema  # noqa: E402

SUITE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "spec", "conformance", "views")


class ConformanceTest(unittest.TestCase):
    def test_cases(self):
        names = sorted(os.listdir(SUITE))
        self.assertTrue(names)
        for name in names:
            with self.subTest(case=name):
                self.run_case(os.path.join(SUITE, name))

    def run_case(self, d):
        with open(os.path.join(d, "case.json"), encoding="utf-8") as f:
            meta = json.load(f)
        fails = meta.get("fails", "")
        try:
            views = Views.load(os.path.join(d, "views"), ModelSet.load(d))
        except MatchoError:
            if fails == "compile":
                return
            raise
        self.assertNotEqual(fails, "compile", "compiled, want a refusal")

        def schema(key):
            if not meta.get(key):
                return None
            return Schema.from_file(os.path.join(d, meta[key]))

        if meta.get("output") or meta.get("input"):
            try:
                views.check(meta["view"], [Use(output=schema("output"), input=schema("input"))])
            except MatchoError:
                if fails == "check":
                    return
                raise
            self.assertNotEqual(fails, "check", "check passed, want a refusal")
        with open(os.path.join(d, "data.json"), "rb") as f:
            data = strictjson.decode(f.read(), 64)
        try:
            got = views.render(meta["view"], data, meta.get("csrf", ""))
        except MatchoError:
            if fails == "render":
                return
            raise
        self.assertNotEqual(fails, "render", "rendered, want an error")
        with open(os.path.join(d, "expected.html"), "rb") as f:
            self.assertEqual(got, f.read())


class EngineTest(unittest.TestCase):
    def test_numbers(self):
        for f, want in ((1.5, "1.5"), (1e21, "1e+21"), (1e20, "100000000000000000000"), (100.0, "100"),
                        (0.000001, "0.000001"), (1e-7, "1e-7"), (-2.5e-10, "-2.5e-10"), (-0.0, "-0"),
                        (123456789.125, "123456789.125"), (1.7976931348623157e308, "1.7976931348623157e+308")):
            self.assertEqual(format_float(f), want)

    def test_forms_and_errors(self):
        v = Views.compile({"layouts/main": '<form method="post" action="/x"></form><zone>\n',
                           "page": '<use layout="main">\nx\n', "other": "y\n"})
        self.assertTrue(v.forms("page"))
        self.assertFalse(v.forms("other"))
        self.assertFalse(v.has("layouts/main"))
        with self.assertRaises(MatchoError) as cm:
            Views.compile({"page": "<p>\n</each>\n"})
        self.assertEqual(str(cm.exception), "page.matcho:2: <each> without its opening tag")
        with self.assertRaises(MatchoError) as cm:
            Views.compile({"page": "{ a..b }"})
        self.assertEqual(str(cm.exception), 'page.matcho:1: invalid path "a..b"')


if __name__ == "__main__":
    unittest.main()
