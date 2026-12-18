import glob
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha import welcome_page  # noqa: E402

CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "spec", "conformance", "welcome")


class WelcomeTest(unittest.TestCase):
    def test_cases(self):
        dirs = sorted(glob.glob(os.path.join(CASES, "*")))
        self.assertTrue(dirs)
        for d in dirs:
            with open(os.path.join(d, "case.json"), encoding="utf-8") as f:
                c = json.load(f)
            with open(os.path.join(d, "expected.html"), encoding="utf-8") as f:
                want = f.read()
            got = welcome_page.page(c["accept_language"], c["project"], c["addr"], c["core"], c["core_id"],
                                    c["min_length"], c["login"], c["signup"], c["routes"])
            self.assertEqual(got, want, os.path.basename(d))
            self.assertEqual(welcome_page.CSP, c["csp"])


if __name__ == "__main__":
    unittest.main()
