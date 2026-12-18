"""MySQL / MariaDB: URL checks always; live checks when SEHA_TEST_MYSQL_URL is set
(for example mysql://root@127.0.0.1:3306/seha_test) and PyMySQL can be imported."""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha import data, strata  # noqa: E402

URL = os.environ.get("SEHA_TEST_MYSQL_URL", "")

STRATUM = '''id = "20261217_000000_items"
reversible = true

[[op]]
create_table = "py_items"
columns = [
  { name = "id", type = "uuid", primary = true },
  { name = "title", type = "string", length = 120 },
  { name = "body", type = "text", nullable = true },
  { name = "qty", type = "integer", default = 0 },
  { name = "done", type = "boolean", default = false },
  { name = "meta", type = "json", nullable = true },
  { name = "created_at", type = "timestamp", default = "now" },
]
'''


class URLTest(unittest.TestCase):
    def test_parts(self):
        p = data.mysql_parts("mysql://app:secret@db.local:3307/shop")
        self.assertEqual((p["host"], p["port"], p["user"], p["password"], p["database"]),
                         ("db.local", 3307, "app", "secret", "shop"))
        self.assertEqual(data.mysql_parts("mysql://root@localhost/shop?socket=/tmp/m.sock")["socket"], "/tmp/m.sock")

    def test_refused(self):
        for url in ("mysql://root@localhost/shop?ssl=false", "mysql://root@localhost/Shop-1",
                    "postgres://root@localhost/shop"):
            with self.assertRaises(ValueError):
                data.mysql_parts(url)
        with self.assertRaises(ValueError):
            data.create_database("postgres", "postgres://x@y/z")

    def test_time_text(self):
        self.assertEqual(data.db_time("mysql", 1797512128.5), "2026-12-17 12:55:28.500000")


def _pymysql():
    try:
        import pymysql  # noqa: F401
        return True
    except ImportError:
        return False


@unittest.skipUnless(URL and _pymysql(), "SEHA_TEST_MYSQL_URL unset or PyMySQL missing")
class LiveTest(unittest.TestCase):
    def setUp(self):
        data.create_database("mysql", URL)
        self.db = data.Db.connect("mysql", URL)
        for t in ("py_items", "seha_strata"):
            self.db.raw().cursor().execute('DROP TABLE IF EXISTS "%s"' % t)
        self.root = tempfile.mkdtemp(prefix="seha-mysql-")
        d = os.path.join(self.root, "data", "strata", "20261217_000000_items")
        os.makedirs(d)
        with open(os.path.join(d, "strata.toml"), "w") as f:
            f.write(STRATUM)

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.root)

    def test_strata_and_data(self):
        self.assertFalse(data.create_database("mysql", URL))
        self.assertTrue(self.db.lock_rows())
        self.assertFalse(self.db.transactional_ddl())
        e = strata.Strata.load(self.db, self.root)
        self.assertEqual(len(e.lay()), 1)
        cols = {r["COLUMN_NAME"]: r["COLUMN_TYPE"] for r in self.db.select(
            "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?", ("py_items",))}
        self.assertEqual((cols["id"], cols["title"], cols["created_at"], cols["body"]),
                         ("char(36)", "varchar(120)", "datetime(6)", "longtext"))
        t = self.db.first("SELECT ENGINE, TABLE_COLLATION FROM information_schema.TABLES "
                          "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?", ("py_items",))
        self.assertEqual((t["ENGINE"], t["TABLE_COLLATION"]), ("InnoDB", "utf8mb4_bin"))

        items = self.db.table("py_items", ["id", "title", "qty", "done", "created_at"])
        items.insert({"id": "01a2840c-02e3-761a-8b72-510b64ce1610", "title": "Abc", "done": True})
        self.assertEqual(items.where("title", "abc").count(), 0)
        row = items.where("title", "Abc").first()
        self.assertTrue(bool(row["done"]))
        self.assertIsNotNone(data.parse_time(row["created_at"]))
        with self.assertRaises(Exception):
            items.insert({"id": "01a2840c-02e3-761a-8b72-510b64ce1611", "title": "x" * 121})

        def tx(db):
            items.insert({"id": "01a2840c-02e3-761a-8b72-510b64ce1612", "title": "tx"})
            raise RuntimeError("rollback")
        with self.assertRaises(RuntimeError):
            self.db.transaction(tx)
        self.assertEqual(items.where("title", "tx").count(), 0)

        self.assertEqual(e.database_name(), data.mysql_parts(URL)["database"])
        self.assertEqual(len(strata.Strata.load(self.db, self.root).lift()), 1)
        self.assertIsNone(self.db.first("SELECT TABLE_NAME FROM information_schema.TABLES "
                                        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?", ("py_items",)))


if __name__ == "__main__":
    unittest.main()
