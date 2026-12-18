"""Background jobs and scheduled tasks: shared cases and a queue on SQLite."""

import datetime
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from seha import data, haul, strata  # noqa: E402

SPEC = os.path.join(HERE, "..", "..", "..", "spec", "conformance", "haul")


def project(jobs, shifts=""):
    root = tempfile.mkdtemp(prefix="seha-haul-")
    os.makedirs(os.path.join(root, "contract", "jobs"))
    shutil.copy(os.path.join(SPEC, "mail.json"), os.path.join(root, "contract", "jobs", "mail.json"))
    with open(os.path.join(root, "contract", "jobs.toml"), "w") as f:
        f.write(jobs)
    if shifts:
        with open(os.path.join(root, "contract", "shift.toml"), "w") as f:
            f.write(shifts)
    sid = "20261217_120000_create_haul"
    d = os.path.join(root, strata.DIR, sid)
    os.makedirs(d)
    with open(os.path.join(d, "strata.toml"), "w") as f:
        f.write('id = "%s"\n' % sid + haul.STRATUM)
    return root


def ts(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()


class Shared(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(SPEC, "cases.json")) as f:
            self.c = json.load(f)

    def test_declarations(self):
        for name, body in self.c["bad_jobs"].items():
            with self.assertRaises(haul.HaulError, msg=name):
                haul.load(project(body))
        for name, body in self.c["bad_shifts"].items():
            with self.assertRaises(haul.HaulError, msg=name):
                haul.load(project(self.c["jobs"], body))
        s = haul.load(project(self.c["jobs"], self.c["good_shift"]))
        j, want = s.jobs["mail.welcome"], self.c["job"]
        self.assertEqual((j.queue, j.attempts, j.backoff, j.timeout),
                         (want["queue"], want["attempts"], want["backoff_s"], want["timeout_s"]))

    def test_schedules(self):
        for b in self.c["bad_cron"]:
            with self.assertRaises(haul.HaulError, msg=b):
                haul.Cron(b)
        for n in self.c["next"]:
            got = haul.next_slot(haul.Cron(n["every"]), haul.load_zone(n["zone"]), ts(n["from"]))
            utc = got.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.assertEqual((utc, haul.label(got)), (n["next"], n["label"]), n)

    def test_durations(self):
        for ns, want in ((0, "0s"), (3 * 10**6, "3ms"), (1500 * 10**6, "1.5s"), (60 * 10**9, "1m0s"),
                         (3600 * 10**9, "1h0m0s"), (3725 * 10**9, "1h2m5s"), (1500, "1.5µs")):
            self.assertEqual(haul.go_duration(ns), want)


class QueueTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(SPEC, "cases.json")) as f:
            c = json.load(f)
        shift = ('[[shift]]\nname = "mail.digest"\nevery = "*/10 * * * *"\nzone = "UTC"\n'
                 'job = "mail.welcome"\ninput = { to = "digest@b.c" }\n')
        self.root = project(c["jobs"], shift)
        self.db = data.Db.connect("sqlite", "sqlite:" + os.path.join(self.root, "h.sqlite"))
        strata.Strata.load(self.db, self.root).lay()
        self.clock = [ts("2026-12-17T10:00:00Z")]
        self.q = haul.Queue(self.db, haul.load(self.root), now=lambda: self.clock[0])
        self.log = io.StringIO()

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def worker(self, fn):
        w = haul.Worker(self.q, log=self.log)
        w.handle("mail.welcome", fn)
        return w

    def status(self):
        return [(r["status"], r["attempts"]) for r in self.db.select('SELECT "status", "attempts" FROM "seha_haul"')]

    def test_send_run_retry_fail(self):
        with self.assertRaises(haul.InvalidInput):
            self.q.send("mail.welcome", {"to": "nope"})
        with self.assertRaises(haul.HaulError):
            self.q.send("mail.nope", {"to": "a@b.c"})
        seen = []
        w = self.worker(lambda inp: seen.append(inp))
        self.q.send("mail.welcome", {"to": "a@b.c", "n": 2})
        self.q.send("mail.welcome", {"to": "later@b.c"}, delay=120)
        self.assertEqual(w.run_once(), 1)
        self.assertEqual(seen, [{"n": 2, "to": "a@b.c"}])
        self.clock[0] += 121
        self.assertEqual(w.run_once(), 1)
        self.assertEqual(self.status(), [])

        def boom(_):
            raise RuntimeError("smtp down")
        w = self.worker(boom)
        self.q.send("mail.welcome", {"to": "a@b.c"})
        w.run_once()
        self.assertEqual(self.status(), [("ready", 1)])
        self.assertIn("retry in 1m0s: smtp down", self.log.getvalue())
        self.clock[0] += 59
        self.assertEqual(w.run_once(), 0)
        self.clock[0] += 2
        w.run_once()
        self.assertEqual(self.status(), [("failed", 2)])
        self.assertEqual(len(self.q.failed()), 1)
        self.assertEqual(self.q.retry(), 1)
        self.assertEqual(self.status(), [("ready", 0)])

    def test_no_handler(self):
        with self.assertRaises(haul.HaulError):
            haul.Worker(self.q, log=self.log).run_once()
        with self.assertRaises(haul.HaulError):
            haul.Worker(self.q).handle("mail.nope", print)

    def test_transaction(self):
        def fn(tx):
            self.q.send("mail.welcome", {"to": "a@b.c"}, db=tx)
            raise RuntimeError("rollback")
        with self.assertRaises(RuntimeError):
            self.db.transaction(fn)
        self.assertEqual(self.status(), [])

    def test_reap(self):
        self.q.send("mail.welcome", {"to": "a@b.c"})
        w = self.worker(lambda _: None)
        self.assertEqual(len(w.claim(1)), 1)
        self.clock[0] += 36
        w.reap()
        self.assertEqual(self.status(), [("ready", 1)])

    def test_scheduler_once(self):
        a = haul.Scheduler(self.q, log=self.log)
        b = haul.Scheduler(self.q, log=self.log)
        self.assertEqual(a.tick() + b.tick(), 0)
        self.clock[0] += 600
        self.assertEqual(a.tick() + b.tick(), 1)
        self.assertEqual(self.status(), [("ready", 0)])
        self.assertIn("shift: mail.digest sent mail.welcome for 2026-12-17 10:10 UTC", self.log.getvalue())


if __name__ == "__main__":
    unittest.main()
