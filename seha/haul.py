"""Background jobs declared in contract/jobs.toml and scheduled tasks declared
in contract/shift.toml."""

import datetime
import importlib.util
import json
import os
import re
import socket
import sys
import time

from . import data, strictjson, toml
from .config import duration as parse_duration
from .i18n import gofmt, t
from .schema import Schema, SchemaError

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover - Python < 3.9
    ZoneInfo = None

_JOB_NAME = re.compile(r"[a-z][a-z0-9_]{0,40}(\.[a-z][a-z0-9_]{0,40}){0,3}")
_QUEUE = re.compile(r"[a-z][a-z0-9_]{0,40}")
_JOB_KEYS = {"name", "queue", "input", "timeout", "attempts", "backoff"}
_SHIFT_KEYS = {"name", "every", "zone", "job", "input"}

STRATUM = """description = "Background jobs and scheduled tasks"
reversible  = true

[[op]]
create_table = "seha_haul"
columns = [
  { name = "id",           type = "uuid",      primary = true },
  { name = "queue",        type = "string",    length = 64 },
  { name = "job",          type = "string",    length = 200 },
  { name = "input",        type = "text" },
  { name = "attempts",     type = "integer",   default = 0 },
  { name = "max_attempts", type = "integer" },
  { name = "status",       type = "string",    length = 16 },
  { name = "run_at",       type = "timestamp" },
  { name = "locked_by",    type = "string",    length = 64, nullable = true },
  { name = "locked_until", type = "timestamp", nullable = true },
  { name = "last_error",   type = "text",      nullable = true },
  { name = "created_at",   type = "timestamp" },
  { name = "updated_at",   type = "timestamp" },
]

[[op]]
create_index = "seha_haul_ready_idx"
table = "seha_haul"
keys = ["status", "queue", "run_at"]

[[op]]
create_table = "seha_shift"
columns = [
  { name = "id",     type = "string",    length = 255, primary = true },
  { name = "shift",  type = "string",    length = 200 },
  { name = "slot",   type = "timestamp" },
  { name = "ran_at", type = "timestamp" },
]
"""

STOPPED = "worker stopped while running the job"


class HaulError(ValueError):
    pass


class InvalidInput(HaulError):
    """A job input does not match its schema."""


def go_duration(ns):
    """Formats nanoseconds as Go's time.Duration.String does."""
    ns = int(ns)
    if ns == 0:
        return "0s"
    sign = "-" if ns < 0 else ""
    ns = abs(ns)

    def frac(v, unit):
        whole, rest = divmod(v, unit)
        if not rest:
            return str(whole)
        digits = len(str(unit)) - 1
        return "%d.%s" % (whole, ("%0*d" % (digits, rest)).rstrip("0"))

    if ns < 1000:
        return sign + "%dns" % ns
    if ns < 1000000:
        return sign + frac(ns, 1000) + "µs"
    if ns < 1000000000:
        return sign + frac(ns, 1000000) + "ms"
    h, ns = divmod(ns, 3600 * 10**9)
    m, ns = divmod(ns, 60 * 10**9)
    out = ("%dh" % h if h else "") + ("%dm" % m if h or m else "") + frac(ns, 10**9) + "s"
    return sign + out


def _duration(s, default, lo, hi):
    if s is None or s == "":
        return default
    try:
        d = parse_duration(s) if isinstance(s, str) else None
    except ValueError:
        d = None
    if d is None or d < lo or d > hi:
        raise HaulError(gofmt(t("duration %q must be between %s and %s"), s,
                              go_duration(lo * 10**9), go_duration(hi * 10**9)))
    return d


# ── Schedules: minute hour day-of-month month day-of-week ───────────────

def _field(f, lo, hi):
    bits = 0
    for part in f.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            if not re.fullmatch(r"[0-9]+", s) or not 1 <= int(s) <= hi:
                raise HaulError(gofmt(t("invalid step in %q"), part + "/" + s))
            step = int(s)
        a, b = lo, hi
        if part == "*":
            pass
        elif "-" in part:
            x, y = part.split("-", 1)
            if not re.fullmatch(r"[0-9]+", x) or not re.fullmatch(r"[0-9]+", y) or int(x) > int(y):
                raise HaulError(gofmt(t("invalid range %q"), part))
            a, b = int(x), int(y)
        else:
            if not re.fullmatch(r"[0-9]+", part):
                raise HaulError(gofmt(t("invalid value %q"), part))
            a = b = int(part)
            if step > 1:
                b = hi
        if a < lo or b > hi:
            raise HaulError(gofmt(t("%q is outside %d-%d"), part, lo, hi))
        for v in range(a, b + 1, step):
            bits |= 1 << v
    return bits, f == "*"


class Cron:
    def __init__(self, expr):
        f = expr.split()
        if len(f) != 5:
            raise HaulError(t("five fields expected: minute hour day month weekday"))
        self.min, _ = _field(f[0], 0, 59)
        self.hour, _ = _field(f[1], 0, 23)
        self.dom, self.dom_any = _field(f[2], 1, 31)
        self.mon, _ = _field(f[3], 1, 12)
        self.dow, self.dow_any = _field(f[4], 0, 7)
        if self.dow & (1 << 7):
            self.dow |= 1

    def match(self, d):
        if not (self.min >> d.minute & 1 and self.hour >> d.hour & 1 and self.mon >> d.month & 1):
            return False
        dom = bool(self.dom >> d.day & 1)
        dow = bool(self.dow >> ((d.weekday() + 1) % 7) & 1)
        if self.dom_any and self.dow_any:
            return True
        if self.dom_any:
            return dow
        if self.dow_any:
            return dom
        return dom or dow


def load_zone(name):
    if not name or name == "Local" or ZoneInfo is None:
        raise HaulError(gofmt(t("unknown zone %q"), name))
    try:
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 - every lookup failure means the same
        raise HaulError(gofmt(t("unknown zone %q"), name)) from None


def next_slot(cron, zone, after):
    """The first minute strictly after the UTC instant after (seconds), as an
    aware datetime in zone; None when the expression never runs."""
    t0 = int(after // 60) * 60 + 60
    d = datetime.datetime.fromtimestamp(t0, datetime.timezone.utc)
    step = datetime.timedelta(minutes=1)
    for _ in range(366 * 24 * 60 * 5):
        local = d.astimezone(zone)
        if cron.match(local):
            return local
        d += step
    return None


def label(d):
    return d.strftime("%Y-%m-%d %H:%M ") + (d.tzname() or "")


# ── Declarations ────────────────────────────────────────────────────────

class Job:
    def __init__(self, name, queue, schema, input_file, timeout, attempts, backoff):
        self.name, self.queue, self.input, self.input_file = name, queue, schema, input_file
        self.timeout, self.attempts, self.backoff = timeout, attempts, backoff


class Shift:
    def __init__(self, name, every, zone, job, inp, cron):
        self.name, self.every, self.zone, self.job, self.input, self.cron = name, every, zone, job, inp, cron

    def next(self, after):
        return next_slot(self.cron, self.zone, after)


def _read(path):
    if not os.path.exists(path):
        return {}
    return toml.load(path)


def _unknown(entry, allowed):
    extra = sorted(k for k in entry if k not in allowed)
    if extra:
        raise HaulError(gofmt(t("unknown keys: %s"), ", ".join(extra)))


def _schema_file(contract, rel):
    if not isinstance(rel, str) or rel.startswith("/") or "\\" in rel or ".." in rel.split("/"):
        raise HaulError(gofmt(t("input: %w"), "path escapes contract/"))
    path = os.path.join(contract, rel)
    real, base = os.path.realpath(path), os.path.realpath(contract)
    if not real.startswith(base + os.sep):
        raise HaulError(gofmt(t("input: %w"), "path escapes contract/"))
    try:
        return Schema.from_file(path)
    except FileNotFoundError:
        raise HaulError(gofmt(t("input: %w"), "open " + rel + ": no such file or directory")) from None
    except (SchemaError, OSError) as e:
        raise HaulError(gofmt(t("input %s: %w"), rel, e)) from None


def _build_job(rj, contract):
    _unknown(rj, _JOB_KEYS)
    name = rj.get("name")
    if not isinstance(name, str) or not _JOB_NAME.fullmatch(name):
        raise HaulError(t("name must look like mail.welcome (lowercase, dot-separated)"))
    queue = rj.get("queue") or "default"
    if not isinstance(queue, str) or not _QUEUE.fullmatch(queue):
        raise HaulError(gofmt(t("invalid queue %q"), queue))
    rel = rj.get("input")
    if not rel:
        raise HaulError(t("input is required (JSON Schema file in contract/)"))
    schema = _schema_file(contract, rel)
    try:
        timeout = _duration(rj.get("timeout"), 60.0, 1.0, 3600.0)
    except HaulError as e:
        raise HaulError(gofmt(t("timeout: %w"), e)) from None
    try:
        backoff = _duration(rj.get("backoff"), 10.0, 1.0, 3600.0)
    except HaulError as e:
        raise HaulError(gofmt(t("backoff: %w"), e)) from None
    attempts = rj.get("attempts", 3)
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= 25:
        raise HaulError(t("attempts must be between 1 and 25"))
    return Job(name, queue, schema, rel, timeout, attempts, backoff)


def _build_shift(rs, jobs):
    _unknown(rs, _SHIFT_KEYS)
    name = rs.get("name")
    if not isinstance(name, str) or not _JOB_NAME.fullmatch(name):
        raise HaulError(t("name must look like reports.daily (lowercase, dot-separated)"))
    zone_name = rs.get("zone")
    if not zone_name:
        raise HaulError(t("zone is required (for example \"UTC\" or \"Europe/Paris\")"))
    zone = load_zone(zone_name)
    every = rs.get("every") if isinstance(rs.get("every"), str) else ""
    try:
        cron = Cron(every)
    except HaulError as e:
        raise HaulError(gofmt(t("every %q: %w"), every, e)) from None
    job = jobs.get(rs.get("job"))
    if job is None:
        raise HaulError(gofmt(t("unknown job %q"), rs.get("job") or ""))
    inp = rs.get("input") if rs.get("input") is not None else {}
    _, errs = job.input.validate(json.loads(json.dumps(inp)))
    if errs:
        raise HaulError(gofmt(t("input does not match %s: %s %s"), job.input_file, errs[0]["path"], errs[0]["rule"]))
    sh = Shift(name, every, zone, job.name, inp, cron)
    if sh.next(datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc).timestamp()) is None:
        raise HaulError(gofmt(t("every %q: never runs"), every))
    return sh


class Set:
    def __init__(self, jobs, shifts):
        self.jobs, self.shifts = jobs, shifts

    def names(self):
        return sorted(self.jobs)


def load(root):
    """Reads the declarations; both files are optional."""
    contract = os.path.join(root, "contract")
    errs = []
    jobs = {}
    try:
        raw = _read(os.path.join(contract, "jobs.toml"))
        _unknown(raw, {"job"})
    except (toml.TomlError, HaulError, OSError) as e:
        raise HaulError(gofmt(t("contract/jobs.toml: %w"), e)) from None
    for i, rj in enumerate(raw.get("job") or []):
        label_ = rj.get("name") if isinstance(rj, dict) and rj.get("name") else "#%d" % (i + 1)
        try:
            if not isinstance(rj, dict):
                raise HaulError("table expected")
            j = _build_job(rj, contract)
        except HaulError as e:
            errs.append(gofmt(t("job %s: %w"), label_, e))
            continue
        if j.name in jobs:
            errs.append(gofmt(t("job %s: duplicate name"), j.name))
            continue
        jobs[j.name] = j
    shifts = []
    try:
        raw = _read(os.path.join(contract, "shift.toml"))
        _unknown(raw, {"shift"})
    except (toml.TomlError, HaulError, OSError) as e:
        errs.append(gofmt(t("contract/shift.toml: %w"), e))
        raw = {}
    seen = set()
    for i, rs in enumerate(raw.get("shift") or []):
        label_ = rs.get("name") if isinstance(rs, dict) and rs.get("name") else "#%d" % (i + 1)
        try:
            if not isinstance(rs, dict):
                raise HaulError("table expected")
            s = _build_shift(rs, jobs)
        except HaulError as e:
            errs.append(gofmt(t("shift %s: %w"), label_, e))
            continue
        if s.name in seen:
            errs.append(gofmt(t("shift %s: duplicate name"), s.name))
            continue
        seen.add(s.name)
        shifts.append(s)
    if errs:
        raise HaulError("\n".join(errs))
    return Set(jobs, shifts)


# ── Queue ───────────────────────────────────────────────────────────────

def new_id(now):
    ms = int(now * 1000)
    b = bytearray(ms.to_bytes(8, "big")[2:] + os.urandom(10))
    b[6] = b[6] & 0x0F | 0x70
    b[8] = b[8] & 0x3F | 0x80
    h = b.hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def _duplicate(e):
    m = str(e).lower()
    return "unique" in m or "duplicate" in m or "23505" in m


class Queue:
    """Sends jobs and manages failed ones."""

    def __init__(self, db, decl, now=None):
        self.db, self.set, self._now = db, decl, now

    @classmethod
    def open(cls, root, db=None):
        return cls(db, load(root))

    def _db(self):
        return self.db if self.db is not None else data.shared()

    def now(self):
        return self._now() if self._now else time.time()

    def _encode(self, name, value):
        j = self.set.jobs.get(name)
        if j is None:
            raise HaulError(gofmt(t("unknown job %q"), name))
        doc = strictjson.decode(json.dumps(value).encode())
        norm, errs = j.input.validate(doc)
        if errs:
            raise InvalidInput(gofmt(t("job %s: %s %s"), name, errs[0]["path"], errs[0]["rule"]))
        return j, json.dumps(norm, ensure_ascii=False, separators=(",", ":"), sort_keys=True)

    def send(self, name, value, delay=0.0, db=None):
        """Queues a job; with db inside a transaction the job exists only
        after the commit."""
        if delay < 0:
            raise HaulError("negative delay")
        j, body = self._encode(name, value)
        x = db if db is not None else self._db()
        now = self.now()
        jid = new_id(now)
        x.exec('INSERT INTO "seha_haul" ("id", "queue", "job", "input", "attempts", "max_attempts", "status", '
               '"run_at", "created_at", "updated_at") VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)',
               (jid, j.queue, j.name, body, j.attempts, "ready", data.db_time(x, now + delay),
                data.db_time(x, now), data.db_time(x, now)))
        return jid

    def failed(self, limit=100):
        return self._db().select('SELECT "id", "job", "queue", "attempts", "last_error", "updated_at" FROM "seha_haul" '
                                 'WHERE "status" = ? ORDER BY "updated_at" DESC LIMIT ?', ("failed", int(limit)))

    def retry(self, jid=""):
        db = self._db()
        now = data.db_time(db, self.now())
        sql = 'UPDATE "seha_haul" SET "status" = ?, "attempts" = 0, "run_at" = ?, "updated_at" = ? WHERE "status" = ?'
        args = ["ready", now, now, "failed"]
        if jid:
            sql += ' AND "id" = ?'
            args.append(jid)
        return db.exec(sql, args)

    def counts(self):
        return {r["status"]: r["n"] for r in self._db().select(
            'SELECT "status", COUNT(*) AS "n" FROM "seha_haul" GROUP BY "status"')}


# ── Worker ──────────────────────────────────────────────────────────────

class Worker:
    """Claims and runs jobs, one at a time."""

    def __init__(self, queue, queues=None, log=None):
        self.q, self.queues_ = queue, list(queues or [])
        self.log = log or sys.stderr
        self.handlers = {}
        self.id = "%.40s:%d" % (socket.gethostname(), os.getpid())

    def handle(self, name, fn):
        if name not in self.q.set.jobs:
            raise HaulError(gofmt(t("unknown job %q (declare it in contract/jobs.toml)"), name))
        if name in self.handlers:
            raise HaulError(gofmt(t("job %q has two handlers"), name))
        self.handlers[name] = fn

    def load(self, directory):
        """Registers every module of directory that defines JOB (a declared
        job name) and handle(input)."""
        if not os.path.isdir(directory):
            return
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".py") or name.startswith("_"):
                continue
            spec = importlib.util.spec_from_file_location("seha_job_" + name[:-3].replace(".", "_"),
                                                          os.path.join(directory, name))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            job, fn = getattr(mod, "JOB", None), getattr(mod, "handle", None)
            if not isinstance(job, str) or not callable(fn):
                raise HaulError("%s: must define JOB (str) and handle(input)" % name)
            self.handle(job, fn)

    def queues(self):
        return self.queues_ or sorted({j.queue for j in self.q.set.jobs.values()})

    def check(self):
        serve = set(self.queues())
        errs = [gofmt(t("job %s has no handler"), n) for n in self.q.set.names()
                if self.q.set.jobs[n].queue in serve and n not in self.handlers]
        if errs:
            raise HaulError("\n".join(errs))

    def _say(self, msg):
        self.log.write(msg)
        self.log.flush()

    def claim(self, n):
        db = self.q._db()
        now = self.q.now()
        out = []
        for queue in self.queues():
            rows = db.select('SELECT "id", "job", "input", "attempts" FROM "seha_haul" WHERE "status" = ? AND "queue" = ? '
                             'AND "run_at" <= ? ORDER BY "run_at", "id" LIMIT ?',
                             ("ready", queue, data.db_time(db, now), n - len(out)))
            for r in rows:
                j = self.q.set.jobs.get(r["job"])
                if j is None:
                    continue
                k = db.exec('UPDATE "seha_haul" SET "status" = ?, "attempts" = "attempts" + 1, "locked_by" = ?, '
                            '"locked_until" = ?, "updated_at" = ? WHERE "id" = ? AND "status" = ?',
                            ("running", self.id, data.db_time(db, now + j.timeout + 30), data.db_time(db, now),
                             r["id"], "ready"))
                if k == 1:
                    out.append((r["id"], r["job"], r["input"], int(r["attempts"]) + 1))
            if len(out) >= n:
                break
        return out

    def run(self, c):
        jid, name, body, attempt = c
        j = self.q.set.jobs[name]
        start = time.monotonic()
        err = None
        try:
            self.handlers[name](json.loads(body))
            if time.monotonic() - start > j.timeout:
                err = "context deadline exceeded"
        except Exception as e:  # noqa: BLE001 - an exception is the job's failure, recorded on it
            err = str(e) or type(e).__name__
        db = self.q._db()
        now = self.q.now()
        if err is None:
            try:
                db.exec('DELETE FROM "seha_haul" WHERE "id" = ? AND "locked_by" = ?', (jid, self.id))
            except Exception as e:  # noqa: BLE001
                self._say(gofmt(t("haul: %v\n"), e))
            took = round((time.monotonic() - start) * 1000) * 10**6
            self._say(gofmt(t("haul: %s %s done in %s\n"), name, jid, go_duration(took)))
            return
        msg = err[:1000]
        try:
            if attempt >= j.attempts:
                db.exec('UPDATE "seha_haul" SET "status" = ?, "last_error" = ?, "locked_by" = NULL, "locked_until" = NULL, '
                        '"updated_at" = ? WHERE "id" = ? AND "locked_by" = ?',
                        ("failed", msg, data.db_time(db, now), jid, self.id))
                self._say(gofmt(t("haul: %s %s failed after %d attempts: %s\n"), name, jid, attempt, msg))
            else:
                wait = min(j.backoff * (2 ** min(attempt - 1, 20)), 3600.0)
                db.exec('UPDATE "seha_haul" SET "status" = ?, "last_error" = ?, "locked_by" = NULL, "locked_until" = NULL, '
                        '"run_at" = ?, "updated_at" = ? WHERE "id" = ? AND "locked_by" = ?',
                        ("ready", msg, data.db_time(db, now + wait), data.db_time(db, now), jid, self.id))
                self._say(gofmt(t("haul: %s %s attempt %d failed, retry in %s: %s\n"), name, jid, attempt,
                                go_duration(int(wait * 10**9)), msg))
        except Exception as e:  # noqa: BLE001
            self._say(gofmt(t("haul: %v\n"), e))

    def reap(self):
        db = self.q._db()
        now = data.db_time(db, self.q.now())
        db.exec('UPDATE "seha_haul" SET "status" = ?, "last_error" = ?, "locked_by" = NULL, "locked_until" = NULL, '
                '"updated_at" = ? WHERE "status" = ? AND "locked_until" < ? AND "attempts" >= "max_attempts"',
                ("failed", STOPPED, now, "running", now))
        db.exec('UPDATE "seha_haul" SET "status" = ?, "last_error" = ?, "locked_by" = NULL, "locked_until" = NULL, '
                '"updated_at" = ? WHERE "status" = ? AND "locked_until" < ?', ("ready", STOPPED, now, "running", now))

    def run_once(self):
        self.check()
        n = 0
        while True:
            jobs = self.claim(16)
            if not jobs:
                return n
            for c in jobs:
                self.run(c)
                n += 1

    def run_forever(self, poll=1.0):
        self.check()
        while True:
            try:
                self.reap()
                while True:
                    jobs = self.claim(1)
                    if not jobs:
                        break
                    self.run(jobs[0])
            except Exception as e:  # noqa: BLE001 - logged, the worker keeps going
                self._say(gofmt(t("haul: %v\n"), e))
            time.sleep(poll)


# ── Scheduler ───────────────────────────────────────────────────────────

class Scheduler:
    """Sends the jobs of contract/shift.toml when their slot comes. Slots
    missed while no scheduler ran are not caught up."""

    def __init__(self, queue, log=None):
        self.q, self.log, self.next = queue, log or sys.stderr, None

    def tick(self):
        now = self.q.now()
        if self.next is None:
            self.next = {sh.name: sh.next(now) for sh in self.q.set.shifts}
            return 0
        sent = 0
        db = self.q._db()
        for sh in self.q.set.shifts:
            slot = self.next[sh.name]
            if slot is None or now < slot.timestamp():
                continue
            while True:
                n = sh.next(slot.timestamp())
                if n is None or n.timestamp() > now:
                    break
                slot = n
            self.next[sh.name] = sh.next(slot.timestamp())
            utc = slot.astimezone(datetime.timezone.utc)
            sid = sh.name + "@" + utc.strftime("%Y-%m-%dT%H:%M:%SZ")
            claimed = [True]

            def fn(tx, sh=sh, sid=sid, slot=slot):
                try:
                    tx.exec('INSERT INTO "seha_shift" ("id", "shift", "slot", "ran_at") VALUES (?, ?, ?, ?)',
                            (sid, sh.name, data.db_time(tx, slot.timestamp()), data.db_time(tx, now)))
                except Exception as e:  # noqa: BLE001
                    if _duplicate(e):
                        claimed[0] = False
                        return
                    raise
                self.q.send(sh.job, sh.input, db=tx)

            db.transaction(fn)
            if claimed[0]:
                sent += 1
                self.log.write(gofmt(t("shift: %s sent %s for %s\n"), sh.name, sh.job, label(slot)))
                self.log.flush()
        return sent

    def run_forever(self, poll=5.0):
        while True:
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001
                self.log.write(gofmt(t("shift: %v\n"), e))
                self.log.flush()
            time.sleep(poll)


_default = {}


def send(name, value, delay=0.0, db=None, root=None):
    """Queues a job of the project (declarations read once from root, the
    current directory by default)."""
    root = os.path.abspath(root or os.getcwd())
    q = _default.get(root)
    if q is None:
        q = _default[root] = Queue(None, load(root))
    return q.send(name, value, delay, db)

