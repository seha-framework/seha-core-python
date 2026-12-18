"""lode for Python projects. The project's ./lode script runs
`python3 -m seha.lode <command> [options]` with vendor/ on the module path."""

import getpass
import ipaddress
import os
import re
import shutil
import stat
import sys
import time

from . import app, assay, i18n, auth, config, contract, cut, data, deposits, emit, keys, strata, toml, vault
from .i18n import t

VERSION = "0.1.1"
_EMAIL = re.compile(r"\A[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\Z")
_SCOPE = re.compile(r"\A[a-z][a-z0-9_]*:[a-z][a-z0-9_]*\Z")

USAGE = """lode — project commands (Python core)

  run [--port N] [--host IP]      local server (several threads)
  routes                          routes, access and rates
  keys:rotate                     new signing key
  account:new --email E [--scopes a:b,c:d]   account (password read without echo)
  db:create                       create the database when missing (MySQL; refused in prod)
  quarry [--port N]               database console on 127.0.0.1 (refused in prod)
  strata:new NAME                 new stratum in data/strata/
  strata:lay [--to ID] [--dry-run] [--accept-non-atomic]   apply migrations
  strata:sql ID                   generated SQL of a stratum
  strata:core                     state of the migrations
  strata:lift [--steps N | --batch] [--dry-run]   undo migrations
  deposit [NAME...] [--seed N]    run the seeders
  contract:check                  check contract, configuration and handlers
  contract:emit [--openapi] [--ts] [--check]   contract/emitted/openapi.json and client.d.ts
  cut route ID --method M --path /v1/... --access public|session|scope
            [--scopes a:b,c:d] [--reason "..."] [--rate 10/min/ip] [--status 201]
  cut handler ID                  handler of an existing route
  cut gallery MODEL               administration pages of a model (matcho views)
  assay [--offline] [--strict]    project audit
  sift [--all]                    empty var/cache (and var/tmp)
  vault:seal NAME [--remove]      secret read without echo, encrypted in config/vault.sealed
  vault:open [NAME]               secret names, or the value of one secret
  vault:rotate                    new vault key, secrets re-encrypted
  haul [--once]                   run the jobs of contract/jobs.toml (worker)
  haul:failed                     failed jobs
  haul:retry <id> | --all         put failed jobs back in the queue
  haul:stratum                    stratum that creates the job tables
  shift                           send the jobs of contract/shift.toml when due
  shift:list                      scheduled tasks and their next slot
  version"""


class Fail(Exception):
    pass


def out(s):
    sys.stdout.write(s + "\n")
    sys.stdout.flush()


def note(s):
    sys.stderr.write(t("lode: ") + s + "\n")


def options(args, with_value):
    opts, pos, i = {}, [], 0
    while i < len(args):
        a = args[i]
        if not a.startswith("--"):
            pos.append(a)
        elif "=" in a:
            k, _, v = a[2:].partition("=")
            opts[k] = v
        elif a[2:] in with_value:
            if i + 1 >= len(args):
                raise Fail(t("--%s expects a value") % a[2:])
            opts[a[2:]] = args[i + 1]
            i += 1
        else:
            opts[a[2:]] = True
        i += 1
    return opts, pos


def env():
    return os.environ.get("SEHA_ENV") or "local"


def project_root():
    d = os.getcwd()
    while not os.path.isfile(os.path.join(d, "seha.toml")):
        parent = os.path.dirname(d)
        if parent == d:
            raise Fail(t("seha.toml not found: run lode from a SEHA project"))
        d = parent
    return d


def key_dir(root, cfg):
    d = cfg.get("tokens", "key_dir")
    return d if d.startswith("/") else os.path.join(root, d)


def gateway(root):
    from .gateway import Gateway
    return Gateway.boot(root, env(), None, ":memory:")


def hasher(cfg):
    return keys.Password(cfg.get("password", "memory_kib"), cfg.get("password", "iterations"),
                         cfg.get("password", "parallelism"), cfg.get("password", "min_length"),
                         cfg.get("password", "max_length"))


def read_secret(prompt):
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    sys.stderr.write(prompt)
    return sys.stdin.readline().rstrip("\r\n")


def vault_key(root, create):
    """Vault key; in local, created on first seal. Returns (key, from_file)."""
    local = env() == "local"
    k = vault.find_key(root, local)
    if k is not None:
        return k, not os.environ.get(vault.KEY_ENV)
    if not create or not local or vault.exists(root):
        raise Fail("vault: no key (set %s)" % vault.KEY_ENV)
    k = vault.new_key()
    vault.write_key_file(root, k)
    note(t("vault key created in %s (never commit it; in production, provide it through %s)")
         % (vault.LOCAL_KEY_FILE, vault.KEY_ENV))
    return k, True


def cmd_vault_seal(root, args):
    usage = t("usage: lode vault:seal NAME [--remove]   (NAME: A-Z, 0-9, _)")
    name, remove = "", False
    for a in args:
        if a == "--remove":
            remove = True
        elif not name and vault.valid_name(a):
            name = a
        else:
            raise Fail(usage)
    if not name:
        raise Fail(usage)
    k, _ = vault_key(root, not remove)
    m = vault.open_vault(root, k) if vault.exists(root) else {}
    if remove:
        if name not in m:
            raise Fail(t("%s is not in the vault") % name)
        del m[name]
    else:
        v = read_secret(t("value of %s: ") % name)
        if not v:
            raise Fail(t("empty value refused"))
        m[name] = v
    vault.seal(root, k, m)
    out(t("%s %s (%d secrets in %s)") % (name, t("removed") if remove else t("sealed"), len(m), vault.FILE))


def cmd_vault_open(root, args):
    if len(args) > 1 or (args and not vault.valid_name(args[0])):
        raise Fail(t("usage: lode vault:open [NAME]"))
    k, _ = vault_key(root, False)
    m = vault.open_vault(root, k)
    if args:
        if args[0] not in m:
            raise Fail(t("%s is not in the vault") % args[0])
        out(m[args[0]])
        return
    for n in m:
        out(n)


def cmd_vault_rotate(root, args):
    if args:
        raise Fail(t("usage: lode vault:rotate"))
    k, from_file = vault_key(root, False)
    m = vault.open_vault(root, k)
    nk = vault.new_key()
    vault.seal(root, nk, m)
    if from_file:
        try:
            vault.write_key_file(root, nk)
        except Exception as e:  # noqa: BLE001
            raise Fail(t("vault re-encrypted but key not written (%s)\nnew key: %s") % (e, vault.encode_key(nk)))
        out(t("vault re-encrypted (%d secrets), new key in %s") % (len(m), vault.LOCAL_KEY_FILE))
    else:
        out(t("vault re-encrypted (%d secrets). Replace %s with the new key:\n%s")
            % (len(m), vault.KEY_ENV, vault.encode_key(nk)))


def cmd_run(root, args):
    o, _ = options(args, ("port", "host"))
    cfg = config.Config.load(root, env())
    host = o["host"] if isinstance(o.get("host"), str) else cfg.get("server", "host")
    raw_port = o["port"] if isinstance(o.get("port"), str) else os.environ.get("SEHA_PORT") or cfg.get("server", "port")
    try:
        port = int(raw_port)
        ipaddress.ip_address(host)
    except ValueError:
        raise Fail(t("invalid host or port")) from None
    if not 1 <= port <= 65535:
        raise Fail(t("invalid host or port"))
    if env() == "local" and not os.path.isfile(os.path.join(key_dir(root, cfg), "secret.key")):
        note(t("signing key created (%s)") % keys.Keys.rotate(key_dir(root, cfg)))
    os.environ["SEHA_ENV"] = env()
    checked = app.check(root, env())
    start_units(root, checked)
    gw = app.boot(root)
    shown = "[%s]" % host if ":" in host else host
    out(t("SEHA (Python) listening on http://%s:%d  env=%s") % (shown, port, env()))
    app.serve(gw, host, port, cfg.get("server", "read_timeout", 10.0))


def start_units(root, gw):
    """Starts the units of seha.toml other than this gateway (PHP, Python, or
    Go and Rust once built), each on its owner-only socket with a fresh shared token; they stop with lode."""
    import atexit
    import base64
    import signal
    import secrets
    import subprocess
    import time
    from . import mvc
    declared = toml.load(os.path.join(root, "seha.toml")).get("unit", [])
    _, me = mvc.units(root)
    others = [u for u in declared if isinstance(u, dict) and u.get("name") != me and not u.get("gateway")]
    if not others:
        return
    token = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    os.environ["SEHA_UNIT_TOKEN"] = token
    driver, url, timeout = gw.db_settings()
    run = os.path.join(root, "var", "run")
    os.makedirs(run, mode=0o700, exist_ok=True)
    os.chmod(run, 0o700)
    procs = []
    for u in others:
        name, lang = u.get("name"), u.get("lang")
        d = os.path.join(root, "units", name)
        cwd = d
        if lang == "python":
            cmd = [sys.executable, "-I", os.path.join(d, "main.py")]
        elif lang == "php":
            cmd = ["php", os.path.join(d, "main.php")]
        elif lang in ("go", "rust"):
            cmd, cwd = [build_unit(root, name, lang)], root
        else:
            raise Fail(t("unit %s: lode run does not start %s units") % (name, lang))
        sock = os.path.join(run, name + ".sock")
        e = dict(os.environ, SEHA_UNIT_TOKEN=token, SEHA_UNIT_SOCKET=sock, SEHA_UNIT_NAME=name,
                 SEHA_DB_DRIVER=driver, SEHA_DB_URL=url, SEHA_DB_TIMEOUT_MS=str(timeout))
        procs.append((name, sock, subprocess.Popen(cmd, cwd=cwd, env=e)))
    atexit.register(lambda: [p.terminate() for _, _, p in procs])
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    deadline = time.time() + 10
    for name, sock, p in procs:
        while not os.path.exists(sock):
            if p.poll() is not None or time.time() > deadline:
                raise Fail(t("unit %s did not start") % name)
            time.sleep(0.05)


def build_unit(root, name, lang):
    """Builds the Go or Rust unit of units/<name>/ and returns its binary, so
    the unit starts without the toolchain checking the build again."""
    import json as _json
    import subprocess
    d = os.path.join(root, "units", name)
    if lang == "go":
        exe = os.path.join(root, "var", "run", name + ".bin")
        if subprocess.run(["go", "build", "-o", exe, "."], cwd=d).returncode != 0:
            raise Fail(t("unit %s: build failed") % name)
        return exe
    r = subprocess.run(["cargo", "build", "--quiet", "--message-format=json-render-diagnostics",
                        "--manifest-path", os.path.join(d, "Cargo.toml")], cwd=root, stdout=subprocess.PIPE)
    if r.returncode != 0:
        raise Fail(t("unit %s: build failed") % name)
    exe = ""
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        try:
            m = _json.loads(line)
        except ValueError:
            continue
        if m.get("reason") == "compiler-artifact" and m.get("executable"):
            exe = m["executable"]
    if not exe:
        raise Fail(t("unit %s: build failed") % name)
    return exe


def cmd_account_new(root, args):
    o, _ = options(args, ("email", "scopes"))
    email = str(o.get("email", "")).strip().lower() if isinstance(o.get("email"), str) else ""
    if not _EMAIL.match(email) or len(email) > 254:
        raise Fail(t("--email expected (valid address)"))
    scopes = [s.strip() for s in (o["scopes"] if isinstance(o.get("scopes"), str) else "").split(",") if s.strip()]
    for s in scopes:
        if not _SCOPE.match(s):
            raise Fail(t('invalid scope "%s" (resource:action form)') % s)
    gw = gateway(root)
    h = hasher(gw.config)
    pw = read_secret(t("password: "))
    if not h.check_policy(pw):
        raise Fail(t("password: %d to %d characters") % (h.min_length, h.max_length))
    db = gw.open_db()
    if db.first("SELECT id FROM accounts WHERE email = ?", (email,)) is not None:
        raise Fail(t("an account already exists for this address"))
    i = auth.new_id()
    db.exec("INSERT INTO accounts (id, email, password_hash, scopes, disabled) VALUES (?, ?, ?, ?, ?)",
            (i, email, h.hash(pw), " ".join(scopes), False))
    out(t("account created  %s  %s") % (i, email))


def _stamp(v):
    v = str(v)
    return "%sT%sZ" % (v[:10], v[11:19]) if len(v) >= 19 else v


def _columns(lines):
    rows = [l.rstrip("\n").split("\t") for l in lines]
    widths = []
    for r in rows:
        for i, c in enumerate(r[:-1]):
            if len(widths) <= i:
                widths.append(0)
            widths[i] = max(widths[i], len(c))
    return "\n".join("".join(c + (" " * (widths[i] - len(c) + 3) if i + 1 < len(r) else "")
                              for i, c in enumerate(r)) for r in rows)


def cmd_strata(root, cmd, args):
    usage = {"strata:lay": "usage: lode strata:lay [--to <id>] [--dry-run]",
             "strata:lift": "usage: lode strata:lift [--steps n | --batch] [--dry-run] [--confirm <database>]",
             "strata:core": "usage: lode strata:core"}[cmd]
    to, confirm, dry, batch, steps, accept = "", None, False, False, 1, False
    i = 0
    while i < len(args):
        a, nxt = args[i], (args[i + 1] if i + 1 < len(args) else None)
        if a == "--dry-run" and cmd != "strata:core":
            dry = True
        elif a == "--accept-non-atomic" and cmd != "strata:core":
            accept = True
        elif cmd == "strata:lay" and a == "--to" and nxt is not None:
            to, i = nxt, i + 1
        elif cmd == "strata:lift" and a == "--batch":
            batch = True
        elif cmd == "strata:lift" and a == "--steps" and nxt is not None:
            if not re.fullmatch(r"[0-9]{1,4}", nxt) or not 1 <= int(nxt) <= 1000:
                sys.stderr.write(t("lode strata:lift: --steps expects an integer from 1 to 1000") + "\n")
                raise SystemExit(2)
            steps, i = int(nxt), i + 1
        elif cmd == "strata:lift" and a == "--confirm" and nxt is not None:
            confirm, i = nxt, i + 1
        else:
            sys.stderr.write(t(usage) + "\n")
            raise SystemExit(2)
        i += 1
    gw = gateway(root)
    db = gw.open_db()
    e = strata.Strata.load(db, root)
    if cmd != "strata:core" and not dry and not db.transactional_ddl():
        if env() == "prod" and not accept:
            sys.stderr.write(t("lode: %s cannot roll back a stratum that fails halfway; add --accept-non-atomic to "
                               "run it in production\n") % db.driver)
            raise SystemExit(1)
        sys.stderr.write(t("lode: note: %s cannot roll back a stratum that fails halfway\n") % db.driver)
    if cmd == "strata:core":
        sums = {s["id"]: s["checksum"] for s in e.strata}
        lines, code = [t("STRATUM\tSTATE\tBATCH\tLAID AT")], 0
        for s in e.status():
            a = s["applied"]
            if s["missing"]:
                lines.append(t("%s\tmissing from disk\t%d\t%s\n") % (s["id"], a["batch"], _stamp(a["applied_at"])))
                code = 1
            elif not a:
                lines.append(t("%s\tpending\t-\t-\n") % s["id"])
            elif a["checksum"] != sums.get(s["id"]):
                lines.append(t("%s\tchanged after laying\t%d\t%s\n") % (s["id"], a["batch"], _stamp(a["applied_at"])))
                code = 1
            else:
                lines.append(t("%s\tlaid\t%d\t%s\n") % (s["id"], a["batch"], _stamp(a["applied_at"])))
        out(_columns(lines))
        if code:
            raise SystemExit(code)
        return
    if cmd == "strata:lift" and env() == "prod" and not dry:
        name = e.database_name()
        if confirm != name:
            sys.stderr.write(t("lode strata:lift: in prod, confirm with --confirm %s\n").replace("%s", name, 1))
            raise SystemExit(1)
    if cmd == "strata:lay":
        steps_done, verb = e.lay(to, dry), t("laid   ")
    else:
        steps_done, verb = e.lift(steps, batch, dry), t("lifted ")
    if not steps_done:
        out(t("nothing to do"))
    for s in steps_done:
        if dry:
            out("-- %s\n%s;\n" % (s["id"], ";\n\n".join(s["sql"])))
        else:
            out("%s  %s" % (verb, s["id"]))


def cmd_db_create(root, args):
    if args:
        sys.stderr.write(t("usage: lode db:create") + "\n")
        raise SystemExit(2)
    if env() == "prod":
        sys.stderr.write(t("lode: db:create is refused in production\n"))
        raise SystemExit(1)
    gw = gateway(root)
    driver, url, _ = gw.db_settings()
    if driver == "sqlite":
        gw.open_db().close()
        created = False
    else:
        created = data.create_database(driver, url)
    out(t("database created\n" if created else "database already present\n").rstrip("\n"))


def cmd_haul(root, cmd, args):
    from . import haul
    if cmd == "haul:stratum":
        if args:
            raise Fail(t("usage: lode haul:stratum\n").rstrip("\n"))
        sid = time.strftime("%Y%m%d_%H%M%S", time.gmtime()) + "_create_haul"
        d = os.path.join(root, strata.DIR, sid)
        os.makedirs(d, mode=0o755)
        with open(os.path.join(d, "strata.toml"), "w") as f:
            f.write('id          = "%s"\n' % sid + haul.STRATUM)
        out(os.path.join(strata.DIR, sid, "strata.toml"))
        return
    if cmd == "haul":
        once = False
        for a in args:
            if a != "--once":
                raise Fail(t("usage: lode haul [--once]\n").rstrip("\n"))
            once = True
        app.check(root, env())
    q = haul.Queue(gateway(root).open_db(), haul.load(root))
    if cmd == "haul":
        w = haul.Worker(q)
        w.load(os.path.join(root, "app", "jobs"))
        if once:
            n = w.run_once()
            sys.stderr.write(i18n.gofmt(t("haul: %d job(s) run\n"), n))
            return
        sys.stderr.write(i18n.gofmt(t("haul: worker started, queues %v; Ctrl+C stops\n"), "[" + " ".join(w.queues()) + "]"))
        try:
            w.run_forever()
        except KeyboardInterrupt:
            pass
    elif cmd == "haul:failed":
        recs = q.failed(100)
        if not recs:
            out(t("no failed job"))
            return
        rows = [t("ID\tJOB\tATTEMPTS\tFAILED AT\tERROR").split("\t")]
        for r in recs:
            rows.append([r["id"], r["job"], str(r["attempts"]), data.rfc3339(r["updated_at"]), (r["last_error"] or "")[:80]])
        out(columns(rows, 3))
    elif cmd == "haul:retry":
        if len(args) != 1:
            raise Fail(t("usage: lode haul:retry <id> | --all\n").rstrip("\n"))
        n = q.retry("" if args[0] == "--all" else args[0])
        out(i18n.gofmt(t("%d job(s) back in the queue\n"), n).rstrip("\n"))
    elif cmd == "shift:list":
        if not q.set.shifts:
            out(t("no scheduled task (contract/shift.toml)"))
            return
        rows = [t("SHIFT\tEVERY\tJOB\tNEXT").split("\t")]
        for s in q.set.shifts:
            rows.append([s.name, s.every, s.job, haul.label(s.next(time.time()))])
        out(columns(rows, 3))
    elif cmd == "shift":
        if args:
            raise Fail(t("usage: lode shift\n").rstrip("\n"))
        sys.stderr.write(i18n.gofmt(t("shift: %d scheduled task(s); Ctrl+C stops\n"), len(q.set.shifts)))
        try:
            haul.Scheduler(q).run_forever()
        except KeyboardInterrupt:
            pass


def columns(rows, gap):
    """Aligns rows the way Go's tabwriter does."""
    widths = [max(len(r[i]) for r in rows if i < len(r)) for i in range(max(len(r) for r in rows))]
    return "\n".join("".join(c.ljust(widths[i] + gap) if i < len(r) - 1 else c for i, c in enumerate(r)) for r in rows)


def cmd_quarry(root, args):
    port = 0
    i = 0
    while i < len(args):
        if args[i] == "--port" and i + 1 < len(args):
            i += 1
            try:
                port = int(args[i])
            except ValueError:
                port = -1
            if not 1024 <= port <= 65535:
                sys.stderr.write(t("lode quarry: --port expects a number from 1024 to 65535\n"))
                raise SystemExit(2)
            i += 1
            continue
        sys.stderr.write(t("usage: lode quarry [--port N]\n"))
        raise SystemExit(2)
    if env() == "prod":
        sys.stderr.write(t("lode quarry: refused in production\n"))
        raise SystemExit(1)
    from . import quarry_console
    gw = gateway(root)
    db = gw.open_db()
    console = quarry_console.Console(db)
    try:
        name = console.name()
    except quarry_console.QuarryError:
        name = db.driver
    srv = quarry_console.Server(console, name)
    try:
        link = srv.listen(port)
    except OSError as ex:
        sys.stderr.write(i18n.gofmt(t("lode quarry: %v\n"), ex))
        raise SystemExit(1)
    sys.stdout.write(i18n.gofmt(t("quarry  %s (%s, env %s)\nopen    %s\nThe link works once and only on this machine. "
                                  "Ctrl+C stops the console.\n"), name, db.driver, env(), link))
    sys.stdout.flush()
    srv.serve()


def cmd_strata_new(root, args):
    if len(args) != 1 or not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", args[0]):
        sys.stderr.write(t("usage: lode strata:new <name> (lowercase letters, digits, _)") + "\n")
        raise SystemExit(2)
    sid = time.strftime("%Y%m%d_%H%M%S", time.gmtime()) + "_" + args[0]
    d = os.path.join(root, strata.DIR, sid)
    os.makedirs(os.path.dirname(d), mode=0o755, exist_ok=True)
    try:
        os.mkdir(d, 0o755)
    except FileExistsError:
        raise Fail(t("%s exists already") % sid) from None
    body = ('id          = "%s"\ndescription = ""\nreversible  = true\n\n# [[op]]\n# create_table = "%s"\n'
            '# columns = [\n#   { name = "id", type = "uuid", primary = true },\n# ]\n') % (sid, args[0])
    fd = os.open(os.path.join(d, "strata.toml"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(body)
    out("%s/%s/strata.toml" % (strata.DIR, sid))


class _Dialect:
    def __init__(self, driver):
        self.driver = driver


def cmd_strata_sql(root, args):
    if len(args) != 1:
        raise Fail(t("usage: lode strata:sql <id>"))
    driver = gateway(root).config.get("database", "driver")
    e = strata.Strata.load(_Dialect(driver), root)
    for s in e.strata:
        if s["id"] == args[0]:
            plan = e.compile(s)
            out("-- up (%s)\n%s;" % (driver, ";\n\n".join(plan["up"])))
            out("\n-- down\n%s;" % ";\n\n".join(plan["down"]) if plan["down"] is not None
                else t("\n-- down: not reversible"))
            return
    raise Fail(t('unknown stratum "%s"') % args[0])


def cmd_deposit(root, args):
    o, names = options(args, ("seed",))
    gw = gateway(root)
    s = deposits.Deposits.load(root)
    try:
        seed = int(o["seed"]) if isinstance(o.get("seed"), str) else 0
    except ValueError:
        raise Fail("--seed attend un entier") from None
    res = s.run(gw.open_db(), s.order(names), env() == "prod", seed, hasher(gw.config).hash)
    for name, n in res.items():
        out(t("%-20s %d rows") % (name, n))


def cmd_routes(root, args):
    rows = [("ID", "MÉTHODE", "CHEMIN", "ACCÈS", "QUOTA")]
    for r in contract.Contract.load(root).routes.values():
        rows.append((r.id, r.method, r.path, r.access + (" " + ",".join(r.scopes) if r.scopes else ""),
                     str(r.rate) if r.rate is not None else "-"))
    w = [max(len(row[i]) for row in rows) for i in range(5)]
    for row in rows:
        out("".join(c + " " * (w[i] - len(c) + 3) for i, c in enumerate(row)).rstrip())


def cmd_sift(root, args):
    if args not in ([], ["--all"]):
        sys.stderr.write(t("usage: lode sift [--all]") + "\n")
        raise SystemExit(2)
    for d in (["cache", "tmp"] if args else ["cache"]):
        p = os.path.join(root, "var", d)
        if not os.path.lexists(p):
            continue
        if stat.S_ISLNK(os.lstat(p).st_mode) or not os.path.isdir(p):
            sys.stderr.write(t("lode sift: var/%s is not a folder\n") % d)
            raise SystemExit(1)
        names = os.listdir(p)
        for n in names:
            q = os.path.join(p, n)
            if os.path.isdir(q) and not os.path.islink(q):
                shutil.rmtree(q)
            else:
                os.unlink(q)
        sys.stdout.write(t("var/%-6s emptied (%d entries)\n") % (d, len(names)))


def cmd_contract_check(root, args):
    contract.Contract.load(root)
    out(t("contract    ok"))
    for e in config.ENVS:
        config.Config.load(root, e)
        out("config %-5s ok" % e)
    app.check(root, env())
    out("handlers    ok")


def cmd_contract_emit(root, args):
    opts, pos = options(args, ())
    if pos or set(opts) - {"openapi", "ts", "check"}:
        raise Fail(t("usage: lode contract:emit [--openapi] [--ts] [--check]"))
    both = "openapi" not in opts and "ts" not in opts
    project = toml.load(os.path.join(root, "seha.toml")).get("project", {})
    c = contract.Contract.load(root)
    e = emit.Emit(root, c)
    files = []
    if both or "openapi" in opts:
        files.append(("openapi.json", e.openapi(str(project.get("name", "")), str(project.get("version", "0.1.0")))))
    if both or "ts" in opts:
        files.append(("client.d.ts", e.typescript()))
    stale = False
    for name, body in files:
        rel = "contract/emitted/" + name
        p = os.path.join(root, rel)
        if "check" in opts:
            try:
                with open(p, encoding="utf-8", newline="") as f:
                    ok = f.read() == body
            except OSError:
                ok = False
            stale = stale or not ok
            out("%-32s %s" % (rel, t("up to date") if ok else t("out of date")))
            continue
        os.makedirs(os.path.dirname(p), 0o755, exist_ok=True)
        tmp = "%s.emit-%s" % (p, os.urandom(6).hex())
        try:
            with open(tmp, "w", encoding="utf-8", newline="") as f:
                f.write(body)
            os.chmod(tmp, 0o644)
            os.replace(tmp, p)
        except OSError:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise Fail(t("cannot write: ") + rel)
        out("%-32s %d routes" % (rel, len(c.routes)))
    if stale:
        raise Fail(t("run again without --check to regenerate"))


CUT_USAGE = """usage:
  lode cut route <id> --method M --path /v1/... --access public|session|scope
                [--scopes a:b,c:d] [--reason "..."] [--rate 10/min/ip] [--status 201]
  lode cut gallery <model>
  lode cut handler <id>
  lode cut model <name> --field name:type[:option...] [--field ...]
  lode cut model <name> --sync
  lode cut account --field name:type[:option...] [--field ...]
  lode cut controller <resource> [--model m] [--page] [--path /...] [--access public|session|scope]
                [--reason "..."] [--write-reason "..."] [--actions index,show,create,update,delete]"""


def cmd_cut(root, args):
    if len(args) < 2 or args[0] not in ("route", "handler", "controller", "model", "gallery"):
        raise Fail(t(CUT_USAGE))
    if args[0] == "gallery":
        if len(args) != 2:
            raise Fail(t(CUT_USAGE))
        from .gallery import gallery
        try:
            files = gallery(root, args[1])
        except Exception as e:  # noqa: BLE001 - reported with the undo
            raise Fail(t("nothing was changed\n  ") + str(e).replace("\n", "\n  "))
        for f in files:
            out("  " + f)
        return
    if args[0] == "model" and args[2:] == ["--sync"]:
        from . import model as models, typed
        s = models.ModelSet.load(root)
        if args[1] not in s:
            raise Fail(i18n.gofmt(t("unknown model %q"), args[1]))
        if not typed.is_python_project(root):
            raise Fail(i18n.gofmt(t("typed model code: this core writes it for %s projects only"), "Python"))
        out("  " + typed.write(root, s, args[1]))
        return
    if args[0] == "account" or (args[0] == "model" and args[1:2] == ["account"]):
        rest = args[1:] if args[0] == "account" else args[2:]
        if not rest or len(rest) % 2 or any(rest[i] != "--field" for i in range(0, len(rest), 2)):
            raise Fail(t(CUT_USAGE))
        try:
            files = cut.account(root, rest[1::2])
        except Exception as e:  # noqa: BLE001 - reported with the undo
            raise Fail(t("nothing was changed\n  ") + str(e).replace("\n", "\n  "))
        for f in files:
            out("  " + f)
        out(t("Then: ./lode strata:lay"))
        return
    if args[0] == "model":
        rest = args[2:]
        if not rest or len(rest) % 2 or any(rest[i] != "--field" for i in range(0, len(rest), 2)):
            raise Fail(t(CUT_USAGE))
        try:
            files = cut.model(root, args[1], rest[1::2])
        except Exception as e:  # noqa: BLE001 - reported with the undo
            raise Fail(t("nothing was changed\n  ") + str(e).replace("\n", "\n  "))
        for f in files:
            out("  " + f)
        out(t("Then: ./lode strata:lay"))
        return
    if args[0] == "controller":
        rest, page = [a for a in args[2:] if a != "--page"], "--page" in args[2:]
        keys = ("model", "path", "access", "reason", "write-reason", "actions")
        opts, pos = options(rest, keys)
        if pos or set(opts) - set(keys) or not all(isinstance(v, str) and v for v in opts.values()):
            raise Fail(t(CUT_USAGE))
        try:
            files = cut.controller(root, args[1], opts.get("model", ""), page, opts.get("path", ""),
                                   opts.get("access", "session"), opts.get("reason", ""), opts.get("write-reason", ""),
                                   [a for a in opts.get("actions", "").split(",") if a])
        except Exception as e:  # noqa: BLE001 - reported with the undo
            raise Fail(t("nothing was changed\n  ") + str(e).replace("\n", "\n  "))
        for f in files:
            out("  " + f)
        return
    if args[0] == "handler":
        if len(args) != 2:
            raise Fail(t(CUT_USAGE))
        files = cut.handler(root, args[1])
    else:
        opts, pos = options(args[2:], ("method", "path", "access", "scopes", "reason", "rate", "status"))
        status = opts.get("status", "0")
        if pos or set(opts) - {"method", "path", "access", "scopes", "reason", "rate", "status"} \
                or not all(isinstance(opts.get(k), str) and opts.get(k) for k in ("method", "path", "access")) \
                or not str(status).isdigit():
            raise Fail(t(CUT_USAGE))
        try:
            files = cut.route(root, args[1], opts["method"], opts["path"], opts["access"],
                              scopes=[s for s in opts.get("scopes", "").split(",") if s],
                              reason=opts.get("reason", ""), rate=opts.get("rate", ""), status=int(status))
        except Exception as e:  # noqa: BLE001 - reported with the undo
            raise Fail(t("nothing was changed\n  ") + str(e).replace("\n", "\n  "))
    for f in files:
        out("  " + f)
    out(t("Complete the schemas, then: ./lode contract:emit"))


def cmd_assay(root, args):
    if set(args) - {"--offline", "--strict"}:
        raise Fail(t("usage: lode assay [--offline] [--strict]"))
    strict = "--strict" in args
    findings = assay.run(root, None if "--offline" in args else shutil.which)
    failed = False
    for c in assay.CONTROLS:
        fs = [f for f in findings if f.control == c]
        status = "ok"
        for f in fs:
            if f.level == assay.FAIL or strict:
                status, failed = t("FAILED"), True
                break
            status = t("warning")
        out("%-15s %s" % (t(assay.LABELS[c]), status))
        for f in fs:
            out(("  ! " if f.level == assay.WARN else "  ✗ ") + str(f).replace("\n", "\n    "))
    if failed:
        raise SystemExit(1)


def main(argv):
    try:
        i18n.set_locale(i18n.project(project_root()))
    except Fail:
        i18n.set_locale(i18n.system())
    cmd = argv[0] if argv else "help"
    args = argv[1:]
    if cmd in ("help", "--help", "-h"):
        out(t(USAGE))
        return 0
    if cmd == "version":
        out("lode (Python) " + VERSION)
        return 0
    try:
        root = project_root()
        if not cmd.startswith("vault:"):
            vault.apply(root, env() == "local")
        simple = {"vault:seal": cmd_vault_seal, "vault:open": cmd_vault_open, "vault:rotate": cmd_vault_rotate,
                  "run": cmd_run, "account:new": cmd_account_new, "strata:new": cmd_strata_new,
                  "strata:sql": cmd_strata_sql, "deposit": cmd_deposit, "routes": cmd_routes, "sift": cmd_sift,
                  "contract:check": cmd_contract_check, "contract:emit": cmd_contract_emit, "cut": cmd_cut,
                  "assay": cmd_assay, "db:create": cmd_db_create, "quarry": cmd_quarry}
        if cmd in simple:
            simple[cmd](root, args)
        elif cmd in ("haul", "haul:failed", "haul:retry", "haul:stratum", "shift", "shift:list"):
            cmd_haul(root, cmd, args)
        elif cmd in ("strata:lay", "strata:core", "strata:lift"):
            cmd_strata(root, cmd, args)
        elif cmd == "keys:rotate":
            out(t("active key  ") + keys.Keys.rotate(key_dir(root, config.Config.load(root, env()))))
        else:
            out(t(USAGE))
            raise Fail(t("unknown command"))
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # noqa: BLE001 - every failure ends with one line and status 1
        sys.stderr.write(t("lode %s: %s\n") % (cmd, e))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
