"""Audit of a Python project, with the controls and messages of the Go core:
contract, configuration of every environment, database access in application
code, secrets left in clear, lock files and known vulnerabilities."""

import fnmatch
import math
import os
import re
import subprocess
from collections import Counter

from .config import Config
from .contract import Contract
from .i18n import t

FAIL, WARN = 1, 2
CONTROLS = ("routes", "config", "sql", "secrets", "deps", "crypto")
LABELS = {"routes": "routes", "config": "configuration", "sql": "SQL access", "secrets": "secrets",
          "deps": "dependencies", "crypto": "cryptography"}
_SKIP_DIRS = {".git", "var", "bin", "vendor", "node_modules", "__pycache__", ".venv", "target"}
_MAX_SCAN = 1 << 20
_PHP_RAW_SQL = re.compile(
    r"""(->\s*(query|exec|prepare)\s*\(|\b(mysqli_query|pg_query|sqlite_query)\s*\()[^;]*(\$\w+|"\s*\.|\.\s*")""", re.I)
_PY_RAW_SQL = re.compile(r"""\.(execute|executemany|executescript)\s*\(\s*(f["']|[^,)]*%\s*[(\w]|[^,)]*\.format\(|[^,)]*\+)""")
_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----"), "plaintext private key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "live Stripe key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    (re.compile(r"""\b[a-z][a-z0-9+.-]*://[^\s:/@"']+:[^\s@"'/]{3,}@"""), "URL with a password"),
]
_SECRET_ASSIGN = re.compile(
    r"""\b[\w.-]*(pass(word)?|secret|token|api_?key|private_?key)[\w.-]*["']?\s*[:=]>?\s*["']([^"'\s]{12,})["']""", re.I)
_SENSITIVE = re.compile(r"(^|/)(\.env(\..+)?|[^/]+\.(key|pem|p12|pfx)|id_(rsa|ed25519|ecdsa))$")
_BINARY = {"png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "zip", "gz", "woff", "woff2", "db", "sqlite"}


class Finding:
    __slots__ = ("control", "level", "file", "line", "message")

    def __init__(self, control, level, file, line, message):
        self.control, self.level, self.file, self.line, self.message = control, level, file, line, message

    def __str__(self):
        loc = self.file + (":%d" % self.line if self.line > 0 else "")
        return "%s %s" % (loc, self.message) if loc else self.message


def run(root, which=None):
    """Findings ordered by control. which(tool) finds an external tool; None skips vulnerability checks."""
    out = []
    def add(control, level, file, line, message):
        out.append(Finding(control, level, file, line, t(message)))
    _routes(root, add)
    _configs(root, add)
    files = _files(root)
    _sql(root, files, add)
    _secrets(root, files, add)
    _deps(root, which, add)
    order = {c: i for i, c in enumerate(CONTROLS)}
    return sorted(out, key=lambda f: order[f.control])


def _routes(root, add):
    try:
        Contract.load(root)
    except Exception as e:  # noqa: BLE001 - every load failure is a finding
        for line in str(e).split("\n"):
            if line.strip():
                add("routes", FAIL, "contract/routes.toml", 0, line.strip())


def _configs(root, add):
    for env in ("local", "test", "prod"):
        try:
            cfg = Config.load(root, env)
        except Exception as e:  # noqa: BLE001
            msg = re.sub(r"^configuration( \([a-z]+\))?: ", "", str(e))
            for line in msg.split("; "):
                control = "crypto" if "Argon2id" in line or "tokens.format" in line else "config"
                add(control, FAIL, "config/env/%s.toml" % env, 0, line.strip())
            continue
        if env == "prod" and cfg.get("security", "hsts_preload"):
            add("config", WARN, "config/env/prod.toml", 0, "hsts_preload is on: a commitment that is hard to undo")
        if env == "prod" and not cfg.origins:
            add("config", WARN, "config/env/prod.toml", 0,
                "no CORS origin: browsers on other domains will be refused")


def _files(root):
    out = []
    for d, dirs, names in os.walk(root):
        dirs[:] = sorted(n for n in dirs if n not in _SKIP_DIRS and not os.path.islink(os.path.join(d, n)))
        rel = os.path.relpath(d, root)
        for n in sorted(names):
            p = os.path.join(d, n)
            if os.path.isfile(p) and not os.path.islink(p):
                out.append(n if rel == "." else rel.replace(os.sep, "/") + "/" + n)
    return out


def _read(root, rel):
    p = os.path.join(root, rel)
    try:
        if os.path.getsize(p) > _MAX_SCAN:
            return None
        with open(p, "rb") as f:
            return f.read().decode("utf-8", "replace")
    except OSError:
        return None


def _sql(root, files, add):
    for f in files:
        if not (f.startswith("app/") or f.startswith("units/")):
            continue
        if f.endswith(".py"):
            rx, msg = _PY_RAW_SQL, "SQL built by string formatting: use bound parameters"
        elif f.endswith(".php"):
            rx, msg = _PHP_RAW_SQL, "SQL built from a variable: use bound parameters"
        else:
            continue
        b = _read(root, f)
        for i, line in enumerate((b or "").split("\n")):
            if rx.search(line):
                add("sql", FAIL, f, i + 1, msg)


def _secrets(root, files, add):
    ignored = _gitignored(root)
    for f in files:
        if _SENSITIVE.search(f) and not f.endswith(".env.example"):
            if ignored(f):
                add("secrets", WARN, f, 0, "sensitive file present (ignored by git)")
            else:
                add("secrets", FAIL, f, 0, "sensitive file not ignored by git")
            continue
        ext = f.rsplit(".", 1)[-1].lower() if "." in f else ""
        if f == "config/vault.sealed" or ext in _BINARY or f == "go.sum" or f.endswith(".lock"):
            continue
        b = _read(root, f)
        if b is None or "\0" in b:
            continue
        for i, line in enumerate(b.split("\n")):
            for rx, msg in _SECRET_PATTERNS:
                if rx.search(line):
                    add("secrets", FAIL, f, i + 1, msg)
            m = _SECRET_ASSIGN.search(line)
            if m and _entropy(m.group(3)) >= 3.5 and not _placeholder(m.group(3)):
                add("secrets", FAIL, f, i + 1, "probable plaintext secret: put it in the vault (lode vault:seal)")


def _placeholder(v):
    if re.match(r"\A[a-z_][a-z0-9_]*\(.*\)\Z", v):
        return True
    low = v.lower()
    return any(w in low for w in ("example", "changeme", "xxxx", "placeholder", "your_", "<", "${", "{{"))


def _entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _gitignored(root):
    """Matcher for the simple patterns of the root .gitignore; negations count as not ignored."""
    pats = []
    try:
        with open(os.path.join(root, ".gitignore"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and line[0] not in "#!":
                    pats.append(line)
    except OSError:
        pass

    def match(f):
        for p in pats:
            anchored = p.startswith("/")
            p = p.strip("/")
            if anchored:
                if f == p or f.startswith(p + "/"):
                    return True
                continue
            if any(fnmatch.fnmatchcase(part, p) for part in f.split("/") + [f]):
                return True
        return False
    return match


def _deps(root, which, add):
    if not os.path.isfile(os.path.join(root, "requirements.txt")):
        return
    if not os.path.isfile(os.path.join(root, "requirements.lock")):
        add("deps", FAIL, "requirements.lock", 0, "lock file missing")
        return
    if which is None:
        return
    tool = which("pip-audit")
    if tool is None:
        add("deps", WARN, "", 0, t("pip-audit missing: Python vulnerabilities not checked (python3 -m pip install pip-audit)"))
        return
    try:
        res = subprocess.run([tool, "-r", "requirements.lock", "--progress-spinner", "off"], cwd=root,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    except (OSError, subprocess.SubprocessError):
        add("deps", WARN, "", 0, t("pip-audit: cannot run"))
        return
    if res.returncode != 0:
        msg = res.stdout.decode("utf-8", "replace").strip()
        if len(msg) > 2000:
            msg = msg[:2000] + "…"
        add("deps", FAIL, "", 0, "pip-audit:\n" + msg)
