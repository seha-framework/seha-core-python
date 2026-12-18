"""Message translation. English is the source text; i18n_fr.json is a copy of the shared catalogue."""
import json
import os
import re
import subprocess
import sys

SUPPORTED = ("en", "fr")
_here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_here, "i18n_fr.json"), encoding="utf-8") as _f:
    _catalogs = {"fr": json.load(_f)}
_current = "en"
_LOCALE_LINE = re.compile(r'^locale\s*=\s*"([A-Za-z_.@-]{2,32})"\s*(#.*)?$')


def normalize(tag):
    """Maps a tag such as fr_FR.UTF-8 or en-US to a supported locale, or ''."""
    tag = (tag or "").strip().lower()
    for cut in ".@":
        tag = tag.split(cut, 1)[0]
    tag = tag.replace("-", "_").split("_", 1)[0]
    return tag if tag in SUPPORTED else ""


def set_locale(tag):
    global _current
    _current = normalize(tag) or "en"


def locale():
    return _current


def t(msg):
    if _current == "en":
        return msg
    return _catalogs.get(_current, {}).get(msg, msg)


_VERB = re.compile(r"%[%sdqvw]")
_GO_ESC = {"\a": "\\a", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v",
           "\\": "\\\\", '"': '\\"'}


def go_quote(s):
    """A string as Go's %q writes it."""
    out = ['"']
    for c in str(s):
        if c in _GO_ESC:
            out.append(_GO_ESC[c])
        elif c == " " or (c.isprintable() and not 0xd800 <= ord(c) <= 0xdfff):
            out.append(c)
        elif ord(c) < 0x80:
            out.append("\\x%02x" % ord(c))
        elif ord(c) < 0x10000:
            out.append("\\u%04x" % ord(c))
        else:
            out.append("\\U%08x" % ord(c))
    out.append('"')
    return "".join(out)


def gofmt(fmt, *args):
    """Formats with the verbs the Go core uses in its messages: %s %d %q %v %w."""
    it = iter(args)

    def verb(m):
        v = m.group(0)
        if v == "%%":
            return "%"
        a = next(it, "")
        return go_quote(a) if v == "%q" else str(a)

    return _VERB.sub(verb, fmt)


def errorf(msg, *args):
    """The translation of msg (a Go format string of the shared catalogue), formatted."""
    return gofmt(t(msg), *args)


def project(root):
    """SEHA_LOCALE, then [project] locale in seha.toml; English otherwise."""
    env = normalize(os.environ.get("SEHA_LOCALE", ""))
    if env:
        return env
    try:
        with open(os.path.join(root, "seha.toml"), encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return "en"
    section = ""
    for line in lines:
        line = line.strip()
        if line.startswith("["):
            section = line
            continue
        m = _LOCALE_LINE.match(line)
        if section == "[project]" and m and normalize(m.group(1)):
            return normalize(m.group(1))
    return "en"


def system():
    """SEHA_LOCALE, LC_ALL, LC_MESSAGES, LANG, then the macOS preference; English otherwise."""
    for k in ("SEHA_LOCALE", "LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(k, "")
        if v and v not in ("C", "POSIX"):
            return normalize(v) or "en"
    if sys.platform == "darwin":
        try:
            out = subprocess.run(["defaults", "read", "-g", "AppleLocale"], capture_output=True, timeout=2).stdout
            return normalize(out.decode("utf-8", "replace")) or "en"
        except (OSError, subprocess.SubprocessError):
            pass
    return "en"
