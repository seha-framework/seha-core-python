"""Project configuration: config/base.toml merged with config/env/<env>.toml.
Unknown keys, wrong types and unsafe values refuse the start."""

import ipaddress
import os
import re
from urllib.parse import urlsplit

from . import toml
from .i18n import t as tr

MIN_ARGON_MEMORY_KIB = 65536
MIN_ARGON_ITERATIONS = 3
ENVS = ("local", "test", "prod")

SHAPE = {
    "server": {"host": "str", "port": "int", "body_limit": "size", "json_max_depth": "int",
               "read_timeout": "dur", "write_timeout": "dur", "debug": "bool"},
    "cors": {"origins": "list"},
    "security": {"trusted_proxies": "list", "hsts": "bool", "hsts_preload": "bool"},
    "tokens": {"format": "str", "issuer": "str", "audience": "str", "key_dir": "str", "access_ttl": "dur",
               "refresh_ttl_sliding": "dur", "refresh_ttl_absolute": "dur", "clock_skew": "dur"},
    "password": {"algorithm": "str", "memory_kib": "int", "iterations": "int", "parallelism": "int",
                 "min_length": "int", "max_length": "int"},
    "rate": {"global": "rate", "auth": "rate", "auth_account": "rate", "authenticated": "rate"},
    "database": {"driver": "str", "url": "str", "url_env": "str", "read_urls_env": "str",
                 "statement_timeout": "dur", "pool_min": "int", "pool_max": "int", "pool_idle": "dur",
                 "pool_lifetime": "dur"},
    "log": {"format": "str", "level": "str"},
}


class ConfigError(ValueError):
    pass


class Rate:
    """A quota "N/unit/scope", e.g. "30/min/user"."""

    UNITS = {"s": 1, "min": 60, "h": 3600, "d": 86400}
    __slots__ = ("count", "period", "scope")

    def __init__(self, count, period, scope):
        self.count, self.period, self.scope = count, period, scope

    @classmethod
    def parse(cls, s):
        p = s.split("/")
        if len(p) != 3:
            raise ValueError(tr('quota "%s": N/unit/scope expected') % s)
        if not re.fullmatch(r"[1-9][0-9]{0,6}", p[0]) or int(p[0]) > 1000000:
            raise ValueError(tr('quota "%s": invalid number') % s)
        if p[1] not in cls.UNITS:
            raise ValueError(tr('quota "%s": unit among s, min, h, d') % s)
        if p[2] not in ("ip", "user", "account"):
            raise ValueError(tr('quota "%s": scope among ip, user, account') % s)
        return cls(int(p[0]), cls.UNITS[p[1]], p[2])

    def __str__(self):
        unit = next(k for k, v in self.UNITS.items() if v == self.period)
        return "%d/%s/%s" % (self.count, unit, self.scope)


_DUR = re.compile(r"([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(ns|us|µs|ms|s|m|h)")
_DUR_UNITS = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0}


def duration(s):
    """Parses a Go-style duration (and "Nd" for days) into seconds."""
    m = re.fullmatch(r"([0-9]+)d", s)
    if m:
        d = int(m.group(1))
        if d > 3650:
            raise ValueError(tr('invalid duration "%s"') % s)
        return d * 86400.0
    if s == "0":
        return 0.0
    parts = list(_DUR.finditer(s))
    if not parts or "".join(p.group(0) for p in parts) != s:
        raise ValueError(tr('invalid duration "%s"') % s)
    return sum(float(p.group(1)) * _DUR_UNITS[p.group(2)] for p in parts)


def size(s):
    m = re.fullmatch(r"([0-9]+)(MiB|KiB|B)?", s)
    if not m:
        raise ValueError(tr('invalid size "%s" (1 B to 64 MiB)') % s)
    mult = {"MiB": 1 << 20, "KiB": 1 << 10, "B": 1, None: 1}[m.group(2)]
    n = int(m.group(1))
    if n <= 0 or n > (64 << 20) // mult:
        raise ValueError(tr('invalid size "%s" (1 B to 64 MiB)') % s)
    return n * mult


def cidr(p):
    """Returns an ip_network, or None when p is not "address/bits"."""
    if not re.fullmatch(r"[^/]+/[0-9]+", p):
        return None
    try:
        return ipaddress.ip_network(p, strict=False)
    except ValueError:
        return None


def check_origin(o, env):
    if any(c in o for c in "*?[]"):
        return tr('"%s": wildcard forbidden') % o
    try:
        u = urlsplit(o)
        u.port
    except ValueError:
        return tr('"%s": origin expected as scheme://host[:port]') % o
    if (not u.scheme or not u.hostname or u.username is not None or u.password is not None
            or u.path not in ("", "/") or u.query or u.fragment or "?" in o or "#" in o):
        return tr('"%s": origin expected as scheme://host[:port]') % o
    if u.scheme == "http" and env == "prod":
        return tr('"%s": http forbidden in prod') % o
    if u.scheme not in ("http", "https"):
        return tr('"%s": http or https scheme expected') % o
    if o.rstrip("/") != u.scheme + "://" + u.netloc:
        return tr('"%s": non-canonical form') % o
    return None


def _valid_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _merge(dst, src):
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            dst[k] = _merge(dict(dst[k]), v)
        else:
            dst[k] = v
    return dst


def _convert(t, v):
    if t == "str":
        if isinstance(v, str):
            return v
        raise ValueError(tr("string expected"))
    if t == "int":
        if isinstance(v, int) and not isinstance(v, bool):
            return v
        raise ValueError(tr("integer expected"))
    if t == "bool":
        if isinstance(v, bool):
            return v
        raise ValueError(tr("boolean expected"))
    if t == "list":
        if isinstance(v, list) and all(isinstance(x, str) for x in v):
            return v
        raise ValueError(tr("list of strings expected"))
    if not isinstance(v, str):
        raise ValueError({"dur": "duration", "size": "size", "rate": "rate"}[t] + tr(" expected"))
    return {"dur": duration, "size": size, "rate": Rate.parse}[t](v)


class Config:
    def __init__(self, env, values):
        self.env = env
        self.v = values
        self.origins = {o.rstrip("/") for o in self.get("cors", "origins", [])}
        self.proxies = [cidr(p) for p in self.get("security", "trusted_proxies", [])]

    @classmethod
    def load(cls, root, env):
        if env not in ENVS:
            raise ConfigError(tr("SEHA_ENV is not set (local, test or prod): start refused") if not env
                              else tr('SEHA_ENV="%s" is unknown (local, test or prod)') % env)
        try:
            base = toml.load(os.path.join(root, "config", "base.toml"))
            over_path = os.path.join(root, "config", "env", env + ".toml")
            over = toml.load(over_path) if os.path.isfile(over_path) else {}
        except toml.TomlError as e:
            raise ConfigError(str(e)) from None
        merged = _merge(base, over)
        errs, values = [], {}
        for section, table in merged.items():
            if section not in SHAPE:
                errs.append(tr("unknown key: %s") % section)
                continue
            if not isinstance(table, dict):
                errs.append(tr("%s: table expected") % section)
                continue
            for k, v in table.items():
                t = SHAPE[section].get(k)
                if t is None:
                    errs.append(tr("unknown key: %s.%s") % (section, k))
                    continue
                try:
                    values.setdefault(section, {})[k] = _convert(t, v)
                except ValueError as e:
                    errs.append("%s.%s: %s" % (section, k, e))
        if errs:
            raise ConfigError(tr("configuration: ") + "; ".join(errs))
        c = cls(env, values)
        c._validate()
        return c

    def get(self, section, key, default=None):
        v = self.v.get(section, {}).get(key)
        return default if v is None else v

    def _validate(self):
        e = []
        g = self.get
        if not _valid_ip(str(g("server", "host", ""))):
            e.append(tr("server.host: IP address expected"))
        port = g("server", "port", 0)
        if not 1 <= port <= 65535:
            e.append(tr("server.port %d out of range") % port)
        if g("server", "body_limit") is None:
            e.append(tr("server.body_limit is required"))
        if not 1 <= g("server", "json_max_depth", 0) <= 64:
            e.append(tr("server.json_max_depth: 1 to 64"))
        if not g("server", "read_timeout") or not g("server", "write_timeout"):
            e.append(tr("server.read_timeout and server.write_timeout are required"))
        for o in g("cors", "origins", []):
            err = check_origin(o, self.env)
            if err:
                e.append(tr("cors.origins: ") + err)
        for p in g("security", "trusted_proxies", []):
            if cidr(p) is None:
                e.append(tr('security.trusted_proxies "%s": CIDR expected') % p)
        if g("tokens", "format") != "paseto.v4.public":
            e.append(tr("tokens.format: only paseto.v4.public is supported"))
        if not 0 < g("tokens", "access_ttl", 0) <= 3600:
            e.append(tr("tokens.access_ttl: between 1 s and 1 h"))
        for k in ("issuer", "audience"):
            s = g("tokens", k, "")
            if not s or len(s.encode()) > 255:
                e.append(tr("tokens.%s is required (255 characters max)") % k)
        if not g("tokens", "key_dir", ""):
            e.append(tr("tokens.key_dir is required"))
        sl = g("tokens", "refresh_ttl_sliding", 0)
        if sl <= 0 or g("tokens", "refresh_ttl_absolute", 0) < sl:
            e.append(tr("tokens.refresh_ttl_sliding is required and <= refresh_ttl_absolute"))
        if g("password", "algorithm") != "argon2id":
            e.append(tr("password.algorithm: only argon2id is accepted"))
        if self.env != "test" and (g("password", "memory_kib", 0) < MIN_ARGON_MEMORY_KIB
                                   or g("password", "iterations", 0) < MIN_ARGON_ITERATIONS):
            e.append(tr("password: Argon2id below the minimum (m >= %d KiB, t >= %d) outside the test environment")
                     % (MIN_ARGON_MEMORY_KIB, MIN_ARGON_ITERATIONS))
        if not 1 <= g("password", "parallelism", 0) <= 255:
            e.append(tr("password.parallelism: 1 to 255"))
        mn, mx = g("password", "min_length", 0), g("password", "max_length", 0)
        if mn < 12 or mx > 128 or mn > mx:
            e.append(tr("password: lengths between 12 and 128"))
        if g("rate", "global") is None or g("rate", "auth") is None:
            e.append(tr("rate.global and rate.auth are required"))
        if g("database", "url") is not None and self.env == "prod":
            e.append(tr("database.url is forbidden in prod: use database.url_env"))
        if g("log", "level") not in ("debug", "info", "warn", "error"):
            e.append(tr("log.level is unknown"))
        if self.env == "prod":
            if g("server", "debug", False):
                e.append(tr("server.debug is forbidden in prod"))
            if not g("security", "hsts", False):
                e.append(tr("security.hsts is required in prod"))
            if g("log", "level") == "debug":
                e.append(tr("log.level=debug is forbidden in prod"))
        if e:
            raise ConfigError(tr("configuration (%s): %s") % (self.env, "; ".join(e)))
