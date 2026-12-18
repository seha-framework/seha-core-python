"""One JSON object per line on stderr. Keys that look sensitive are masked
before writing, at any depth."""

import datetime
import json
import re
import sys

_SENSITIVE = re.compile(r"pass|secret|token|key|auth|cookie|session|card|iban|ssn", re.I)
_LEVELS = {"debug": 0, "info": 1, "warn": 2, "error": 3}


def mask(v):
    if isinstance(v, dict):
        return {k: ("[secret]" if isinstance(k, str) and _SENSITIVE.search(k) else mask(x)) for k, x in v.items()}
    if isinstance(v, list):
        return [mask(x) for x in v]
    return v


class Logger:
    def __init__(self, level="info", out=None, channel="app"):
        if level not in _LEVELS:
            raise ValueError("unknown level %s" % level)
        self._min, self._out, self._channel = level, out or sys.stderr, channel

    def security(self):
        return Logger(self._min, self._out, "security")

    def log(self, level, msg, **fields):
        if _LEVELS.get(level, -1) < _LEVELS[self._min]:
            return
        line = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(), "level": level.upper(),
                "channel": self._channel, "msg": msg}
        line.update(mask(fields))
        self._out.write(json.dumps(line, ensure_ascii=False, default=str) + "\n")
        self._out.flush()

    def info(self, msg, **f):
        self.log("info", msg, **f)

    def warn(self, msg, **f):
        self.log("warn", msg, **f)

    def error(self, msg, **f):
        self.log("error", msg, **f)
