"""JSON decoding with the rules of the Go core's strictjson: valid UTF-8,
bounded depth, no duplicate keys, no NaN or Infinity."""

import json

MAX_DEPTH = 64


class Rejected(ValueError):
    pass


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Rejected("duplicate key")
        out[k] = v
    return out


def _constant(name):
    raise Rejected("non-finite number")


def _depth(x, limit, d=1):
    if isinstance(x, (dict, list)):
        if d > limit:
            raise Rejected("too deep")
        for v in (x.values() if isinstance(x, dict) else x):
            _depth(v, limit, d + 1)


def decode(raw, max_depth=MAX_DEPTH):
    """Returns the decoded value; raises Rejected on any rule violation."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise Rejected("invalid UTF-8")
    # A cheap upper bound before the full parse: each level needs a bracket.
    if raw.count("[") + raw.count("{") > max_depth and _nesting(raw) > max_depth:
        raise Rejected("too deep")
    try:
        v = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except Rejected:
        raise
    except (ValueError, RecursionError):
        raise Rejected("invalid JSON")
    _depth(v, max_depth)
    return v


def _nesting(s):
    depth = top = 0
    in_str = esc = False
    for c in s:
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c in "[{":
            depth += 1
            top = max(top, depth)
        elif c in "]}":
            depth -= 1
    return top


def encode(v):
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
