"""Strict TOML reader for SEHA files.

Tables, arrays of tables, dotted keys, basic and literal strings (single and
multi-line), integers, floats, booleans, arrays and inline tables. Dates are
not accepted. Any other construct, or a key defined twice, is an error.
"""

import re


class TomlError(ValueError):
    pass


_KEY = re.compile(r"[A-Za-z0-9_-]+")
_NUM = re.compile(
    r"[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?(?![0-9A-Za-z:_.-])"
)
_WORD_TAIL = re.compile(r"[A-Za-z0-9_]")
_CTRL_COMMENT = re.compile(r"[\x00-\x08\x0B-\x1F\x7F]")
_LINE_CONT = re.compile(r"\\[ \t]*\n[ \t\n]*")
_SIMPLE = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}


def loads(src):
    if isinstance(src, bytes):
        try:
            src = src.decode("utf-8")
        except UnicodeDecodeError:
            raise TomlError("TOML: invalid UTF-8") from None
    p = _Parser(src)
    p.document()
    return p.root


def load(path):
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        raise TomlError("cannot read %s" % path) from None
    try:
        return loads(raw)
    except TomlError as e:
        raise TomlError("%s: %s" % (path, e)) from None


class _Parser:
    def __init__(self, src):
        self.s = src.replace("\r\n", "\n")
        self.i = 0
        self.n = len(self.s)
        self.root = {}
        self.defined = set()

    def fail(self, msg):
        line = self.s.count("\n", 0, self.i) + 1
        raise TomlError("TOML line %d: %s" % (line, msg))

    def peek(self, k=1):
        return self.s[self.i:self.i + k]

    def ws(self):
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def end_of_line(self):
        self.ws()
        if self.peek() == "#":
            self.comment()
        if self.i < self.n:
            if self.s[self.i] != "\n":
                self.fail("unexpected character %r" % self.s[self.i])
            self.i += 1

    def comment(self):
        end = self.s.find("\n", self.i)
        end = self.n if end < 0 else end
        if _CTRL_COMMENT.search(self.s, self.i, end):
            self.fail("control character in comment")
        self.i = end

    def blank(self):
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\n":
                self.i += 1
            elif c == "#":
                self.comment()
            else:
                return

    def document(self):
        table = self.root
        prefix = ""
        while True:
            self.blank()
            if self.i >= self.n:
                return
            if self.s[self.i] == "[":
                array = self.peek(2) == "[["
                self.i += 2 if array else 1
                self.ws()
                path = self.key_path()
                self.ws()
                close = "]]" if array else "]"
                if self.peek(len(close)) != close:
                    self.fail("unterminated table header")
                self.i += len(close)
                self.end_of_line()
                table = self.open_table(path, array)
                prefix = "\x00".join(path)
                if array:
                    prefix += "\x00#%d" % len(self.lookup(path))
                continue
            path = self.key_path()
            self.ws()
            if self.peek() != "=":
                self.fail('"=" expected')
            self.i += 1
            self.ws()
            value = self.value()
            self.assign(table, path, value, prefix)
            self.end_of_line()

    def lookup(self, path):
        t = self.root
        for k in path:
            t = t.get(k, {}) if isinstance(t, dict) else {}
        return t if isinstance(t, list) else []

    def open_table(self, path, array):
        t = self.root
        for k in path[:-1]:
            if k not in t:
                t[k] = {}
            v = t[k]
            if isinstance(v, list) and v and isinstance(v[-1], dict):
                t = v[-1]
            elif isinstance(v, dict):
                t = v
            else:
                self.fail("key %s is not a table" % k)
        k = path[-1]
        ident = "\x00".join(path)
        if array:
            if k in t and (not isinstance(t[k], list) or ("T" + ident) in self.defined):
                self.fail("%s is not an array of tables" % k)
            self.defined.add("A" + ident)
            t.setdefault(k, []).append({})
            return t[k][-1]
        if ("T" + ident) in self.defined or ("A" + ident) in self.defined or ("K" + ident) in self.defined:
            self.fail("table %s defined twice" % k)
        self.defined.add("T" + ident)
        if k not in t:
            t[k] = {}
        if not isinstance(t[k], dict):
            self.fail("key %s is not a table" % k)
        return t[k]

    def assign(self, table, path, value, prefix):
        t = table
        for n, k in enumerate(path):
            ident = "K" + prefix + "\x00" + "\x00".join(path[:n + 1])
            if n < len(path) - 1:
                if k in t and (not isinstance(t[k], dict) or (ident + ".") not in self.defined):
                    self.fail("key %s defined twice" % k)
                self.defined.add(ident + ".")
                t = t.setdefault(k, {})
                continue
            if k in t:
                self.fail("key %s defined twice" % k)
            t[k] = value

    def key_path(self):
        path = [self.key()]
        while True:
            self.ws()
            if self.peek() != ".":
                return path
            self.i += 1
            self.ws()
            path.append(self.key())

    def key(self):
        c = self.peek()
        if c == '"':
            return self.basic_string()
        if c == "'":
            return self.literal_string()
        m = _KEY.match(self.s, self.i)
        if not m:
            self.fail("key expected")
        self.i = m.end()
        return m.group(0)

    def value(self):
        if self.peek(3) == '"""':
            return self.multi_basic()
        if self.peek(3) == "'''":
            return self.multi_literal()
        c = self.peek()
        if c == '"':
            return self.basic_string()
        if c == "'":
            return self.literal_string()
        if c == "[":
            return self.array_value()
        if c == "{":
            return self.inline_table()
        for word, v in (("true", True), ("false", False)):
            if self.s.startswith(word, self.i) and not _WORD_TAIL.match(self.s, self.i + len(word)):
                self.i += len(word)
                return v
        m = _NUM.match(self.s, self.i)
        if m:
            self.i = m.end()
            num = m.group(0).replace("_", "")
            if re.search(r"[.eE]", num):
                return float(num)
            v = int(num)
            if not -(1 << 63) <= v < (1 << 63):
                self.fail("integer out of range")
            return v
        self.fail("value expected (dates and special numbers are not accepted)")

    def basic_string(self):
        self.i += 1
        out = []
        while True:
            if self.i >= self.n or self.s[self.i] == "\n":
                self.fail("unterminated string")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                out.append(self.escape())
                continue
            if (ord(c) < 0x20 and c != "\t") or c == "\x7f":
                self.fail("control character in string")
            out.append(c)
            self.i += 1

    def escape(self):
        c = self.s[self.i + 1:self.i + 2]
        self.i += 2
        if c in _SIMPLE:
            return _SIMPLE[c]
        size = 4 if c == "u" else 8 if c == "U" else 0
        if size == 0:
            self.fail("invalid escape")
        h = self.s[self.i:self.i + size]
        if len(h) != size or not re.fullmatch(r"[0-9A-Fa-f]+", h):
            self.fail("invalid unicode escape")
        self.i += size
        cp = int(h, 16)
        if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
            self.fail("invalid code point")
        return chr(cp)

    def literal_string(self):
        end = self.s.find("'", self.i + 1)
        nl = self.s.find("\n", self.i + 1)
        if end < 0 or (0 <= nl < end):
            self.fail("unterminated string")
        out = self.s[self.i + 1:end]
        self.i = end + 1
        return out

    def multi_basic(self):
        self.i += 3
        if self.peek() == "\n":
            self.i += 1
        out = []
        while True:
            if self.i >= self.n:
                self.fail("unterminated string")
            if self.peek(3) == '"""':
                self.i += 3
                while self.peek() == '"':
                    out.append('"')
                    self.i += 1
                return "".join(out)
            c = self.s[self.i]
            if c == "\\":
                m = _LINE_CONT.match(self.s, self.i)
                if m:
                    self.i = m.end()
                    continue
                out.append(self.escape())
                continue
            out.append(c)
            self.i += 1

    def multi_literal(self):
        start = self.i + 3
        if self.s[start:start + 1] == "\n":
            start += 1
        end = self.s.find("'''", start)
        if end < 0:
            self.fail("unterminated string")
        self.i = end + 3
        return self.s[start:end]

    def array_value(self):
        self.i += 1
        out = []
        while True:
            self.blank()
            if self.peek() == "]":
                self.i += 1
                return out
            out.append(self.value())
            self.blank()
            c = self.peek()
            if c == ",":
                self.i += 1
                continue
            if c != "]":
                self.fail('"," or "]" expected')

    def inline_table(self):
        self.i += 1
        out = {}
        self.ws()
        if self.peek() == "}":
            self.i += 1
            return out
        while True:
            self.ws()
            path = self.key_path()
            self.ws()
            if self.peek() != "=":
                self.fail('"=" expected')
            self.i += 1
            self.ws()
            t = out
            for k in path[:-1]:
                t = t.setdefault(k, {})
                if not isinstance(t, dict):
                    self.fail("key %s defined twice" % k)
            if path[-1] in t:
                self.fail("key %s defined twice" % path[-1])
            t[path[-1]] = self.value()
            self.ws()
            c = self.peek()
            self.i += 1
            if c == "}":
                return out
            if c != ",":
                self.fail('"," or "}" expected')
