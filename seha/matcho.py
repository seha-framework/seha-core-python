"""The SEHA view engine: .matcho files under app/views, rendered from data
the controller returns, with mandatory escaping. Same behaviour as the Go core."""

import decimal
import json
import math
import os
import re
import stat

from .i18n import errorf

MAX_FILE_SIZE = 256 << 10
MAX_DEPTH = 32

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SEG = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+")
VIEW_NAME = re.compile(r"[a-z0-9_-]+(/[a-z0-9_-]+)*")
_ZONE = re.compile(r"[a-z][a-z0-9_-]*")
_INT = re.compile(r"-?(0|[1-9][0-9]{0,15})")
_NAME_ATTR = re.compile(r'(layout|zone|name)="([^"]*)"', re.S)
_SCRIPT_END = re.compile(r"</script", re.I | re.A)
# The white space of Go's unicode.IsSpace.
_WS = " \t\n\v\f\r\x85\xa0            " \
      "    　"
_FIELDS = re.compile("[" + re.escape(_WS) + "]+")

URL_ATTRS = {"href", "src", "action", "formaction", "poster", "cite"}
CONTROLS = {"if", "elif", "else", "each", "empty", "use", "fill", "zone", "part", "/if", "/each", "/fill", "/zone"}
RESERVED = ("user", "form", "loop")

PAGE, LAYOUT, PART = 0, 1, 2


class MatchoError(ValueError):
    pass


class UnknownView(MatchoError):
    def __init__(self):
        super().__init__("unknown view")


def _trim(s):
    return s.strip(_WS)


def _letter(c):
    return ("a" <= c <= "z") or ("A" <= c <= "Z")


def _space(c):
    return c in " \t\n\f"


def _fold_equal(a, b):
    if len(a) != len(b):
        return False
    return all(x == y or x.lower() == y.lower() or x.upper() == y.upper() for x, y in zip(a, b))


def _err(fmt, *args):
    return MatchoError(errorf(fmt, *args))


# ── nodes ──────────────────────────────────────────────────────────────

class Text:
    __slots__ = ("s",)

    def __init__(self, s):
        self.s = s


class Value:
    __slots__ = ("path", "line")

    def __init__(self, path, line):
        self.path, self.line = path, line


class Piece:
    __slots__ = ("lit", "path")

    def __init__(self, lit="", path=None):
        self.lit, self.path = lit, path


class Attr:
    __slots__ = ("pieces", "url", "line")

    def __init__(self, pieces, url, line):
        self.pieces, self.url, self.line = pieces, url, line


class Tag:
    __slots__ = ("parts", "csrf")

    def __init__(self):
        self.parts, self.csrf = [], False


class Cond:
    __slots__ = ("neg", "path", "op", "lit", "line")

    def __init__(self):
        self.neg, self.path, self.op, self.lit, self.line = False, None, "", None, 0


class Branch:
    __slots__ = ("cond", "body")

    def __init__(self, cond):
        self.cond, self.body = cond, []


class If:
    __slots__ = ("branches", "els", "has_else")

    def __init__(self, cond):
        self.branches, self.els, self.has_else = [Branch(cond)], [], False


class Each:
    __slots__ = ("name", "path", "body", "empty", "has_empty", "line")

    def __init__(self, name, path, line):
        self.name, self.path, self.line = name, path, line
        self.body, self.empty, self.has_empty = [], [], False


class Zone:
    __slots__ = ("name", "default")

    def __init__(self, name):
        self.name, self.default = name, []


class Part:
    __slots__ = ("name", "line")

    def __init__(self, name, line):
        self.name, self.line = name, line


def is_fragment(name):
    """A per-resource part: the last segment of its name starts with "_"."""
    return "/" in name and name.rsplit("/", 1)[1].startswith("_")


def part_key(name):
    """The template a <part name="..."> refers to."""
    return name if is_fragment(name) else "parts/" + name


_FORM_OPEN = re.compile(r"<form\b[^>]*>")
_MODEL_ATTR = re.compile(r' model="([^"]*)"')
_FIELD = re.compile(r'<field name="([a-z][a-z0-9_]*)">')
_ENUM_SAFE = re.compile(r"[A-Za-z0-9 _.-]+")


def _attr_text(s):
    for a, b in (("&", "&amp;"), ('"', "&quot;"), ("<", "&lt;"), (">", "&gt;"), ("{", "\\{")):
        s = s.replace(a, b)
    return s


def _field_html(m, kind, name):
    f = next((x for x in m.fields if x.name == name), None)
    if f is None or f.readonly:
        raise _err("field %s is not an input of model %s", name, m.name)
    fid = m.name + "-" + name
    req = " required" if kind == "create" and f.required and f.default is None else ""
    b = '<label for="%s">%s</label> ' % (fid, name)
    if f.type == "text":
        b += '<textarea id="%s" name="%s"' % (fid, name)
        if f.max_length:
            b += ' maxlength="%d"' % f.max_length
        b += "%s>{ form.values.%s }</textarea>" % (req, name)
    elif f.type == "bool":
        inp = '<input id="%s" type="checkbox" name="%s" value="true"' % (fid, name)
        b += '<if form.values.%s == "true">%s checked><else>%s></if>' % (name, inp, inp)
    elif f.type == "enum":
        b += '<select id="%s" name="%s"%s><option value="">-</option>' % (fid, name, req)
        for v in f.values:
            if not _ENUM_SAFE.fullmatch(v):
                raise _err("field %s: value %q cannot be written by <field>; write the select by hand", name, v)
            b += ('<if form.values.%s == "%s"><option value="%s" selected>%s</option><else><option value="%s">%s</option></if>'
                  % (name, v, v, v, v, v))
        b += "</select>"
    else:
        typ = "password" if f.secret else ("number" if f.type == "int" else "text")
        b += '<input id="%s" type="%s" name="%s"' % (fid, typ, name)
        if f.length:
            b += ' maxlength="%d"' % f.length
        if f.min_length:
            b += ' minlength="%d"' % f.min_length
        if f.pattern:
            b += ' pattern="%s"' % _attr_text(f.pattern)
        if f.min is not None:
            b += ' min="%d"' % f.min
        if f.max is not None:
            b += ' max="%d"' % f.max
        b += req
        if not f.secret:
            b += ' value="{ form.values.%s }"' % name
        b += ">"
    return b + "<if form.errors.%s> <small>{ form.messages.%s }</small></if>" % (name, name)


def expand_fields(name, src, models):
    """Replaces the <field> tags of bound forms (<form model="m">) with ordinary
    matcho; returns the new source and the bound field names."""
    if "<field" not in src and not _MODEL_ATTR.search(src):
        return src, []
    models = models or {}

    def line(off):
        return src.count("\n", 0, off) + 1

    out, names, bound, kind, i = [], [], None, "", 0
    while i < len(src):
        nxt = src.find("<", i)
        if nxt < 0:
            out.append(src[i:])
            break
        out.append(src[i:nxt])
        i = nxt
        m = _FORM_OPEN.match(src, i) if src.startswith("<form", i) else None
        if m:
            tag = m.group(0)
            i += len(tag)
            a = _MODEL_ATTR.search(tag)
            if a:
                if bound is not None:
                    raise _err("%s.matcho:%d: bound forms cannot be nested", name, line(nxt))
                mname, _, k = a.group(1).partition(".")
                k = k or "create"
                bound = models.get(mname)
                if bound is None or k not in ("create", "update"):
                    raise _err("%s.matcho:%d: unknown model %q", name, line(nxt), a.group(1))
                kind = k
                tag = tag.replace(a.group(0), "", 1)
            out.append(tag)
        elif src.startswith("</form>", i):
            bound = None
            out.append("</form>")
            i += 7
        elif src.startswith("<field", i):
            f = _FIELD.match(src, i)
            if f is None:
                raise _err('%s.matcho:%d: <field name="..."> expected', name, line(i))
            if bound is None:
                raise _err('%s.matcho:%d: <field> outside a form with model="..."', name, line(i))
            try:
                out.append(_field_html(bound, kind, f.group(1)))
            except MatchoError as e:
                raise MatchoError("%s.matcho:%d: %s" % (name, line(i), e)) from None
            names.append(f.group(1))
            i = f.end()
        else:
            out.append("<")
            i += 1
    return "".join(out), names


class Template:
    def __init__(self, name):
        self.name = name
        self.kind = LAYOUT if name.startswith("layouts/") else PART if name.startswith("parts/") or is_fragment(name) else PAGE
        self.fields = []
        self.layout, self.use_line = "", 0
        self.body, self.fills, self.zones = [], {}, 0

    def file(self):
        return self.name + ".matcho"


# ── parsing ────────────────────────────────────────────────────────────

T_TEXT, T_LIT, T_VALUE, T_TAG, T_CTL = range(5)


class _Tok:
    __slots__ = ("kind", "start", "end", "s", "path", "tag", "ctl", "arg", "each", "cond")

    def __init__(self, kind, start, end, **kw):
        self.kind, self.start, self.end = kind, start, end
        self.s, self.path, self.tag, self.ctl, self.arg, self.each, self.cond = "", None, None, "", "", None, None
        for k, v in kw.items():
            setattr(self, k, v)


def parse_path(s):
    parts = s.split(".")
    if not _IDENT.fullmatch(parts[0]):
        return None
    for x in parts[1:]:
        if not _SEG.fullmatch(x):
            return None
    return parts


def _parse_literal(s):
    if s == "true":
        return True, True
    if s == "false":
        return False, True
    if s == "null":
        return None, True
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"' and '"' not in s[1:-1] and "\\" not in s[1:-1]:
        return s[1:-1], True
    if _INT.fullmatch(s):
        return int(s), True
    return None, False


def _parse_cond(s):
    c = Cond()
    if s.startswith("not "):
        c.neg = True
        s = _trim(s[4:])
    left = s
    for op in ("==", "!="):
        if op in s:
            l, r = s.split(op, 1)
            if c.neg:
                return None
            left = _trim(l)
            c.op = op
            lit, ok = _parse_literal(_trim(r))
            if not ok:
                return None
            c.lit = lit
            break
    c.path = parse_path(left)
    if c.path is None:
        return None
    return c


def _control_at(s, i):
    j = i + 1
    if j < len(s) and s[j] == "/":
        j += 1
    while j < len(s) and "a" <= s[j] <= "z":
        j += 1
    name = s[i + 1:j]
    return name in CONTROLS and j < len(s) and s[j] in " >" and not (name == "use" and not s.startswith(" layout=", j))


class _Parser:
    def __init__(self, t, src):
        self.t, self.src = t, src
        self.toks, self.dels, self.ctl_spans = [], [], []

    def line(self, off):
        return self.src.count("\n", 0, off) + 1

    def errf(self, off, fmt, *args):
        return _err("%s:%d: " + fmt, self.t.file(), self.line(off), *args)

    def scan(self):
        src, n = self.src, len(self.src)
        state = {"text": 0}

        def flush(end):
            if end > state["text"]:
                self.toks.append(_Tok(T_TEXT, state["text"], end))

        i = 0
        while i < n:
            c = src[i]
            if c == "\\" and i + 1 < n and src[i + 1] == "{":
                flush(i)
                self.toks.append(_Tok(T_LIT, i, i + 2, s="{"))
                i += 2
                state["text"] = i
            elif c == "{":
                j = src.find("}", i)
                nl = src.find("\n", i)
                if j < 0 or (0 <= nl < j):
                    raise self.errf(i, 'unexpected "{" (write \\{ for a literal brace)')
                inner = _trim(src[i + 1:j])
                path = parse_path(inner)
                if path is None:
                    raise self.errf(i, "invalid path %q", inner)
                flush(i)
                self.toks.append(_Tok(T_VALUE, i, j + 1, path=path))
                i = j + 1
                state["text"] = i
            elif c == "<" and src.startswith("<!--", i):
                end = src.find("-->", i + 4)
                if end < 0:
                    raise self.errf(i, "unterminated HTML comment")
                k = src.find("{", i, end)
                if k >= 0:
                    raise self.errf(k, '"{" is not allowed in an HTML comment')
                i = end + 3
            elif c == "<" and (src.startswith("<{", i) or src.startswith("</{", i)):
                raise self.errf(i, "a value is not allowed in a tag or attribute name")
            elif c == "<":
                after = self.control(i, flush)
                if after > 0:
                    i = after
                    state["text"] = i
                    continue
                if i + 1 < n and src[i + 1] in "!/":
                    end = src.find(">", i)
                    if end < 0:
                        raise self.errf(i, "unterminated tag")
                    k = src.find("{", i, end)
                    if k >= 0:
                        raise self.errf(k, "a value is not allowed in a tag or attribute name")
                    i = end + 1
                    continue
                if i + 1 < n and _letter(src[i + 1]):
                    end, tg = self.start_tag(i)
                    if tg is not None:
                        flush(i)
                        self.toks.append(_Tok(T_TAG, i, end, tag=tg))
                        state["text"] = end
                    i = end
                    continue
                i += 1
            else:
                i += 1
        flush(n)

    def control(self, i, flush):
        src, n = self.src, len(self.src)
        j = i + 1
        if j < n and src[j] == "/":
            j += 1
        while j < n and "a" <= src[j] <= "z":
            j += 1
        name = src[i + 1:j]
        if name not in CONTROLS or j >= n or src[j] not in " >":
            return 0
        if name == "use" and not src.startswith(" layout=", j):
            return 0
        k, quoted = j, False
        while k < n and (quoted or src[k] != ">"):
            if src[k] == '"':
                quoted = not quoted
            if src[k] == "\n":
                raise self.errf(i, "tags may not span lines")
            k += 1
        if k >= n:
            raise self.errf(i, "unterminated tag")
        inner = _trim(src[j:k])
        tok = _Tok(T_CTL, i, k + 1, ctl=name)

        def bad():
            return self.errf(i, "invalid <%s> tag", name)

        if name in ("if", "elif"):
            c = _parse_cond(inner)
            if c is None:
                raise self.errf(i, "invalid condition %q", inner)
            c.line = self.line(i)
            tok.cond = c
        elif name == "each":
            f = [x for x in _FIELDS.split(inner) if x]
            if len(f) != 3 or f[1] != "in" or not _IDENT.fullmatch(f[0]) or parse_path(f[2]) is None:
                raise bad()
            tok.each = (f[0], f[2])
        elif name in ("use", "fill", "part"):
            m = _NAME_ATTR.fullmatch(inner)
            want = {"use": "layout", "fill": "zone", "part": "name"}[name]
            if m is None or m.group(1) != want:
                raise bad()
            if (name == "fill" and not _ZONE.fullmatch(m.group(2))) or \
                    (name != "fill" and not VIEW_NAME.fullmatch(m.group(2))):
                raise bad()
            tok.arg = m.group(2)
        elif name == "zone":
            if inner != "":
                m = _NAME_ATTR.fullmatch(inner)
                if m is None or m.group(1) != "name" or not _ZONE.fullmatch(m.group(2)):
                    raise bad()
                tok.arg = m.group(2)
        elif inner != "":
            raise bad()
        flush(i)
        self.toks.append(tok)
        self.ctl_spans.append((i, k + 1))
        return k + 1

    def start_tag(self, i):
        """Reads an HTML start tag at i. Returns a tag only when it holds values
        or is a post form; otherwise the tag stays plain text."""
        src, n = self.src, len(self.src)
        j = i + 1
        while j < n and (_letter(src[j]) or "0" <= src[j] <= "9" or src[j] in "-:"):
            j += 1
        name = src[i + 1:j].lower()
        if j < n and src[j] == "{":
            raise self.errf(j, "a value is not allowed in a tag or attribute name")
        if name == "style":
            raise self.errf(i, "<style> is not allowed, use a file in public/")
        tg = Tag()
        dynamic, lit_start, self_closing = False, i, False
        while True:
            while j < n and _space(src[j]):
                j += 1
            if j >= n:
                raise self.errf(i, "unterminated tag")
            if src[j] == ">":
                j += 1
                break
            if src.startswith("/>", j):
                j += 2
                self_closing = True
                break
            a_start = j
            while j < n and not _space(src[j]) and src[j] not in "=>" and not src.startswith("/>", j):
                if src[j] == "{":
                    raise self.errf(j, "a value is not allowed in a tag or attribute name")
                if src[j] in "\"'<":
                    raise self.errf(j, "malformed tag")
                j += 1
            an = src[a_start:j].lower()
            if an == "":
                raise self.errf(j, "malformed tag")
            if an.startswith("on"):
                raise self.errf(a_start, "on* attributes are not allowed (%s)", an)
            while j < n and _space(src[j]):
                j += 1
            if j >= n or src[j] != "=":
                continue
            j += 1
            while j < n and _space(src[j]):
                j += 1
            if j >= n:
                raise self.errf(i, "unterminated tag")
            q = src[j]
            if q in "\"'":
                ve = src.find(q, j + 1)
                if ve < 0:
                    raise self.errf(i, "unterminated tag")
                vs = j + 1
                raw = src[vs:ve]
                j = ve + 1
                pieces = self.attr_pieces(vs, raw)
                if any(pc.path is not None for pc in pieces):
                    if an == "style":
                        raise self.errf(vs, "a value is not allowed in the style attribute")
                    if name == "form" and an in ("action", "method"):
                        raise self.errf(vs, "the form method and action must be written without values")
                    dynamic = True
                    tg.parts.append(src[lit_start:vs])
                    tg.parts.append(Attr(pieces, an in URL_ATTRS and pieces[0].path is not None, self.line(vs)))
                    lit_start = ve
                elif len(pieces) == 1 and pieces[0].lit != raw:
                    dynamic = True
                    tg.parts.append(src[lit_start:vs])
                    tg.parts.append(pieces[0].lit)
                    lit_start = ve
            else:
                vs = j
                while j < n and not _space(src[j]) and src[j] != ">":
                    j += 1
                raw = src[vs:j]
                if "{" in raw:
                    raise self.errf(vs, "a value is not allowed in an unquoted attribute")
            if name == "form" and an == "method" and _fold_equal(raw, "post"):
                tg.csrf = True
            if name == "form" and an == "action" and (
                    not raw.startswith("/") or raw.startswith("//") or raw.startswith("/\\")):
                raise self.errf(i, "form action must be a local path starting with /")
        if name == "script" and not self_closing:
            m = _SCRIPT_END.search(src, j)
            if m is None or _trim(src[j:m.start()]) != "":
                raise self.errf(i, "inline <script> is not allowed, use <script src>")
        if not dynamic and not tg.csrf:
            return j, None
        tg.parts.append(src[lit_start:j])
        return j, tg

    def attr_pieces(self, off, raw):
        for k in range(len(raw)):
            if raw[k] == "<" and _control_at(raw, k):
                raise self.errf(off + k, "matcho tags are not allowed inside an HTML tag")
        out, lit, k = [], [], 0
        while k < len(raw):
            if raw[k] == "\\" and k + 1 < len(raw) and raw[k + 1] == "{":
                lit.append("{")
                k += 2
                continue
            if raw[k] == "{":
                end = raw.find("}", k)
                if end < 0:
                    raise self.errf(off + k, 'unexpected "{" (write \\{ for a literal brace)')
                inner = _trim(raw[k + 1:end])
                path = parse_path(inner)
                if path is None:
                    raise self.errf(off + k, "invalid path %q", inner)
                if lit:
                    out.append(Piece(lit="".join(lit)))
                    lit = []
                out.append(Piece(path=path))
                k = end + 1
                continue
            lit.append(raw[k])
            k += 1
        if lit or not out:
            out.append(Piece(lit="".join(lit)))
        return out

    def line_rules(self):
        """Removes lines that hold only matcho tags, and the rest of the line around a <fill> block."""
        src, n = self.src, len(self.src)
        ls, span = 0, 0
        while ls <= n:
            le = src.find("\n", ls)
            if le < 0:
                le = n
            has, only, pos = False, True, ls
            while span < len(self.ctl_spans) and self.ctl_spans[span][0] < le:
                s = self.ctl_spans[span]
                if src[pos:s[0]].lstrip(" \t") != "":
                    only = False
                has = True
                pos = s[1]
                span += 1
            if src[pos:le].lstrip(" \t") != "":
                only = False
            if has and only:
                self.dels.append((ls, le + 1 if le < n else le))
            if le >= n:
                break
            ls = le + 1
        for tk in self.toks:
            if tk.kind != T_CTL or tk.ctl not in ("fill", "/fill"):
                continue
            if tk.ctl == "fill":
                b = src.rfind("\n", 0, tk.start) + 1
                if src[b:tk.start].strip(" \t") == "":
                    self.dels.append((b, tk.start))
                continue
            e = src.find("\n", tk.end)
            end = n if e < 0 else e + 1
            if src[tk.end:end].strip(" \t\n") == "":
                self.dels.append((tk.end, end))

    def text(self, start, end):
        out, pos = [], start
        while pos < end:
            nxt, skip = end, -1
            for d in self.dels:
                if d[0] <= pos < d[1]:
                    skip = d[1]
                    break
                if pos < d[0] < nxt:
                    nxt = d[0]
            if skip >= 0:
                pos = skip
                continue
            out.append(self.src[pos:nxt])
            pos = nxt
        return "".join(out)

    def build(self):
        t = self.t
        stack = [{"ctl": "", "list": t.body, "off": 0}]
        seen_content = False

        def push(f):
            if len(stack) > MAX_DEPTH:
                raise self.errf(f["off"], "nesting deeper than 32 levels")
            stack.append(f)

        for tk in self.toks:
            top = stack[-1]
            if tk.kind == T_TEXT:
                s = self.text(tk.start, tk.end)
                if _trim(s) != "":
                    seen_content = True
                if s != "":
                    top["list"].append(Text(s))
                continue
            if tk.kind == T_LIT:
                seen_content = True
                top["list"].append(Text(tk.s))
                continue
            if tk.kind == T_VALUE:
                seen_content = True
                top["list"].append(Value(tk.path, self.line(tk.start)))
                continue
            if tk.kind == T_TAG:
                seen_content = True
                top["list"].append(tk.tag)
                continue
            f = top
            ctl = tk.ctl

            def unexpected():
                return self.errf(tk.start, "<%s> without its opening tag", ctl[1:] if ctl.startswith("/") else ctl)

            if ctl == "use":
                if t.kind != PAGE:
                    raise self.errf(tk.start, "<use> is only allowed in a page")
                if seen_content or t.layout != "" or len(stack) > 1:
                    raise self.errf(tk.start, "<use> must be the first line of a page")
                t.layout = tk.arg
                t.use_line = self.line(tk.start)
            elif ctl == "if":
                node = If(tk.cond)
                top["list"].append(node)
                push({"ctl": "if", "if": node, "list": node.branches[0].body, "off": tk.start})
            elif ctl == "elif":
                if f["ctl"] != "if" or f["if"].has_else:
                    raise unexpected()
                b = Branch(tk.cond)
                f["if"].branches.append(b)
                f["list"] = b.body
            elif ctl == "else":
                if f["ctl"] != "if" or f["if"].has_else:
                    raise unexpected()
                f["if"].has_else = True
                f["list"] = f["if"].els
            elif ctl == "/if":
                if f["ctl"] != "if":
                    raise unexpected()
                stack.pop()
            elif ctl == "each":
                e = Each(tk.each[0], parse_path(tk.each[1]), self.line(tk.start))
                top["list"].append(e)
                push({"ctl": "each", "each": e, "list": e.body, "off": tk.start})
            elif ctl == "empty":
                if f["ctl"] != "each" or f["each"].has_empty:
                    raise unexpected()
                f["each"].has_empty = True
                f["list"] = f["each"].empty
            elif ctl == "/each":
                if f["ctl"] != "each":
                    raise unexpected()
                stack.pop()
            elif ctl == "fill":
                if t.kind != PAGE or len(stack) > 1:
                    raise self.errf(tk.start, "<fill> is only allowed at the top level of a page with a layout")
                if tk.arg in t.fills:
                    raise self.errf(tk.start, "zone %q filled twice", tk.arg)
                body = []
                t.fills[tk.arg] = body
                push({"ctl": "fill", "fill": tk.arg, "list": body, "off": tk.start})
            elif ctl == "/fill":
                if f["ctl"] != "fill":
                    raise unexpected()
                t.fills[f["fill"]] = f["list"]
                stack.pop()
            elif ctl == "zone":
                if t.kind != LAYOUT:
                    raise self.errf(tk.start, "<zone> is only allowed in a layout")
                z = Zone(tk.arg)
                top["list"].append(z)
                if tk.arg == "":
                    t.zones += 1
                    continue
                push({"ctl": "zone", "list": z.default, "off": tk.start})
            elif ctl == "/zone":
                if f["ctl"] != "zone":
                    raise unexpected()
                stack.pop()
            elif ctl == "part":
                seen_content = True
                top["list"].append(Part(tk.arg, self.line(tk.start)))
        if len(stack) > 1:
            f = stack[-1]
            raise self.errf(f["off"], "<%s> is not closed", f["ctl"])
        if t.fills and t.layout == "":
            raise _err("%s: <fill> needs <use layout> at the top of the page", t.file())
        if t.kind == LAYOUT and t.zones != 1:
            raise _err("%s: a layout needs exactly one <zone>", t.file())


def _parse(name, src):
    t = Template(name)
    p = _Parser(t, src)
    p.scan()
    p.line_rules()
    p.build()
    return t


def _walk(nodes, fn):
    for n in nodes:
        fn(n)
        if isinstance(n, If):
            for b in n.branches:
                _walk(b.body, fn)
            _walk(n.els, fn)
        elif isinstance(n, Each):
            _walk(n.body, fn)
            _walk(n.empty, fn)
        elif isinstance(n, Zone):
            _walk(n.default, fn)


# ── values ─────────────────────────────────────────────────────────────

def format_float(f):
    """A number as JavaScript and Go's encoding/json write it."""
    if math.isnan(f) or math.isinf(f):
        return ""
    if f == 0:
        return "-0" if math.copysign(1, f) < 0 else "0"
    d = decimal.Decimal(repr(f)).normalize()
    a = abs(f)
    if a < 1e-6 or a >= 1e21:
        sign, digits, exp = d.as_tuple()
        mant = str(digits[0]) + ("." + "".join(map(str, digits[1:])) if len(digits) > 1 else "")
        e = exp + len(digits) - 1
        return ("-" if sign else "") + mant + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return format(d, "f")


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def scalar_text(v):
    """(text, True) for a scalar, ("", False) for an object or an array."""
    if v is None:
        return "", True
    if isinstance(v, str):
        return v, True
    if isinstance(v, bool):
        return ("true" if v else "false"), True
    if isinstance(v, int):
        if -(1 << 63) <= v < (1 << 63):
            return str(v), True
        try:
            v = float(v)
        except OverflowError:
            return "", False
    if isinstance(v, float):
        if not math.isfinite(v):
            return "", False
        return format_float(v), True
    return "", False


def _to_float(v):
    if not _is_num(v):
        return None
    try:
        f = float(v)
    except OverflowError:
        return None
    return f if math.isfinite(f) else None


def _truthy(v, found):
    if not found or v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, (str, list, dict)):
        return len(v) > 0
    f = _to_float(v)
    if f is not None:
        return f != 0
    return True


def escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") \
        .replace('"', "&quot;").replace("'", "&#39;")


def _safe_url(u):
    if u.startswith("/"):
        return not u.startswith("//") and not u.startswith("/\\")
    low = u.lower()
    return low.startswith("http:") or low.startswith("https:") or low.startswith("mailto:")


_MISSING = object()


class _Env:
    def __init__(self, root):
        self.root, self.locals = root, []

    def lookup(self, path):
        cur = _MISSING
        for name, v in reversed(self.locals):
            if name == path[0]:
                cur = v
                break
        if cur is _MISSING:
            cur = self.root.get(path[0], _MISSING)
        if cur is _MISSING:
            return None, False
        for seg in path[1:]:
            if isinstance(cur, dict):
                cur = cur.get(seg, _MISSING)
            elif isinstance(cur, list):
                i = int(seg) if seg.isdigit() and seg.isascii() else -1
                cur = cur[i] if 0 <= i < len(cur) else _MISSING
            else:
                cur = _MISSING
            if cur is _MISSING:
                return None, False
        return cur, True


class _Renderer:
    def __init__(self, views, data, csrf):
        self.set, self.csrf, self.env = views, csrf, _Env(data)
        self.main, self.fills = "", {}

    def scalar(self, t, path, line):
        v, ok = self.env.lookup(path)
        if not ok:
            return ""
        s, ok = scalar_text(v)
        if not ok:
            raise _err("%s:%d: { %s } is an object or an array", t.file(), line, ".".join(path))
        return s

    def test(self, c):
        v, found = self.env.lookup(c.path)
        if c.op == "":
            return _truthy(v, found) != c.neg
        lit = c.lit
        if lit is None:
            eq = not found or v is None
        elif isinstance(lit, bool):
            eq = found and isinstance(v, bool) and v == lit
        elif isinstance(lit, str):
            eq = found and isinstance(v, str) and v == lit
        else:
            f = _to_float(v) if found else None
            eq = f is not None and f == float(lit)
        return eq == (c.op == "==")

    def nodes(self, t, nodes, w):
        for n in nodes:
            if isinstance(n, Text):
                w.append(n.s)
            elif isinstance(n, Value):
                w.append(escape(self.scalar(t, n.path, n.line)))
            elif isinstance(n, Tag):
                for p in n.parts:
                    if isinstance(p, str):
                        w.append(p)
                        continue
                    b = []
                    for pc in p.pieces:
                        b.append(pc.lit if pc.path is None else self.scalar(t, pc.path, p.line))
                    v = "".join(b)
                    if p.url and not _safe_url(v):
                        v = "about:invalid"
                    w.append(escape(v))
                if n.csrf:
                    w.append('<input type="hidden" name="_csrf" value="' + escape(self.csrf) + '">')
            elif isinstance(n, If):
                for b in n.branches:
                    if self.test(b.cond):
                        self.nodes(t, b.body, w)
                        break
                else:
                    self.nodes(t, n.els, w)
            elif isinstance(n, Each):
                v, found = self.env.lookup(n.path)
                items = []
                if found and v is not None:
                    if not isinstance(v, list):
                        raise _err("%s:%d: <each> on %s, which is not an array", t.file(), n.line, ".".join(n.path))
                    items = v
                if not items:
                    self.nodes(t, n.empty, w)
                    continue
                last = len(items) - 1
                for i, it in enumerate(items):
                    loop = {"number": i + 1, "first": i == 0, "last": i == last}
                    self.env.locals.append(("loop", loop))
                    self.env.locals.append((n.name, it))
                    try:
                        self.nodes(t, n.body, w)
                    finally:
                        del self.env.locals[-2:]
            elif isinstance(n, Zone):
                if n.name == "":
                    w.append(self.main)
                elif n.name in self.fills:
                    w.append(self.fills[n.name])
                else:
                    self.nodes(t, n.default, w)
            elif isinstance(n, Part):
                p = self.set.t[part_key(n.name)]
                self.nodes(p, p.body, w)


# ── checks against the schemas ─────────────────────────────────────────

class _S:
    """A schema built by the checker: the attributes it reads from schema.Schema."""

    def __init__(self, types, properties=None, items=None):
        self.types, self.properties, self.items = types, properties or {}, items


def _object(props):
    return _S(["object"], props)


def _scalar_schema(t):
    return _S([t])


def _raw(s):
    try:
        return json.dumps(getattr(s, "raw", None), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return repr(getattr(s, "raw", None))


def _int_seg(seg):
    return seg.isascii() and seg.isdigit() and int(seg) < (1 << 63)


class _Checker:
    def __init__(self, views, root):
        self.set, self.scopes = views, [root]

    def resolve(self, t, path, line):
        cur = None
        for sc in reversed(self.scopes):
            cur = sc.get(path[0])
            if cur is not None:
                break
        if cur is None:
            raise _err("%s:%d: unknown name %q", t.file(), line, path[0])
        for i, seg in enumerate(path[1:]):
            at = ".".join(path[:i + 1])
            if _int_seg(seg) and "array" in cur.types:
                cur = cur.items
                continue
            nxt = cur.properties.get(seg) if cur.properties else None
            if "object" not in cur.types or nxt is None:
                raise _err("%s:%d: %q has no field %q", t.file(), line, at, seg)
            cur = nxt
        return cur

    def scalar(self, t, path, line):
        s = self.resolve(t, path, line)
        if "object" in s.types or "array" in s.types:
            raise _err("%s:%d: { %s } is an object or an array", t.file(), line, ".".join(path))

    def nodes(self, t, nodes):
        for n in nodes:
            if isinstance(n, Value):
                self.scalar(t, n.path, n.line)
            elif isinstance(n, Tag):
                for p in n.parts:
                    if isinstance(p, Attr):
                        for pc in p.pieces:
                            if pc.path is not None:
                                self.scalar(t, pc.path, p.line)
            elif isinstance(n, If):
                for b in n.branches:
                    self.resolve(t, b.cond.path, b.cond.line)
                    self.nodes(t, b.body)
                self.nodes(t, n.els)
            elif isinstance(n, Each):
                s = self.resolve(t, n.path, n.line)
                if "array" not in s.types or s.items is None:
                    raise _err("%s:%d: <each> on %s, which is not an array", t.file(), n.line, ".".join(n.path))
                for sc in self.scopes:
                    if sc.get(n.name) is not None:
                        raise _err("%s:%d: loop name %q hides a visible name", t.file(), n.line, n.name)
                if n.name == "loop":
                    raise _err("%s:%d: loop name %q hides a visible name", t.file(), n.line, n.name)
                self.scopes.append({
                    n.name: s.items,
                    "loop": _object({"number": _scalar_schema("integer"), "first": _scalar_schema("boolean"),
                                     "last": _scalar_schema("boolean")}),
                })
                try:
                    self.nodes(t, n.body)
                finally:
                    self.scopes.pop()
                self.nodes(t, n.empty)
            elif isinstance(n, Zone):
                self.nodes(t, n.default)
            elif isinstance(n, Part):
                p = self.set.t[part_key(n.name)]
                self.nodes(p, p.body)


class Use:
    """One route that renders a view: GET pages give their output schema, form pages their input schema."""

    def __init__(self, output=None, input=None):
        self.output, self.input = output, input


# ── the set ────────────────────────────────────────────────────────────

class Views:
    """The compiled views of a project."""

    def __init__(self):
        self.t = {}

    @classmethod
    def load(cls, directory, models=None):
        """Compiles every .matcho file under directory (app/views), with the
        models that bound forms (<form model="...">) refer to."""
        files = {}

        def visit(path, rel):
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                raise _err("%s: symbolic links are not allowed", rel)
            if stat.S_ISDIR(st.st_mode):
                for name in sorted(os.listdir(path)):
                    visit(os.path.join(path, name), name if rel == "." else rel + "/" + name)
                return
            if not rel.endswith(".matcho"):
                return
            if st.st_size > MAX_FILE_SIZE:
                raise _err("%s: file larger than 256 KiB", rel)
            with open(path, "rb") as f:
                files[rel[:-len(".matcho")]] = f.read()

        visit(directory, ".")
        return cls.compile(files, models)

    @classmethod
    def compile(cls, files, models=None):
        """Builds a set from view sources (str or bytes) keyed by name, without .matcho."""
        s = cls()
        for name in sorted(files):
            src = files[name]
            if not VIEW_NAME.fullmatch(name):
                raise _err("%s: invalid view name", name + ".matcho")
            try:
                if isinstance(src, (bytes, bytearray)):
                    src = bytes(src).decode("utf-8")
                else:
                    src.encode("utf-8")
                ok = not src.startswith("﻿")
            except UnicodeError:
                ok = False
            if not ok:
                raise _err("%s: not valid UTF-8 or starts with a BOM", name + ".matcho")
            src = src.replace("\r\n", "\n").replace("\r", "\n")
            src, fields = expand_fields(name, src, models)
            s.t[name] = _parse(name, src)
            s.t[name].fields = fields
        for name in sorted(s.t):
            t = s.t[name]
            if t.layout != "" and "layouts/" + t.layout not in s.t:
                raise _err("%s:%d: unknown layout %q", t.file(), t.use_line, t.layout)
            s._part_refs(t, t.body)
            for f in sorted(t.fills):
                s._part_refs(t, t.fills[f])
        for name in sorted(s.t):
            if name.startswith("parts/") or is_fragment(name):
                s._cycle(name, set())
        return s

    def _part_refs(self, t, nodes):
        def fn(n):
            if isinstance(n, Part) and part_key(n.name) not in self.t:
                raise _err("%s:%d: unknown part %q", t.file(), n.line, n.name)

        _walk(nodes, fn)

    def _cycle(self, name, seen):
        if name in seen:
            raise _err("%s: part includes itself", name + ".matcho")
        seen.add(name)
        try:
            _walk(self.t[name].body, lambda n: self._cycle(part_key(n.name), seen) if isinstance(n, Part) else None)
        finally:
            seen.discard(name)

    def has(self, view):
        t = self.t.get(view)
        return t is not None and t.kind == PAGE

    def render(self, view, data, csrf=""):
        """The HTML of a page as bytes. data holds the top-level names; csrf is
        the token written into each post form."""
        t = self.t.get(view)
        if t is None or t.kind != PAGE:
            raise UnknownView()
        r = _Renderer(self, data, csrf)
        out = []
        if t.layout == "":
            r.nodes(t, t.body, out)
            return "".join(out).encode("utf-8")
        main = []
        r.nodes(t, t.body, main)
        fills = {}
        for name in sorted(t.fills):
            b = []
            r.nodes(t, t.fills[name], b)
            fills[name] = "".join(b)
        r.main, r.fills = "".join(main), fills
        lay = self.t["layouts/" + t.layout]
        r.nodes(lay, lay.body, out)
        return "".join(out).encode("utf-8")

    def forms(self, view):
        """Whether a page, its layout or its parts hold a post form, which needs a CSRF token."""
        t = self.t.get(view)
        if t is None:
            return False
        found = []

        def visit(nodes):
            def fn(n):
                if isinstance(n, Tag) and n.csrf:
                    found.append(True)
                elif isinstance(n, Part):
                    visit(self.t[part_key(n.name)].body)

            _walk(nodes, fn)

        visit(t.body)
        for f in t.fills.values():
            visit(f)
        if t.layout != "":
            visit(self.t["layouts/" + t.layout].body)
        return bool(found)

    def check(self, view, uses):
        """Checks the names of a view against the schemas of the routes that use it:
        unknown fields, objects written as text and loops over non-arrays are refused."""
        t = self.t.get(view)
        if t is None or t.kind != PAGE:
            raise _err("unknown view %q", view)
        root, raw, inputs, has_input = {}, {}, {}, False
        for u in uses:
            if u.input is not None:
                has_input = True
                for k in u.input.properties:
                    inputs[k] = _scalar_schema("string")
            if u.output is None:
                continue
            for k in sorted(u.output.properties):
                p = u.output.properties[k]
                if k in RESERVED:
                    raise _err("view %s: the output field %q hides a reserved name", view, k)
                b = _raw(p)
                if k in raw and raw[k] != b:
                    raise _err("view %s: field %q has different schemas in the routes that use it", view, k)
                raw[k] = b
                root[k] = p
        root["user"] = _S(["object", "null"], {"id": _scalar_schema("string"),
                                               "scopes": _S(["array"], items=_scalar_schema("string"))})
        bound = list(t.fields)
        if t.layout:
            bound += self.t["layouts/" + t.layout].fields
        for n in sorted(self.t):
            if self.t[n].kind == PART:
                bound += self.t[n].fields
        for f in bound:
            inputs.setdefault(f, _scalar_schema("string"))
        if has_input or bound:
            root["form"] = _object({"values": _object(inputs), "errors": _object(inputs),
                                    "messages": _object(inputs)})
        c = _Checker(self, root)
        c.nodes(t, t.body)
        for name in sorted(t.fills):
            c.nodes(t, t.fills[name])
        if t.layout != "":
            lay = self.t["layouts/" + t.layout]
            c.nodes(lay, lay.body)
