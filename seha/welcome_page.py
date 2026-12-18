"""Local welcome page, built from the template shared by every core (welcome/)."""

import base64
import hashlib
import json
import os
import re

_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "welcome")


def _read(name):
    with open(os.path.join(_DIR, name), encoding="utf-8") as f:
        return f.read()


PAGE, CSS, JS = _read("page.html"), _read("welcome.css"), _read("welcome.js")
TEXTS = json.loads(_read("texts.json"))


def _h(s):
    return base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode()


CSP = ("default-src 'none'; style-src 'sha256-" + _h(CSS) + "'; script-src 'sha256-" + _h(JS) +
       "'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

_TAG = re.compile(r"\{\{([#^/!]?)(\w+)\}\}")


def _escape(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&#34;").replace("'", "&#39;"))


def render(tpl, ctx):
    """{{name}} escaped, {{!name}} raw, {{#name}}...{{/name}} when true or once
    per list item, {{^name}}...{{/name}} when false."""
    out, i = [], 0
    while True:
        m = _TAG.search(tpl, i)
        if not m:
            out.append(tpl[i:])
            return "".join(out)
        out.append(tpl[i:m.start()])
        kind, name = m.group(1), m.group(2)
        if kind in ("#", "^"):
            close = "{{/" + name + "}}"
            end = tpl.find(close, m.end())
            if end < 0:
                raise ValueError("welcome: section %s not closed" % name)
            inner, v = tpl[m.end():end], ctx.get(name)
            if kind == "^":
                if not v:
                    out.append(render(inner, ctx))
            elif isinstance(v, list):
                for item in v:
                    out.append(render(inner, {**ctx, **item}))
            elif v:
                out.append(render(inner, ctx))
            i = end + len(close)
            continue
        if kind == "/":
            raise ValueError("welcome: unbalanced " + name)
        if name not in ctx:
            raise ValueError("welcome: unknown value " + name)
        v = ctx[name]
        s = ("true" if v else "false") if isinstance(v, bool) else str(v)
        out.append(s if kind == "!" else _escape(s))
        i = m.end()


def pick_lang(header):
    """"fr" when French ranks before English in Accept-Language."""
    for part in header.split(","):
        tag = part.split(";", 1)[0].strip().lower()
        if tag.startswith("fr"):
            return "fr"
        if tag.startswith("en"):
            return "en"
    return "en"


def page(accept_language, project, addr, core, core_id, min_length, login, signup, routes):
    ctx = dict(TEXTS[pick_lang(accept_language)])
    ctx.update(css=CSS, js=JS, project=project, env="local", addr=addr, routes=routes,
               routes_count=len(routes), public_count=sum(1 for r in routes if r["access"] == "public"),
               core=core, core_id=core_id, min_length=min_length, login=login, signup=signup)
    return render(PAGE, ctx)
