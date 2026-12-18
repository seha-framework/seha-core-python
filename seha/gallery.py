"""lode cut gallery <model>: the administration pages of a model."""

import os

from . import toml
from .contract import Contract, ContractError
from .cut import ACTIONS, CutError, _Journal, controller, schema_file
from .i18n import gofmt, t

LAYOUT = "<!doctype html>\n<html>\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title><zone name=\"title\">gallery</zone> · gallery</title>\n  <link rel=\"stylesheet\" href=\"/assets/gallery.css\">\n</head>\n<body>\n  <header><a href=\"/\" class=\"brand\">gallery</a><span><if user>{ user.id }</if></span></header>\n  <main>\n    <zone>\n  </main>\n</body>\n</html>\n"

CSS = ":root{--bg:#0F1115;--sf:#161920;--rs:#1D2129;--ln:#2A2F38;--ink:#E6E8EB;--mute:#9AA1AC;--ok:#10B981;--info:#2563EB;--fault:#DC2626;color-scheme:dark}\n@media (prefers-color-scheme:light){:root{--bg:#F8F9FA;--sf:#FFFFFF;--rs:#F1F3F5;--ln:#D9DDE3;--ink:#111318;--mute:#4B5260;color-scheme:light}}\n*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 Inter,system-ui,sans-serif}\na{color:var(--info);text-decoration:none}a:hover{text-decoration:underline}:focus-visible{outline:2px solid var(--info);outline-offset:2px}\nheader{display:flex;justify-content:space-between;padding:12px 24px;border-bottom:1px solid var(--ln);background:var(--sf)}\n.brand{color:var(--ink);font-weight:600}header span{color:var(--mute);font-family:ui-monospace,monospace;font-size:13px}\nmain{max-width:1100px;margin:0 auto;padding:24px}h1{font-size:20px;font-weight:600;margin:8px 0 16px}h2{font-size:16px;font-weight:600;margin:24px 0 8px}\n.crumbs{font-size:13px}.mono{font-family:ui-monospace,monospace;font-size:13px}.mute{color:var(--mute)}\ntable{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums;border:1px solid var(--ln)}\nth,td{border-bottom:1px solid var(--ln);padding:6px 12px;text-align:left;vertical-align:top}th{font-weight:500;color:var(--mute);background:var(--sf)}\ntbody tr:hover{background:var(--rs)}\ndl{display:grid;grid-template-columns:180px 1fr;gap:6px 16px;border:1px solid var(--ln);padding:12px 16px;background:var(--sf)}dt{color:var(--mute)}dd{margin:0}\n.grid label{display:grid;grid-template-columns:180px 1fr;gap:16px;align-items:center}\ninput,textarea,select,button{font:inherit;color:var(--ink);background:var(--rs);border:1px solid var(--ln);border-radius:3px;padding:4px 8px}\ninput,textarea,select{width:100%}button{cursor:pointer}.primary{background:var(--ok);border-color:var(--ok);color:#fff}\ndetails{margin:16px 0;border:1px solid var(--ln);padding:8px 12px;background:var(--sf)}summary{cursor:pointer;color:var(--info)}\n.danger summary,.danger button{color:var(--fault)}.danger button{border-color:var(--fault);background:none}\n.error{border-left:2px solid var(--fault);padding:6px 12px;background:var(--sf)}\n"

SIGN_IN_VIEW = "<use layout=\"gallery\">\n<fill zone=\"title\">sign in</fill>\n<h1>gallery</h1>\n<form method=\"post\" class=\"grid\">\n  <p><label>email <input type=\"email\" name=\"email\" value=\"{ form.values.email }\" required></label></p>\n  <p><label>password <input type=\"password\" name=\"password\" required></label></p>\n  <if form.errors.password><p class=\"error\">{ form.messages.password }</p></if>\n  <p><button class=\"primary\">OK</button></p>\n</form>\n"

SIGN_IN_SCHEMA = "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"$id\": \"gallery.sign_in_send.in\",\n  \"type\": \"object\",\n  \"additionalProperties\": false,\n  \"required\": [\"email\", \"password\"],\n  \"properties\": {\n    \"email\": { \"type\": \"string\", \"minLength\": 3, \"maxLength\": 254 },\n    \"password\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 1024 }\n  }\n}\n"

ROUTES = """
[[route]]
id            = "gallery.sign_in"
method        = "GET"
path          = "/gallery/sign-in"
access        = "public"
public_reason = "Sign-in page of the administration panel."
output        = "schemas/gallery.sign_in.out.json"
view          = "gallery/sign_in"

[[route]]
id            = "gallery.sign_in_send"
method        = "POST"
path          = "/gallery/sign-in"
access        = "public"
public_reason = "Sign-in page of the administration panel."
input         = "schemas/gallery.sign_in_send.in.json"
output        = "schemas/gallery.sign_in_send.out.json"
rate          = "10/min/ip"
view          = "gallery/sign_in"
redirect      = "/gallery"

[[route]]
id            = "gallery.home"
method        = "GET"
path          = "/gallery"
access        = "session"
output        = "schemas/gallery.home.out.json"
view          = "gallery/home"

[[route]]
id            = "gallery.sign_out"
method        = "POST"
path          = "/gallery/sign-out"
access        = "session"
input         = "schemas/gallery.sign_out.in.json"
output        = "schemas/gallery.sign_out.out.json"
view          = "gallery/home"
redirect      = "/gallery/sign-in"
"""

HANDLERS = {
    "gallery.sign_in": '''"""A page of the administration panel: the view needs no data."""

OP = "gallery.sign_in"
INPUT = None


def handle(r):
    return {}
''',
    "gallery.sign_in_send": '''"""Opens a page session for the administration panel."""

OP = "gallery.sign_in_send"
INPUT = "schemas/gallery.sign_in_send.in.json"


def handle(r):
    r.sign_in(r.input["email"], r.input["password"])
    return {}
''',
    "gallery.home": '''"""A page of the administration panel: the view needs no data."""

OP = "gallery.home"
INPUT = None


def handle(r):
    return {}
''',
    "gallery.sign_out": '''"""Closes the page session."""

OP = "gallery.sign_out"
INPUT = "schemas/gallery.sign_out.in.json"


def handle(r):
    r.sign_out()
    return {}
''',
}

_EMPTY, _ROW, _FORM = 0, 1, 2


def gallery(root, model):
    """Adds the gallery of a model: a page resource under /gallery/<model>s,
    reserved to the gallery_<model>:read and :write scopes."""
    ui = toml.load(os.path.join(root, "seha.toml")).get("ui", {})
    if not isinstance(ui, dict) or ui.get("kind") != "matcho":
        raise CutError(t('the gallery needs matcho views (ui = "matcho" in seha.toml)'))
    try:
        c = Contract.load(root)
    except ContractError as e:
        raise CutError(gofmt(t("contract must load before cutting: %w"), e)) from None
    m = c.models.get(model)
    if m is None:
        raise CutError(gofmt(t("unknown model %q (lode cut model %s ...)"), model, model))
    if m.unit:
        raise CutError(gofmt(t("model %s is served by unit %s: not supported by the gallery yet"), model, m.unit))
    actions = ["index", "show", "delete"] if _write_needs_code(m) else list(ACTIONS)
    read, write = ["gallery_%s:read" % model], ["gallery_%s:write" % model]
    scopes = {"index": read, "show": read, "create": write, "update": write, "delete": write}
    j = _Journal(root)
    try:
        files = controller(root, "gallery_%ss" % model, model, page=True,
                           path="/gallery/%ss" % model.replace("_", "-"), access="session", actions=actions,
                           scopes=scopes, view=_view, journal=j)
        files += _access(j, root)
        for rel, body in (("app/views/layouts/gallery.matcho", LAYOUT), ("public/gallery.css", CSS)):
            if not os.path.exists(os.path.join(root, rel)):
                j.create(rel, body)
                files.append(rel)
        return files
    except BaseException:
        j.undo()
        raise


def _access(j, root):
    files = []
    if "gallery.sign_in" not in Contract.load(root).routes:
        with open(os.path.join(root, "contract", "routes.toml"), encoding="utf-8", newline="") as f:
            old = f.read()
        if not old.endswith("\n"):
            old += "\n"
        j.rewrite("contract/routes.toml", old + ROUTES)
        for sid in ("gallery.sign_in.out", "gallery.sign_in_send.out", "gallery.home.out", "gallery.sign_out.in",
                    "gallery.sign_out.out"):
            rel = "contract/schemas/%s.json" % sid
            j.create(rel, schema_file(sid))
            files.append(rel)
        j.create("contract/schemas/gallery.sign_in_send.in.json", SIGN_IN_SCHEMA)
        j.create("app/views/gallery/sign_in.matcho", SIGN_IN_VIEW)
        files.append("app/views/gallery/sign_in.matcho")
        for rid, body in HANDLERS.items():
            rel = "app/handlers/%s.py" % rid.replace(".", "_")
            j.create(rel, body)
            files.append(rel)
    c = Contract.load(root)
    b = '<use layout="gallery">\n<fill zone="title">gallery</fill>\n<h1>gallery</h1>\n<ul class="models">\n'
    for rs in c.resources:
        if rs["name"].startswith("gallery_"):
            b += '  <li><a href="/gallery/%ss">%s</a></li>\n' % (rs["model"].replace("_", "-"), rs["model"])
    b += '</ul>\n<form method="post">\n  <button formaction="/gallery/sign-out">%s</button>\n</form>\n' % t("Sign out")
    rel = "app/views/gallery/home.matcho"
    if os.path.exists(os.path.join(root, rel)):
        j.rewrite(rel, b)
    else:
        j.create(rel, b)
    files.append(rel)
    return files


def _write_needs_code(m):
    return any(f.secret or (f.readonly and f.required and f.default is None) for f in m.fields)


def _listed(m):
    return [f for f in m.fields if not f.secret and f.type != "text"][:5]


def _fields(m, source):
    b = ""
    for f in m.fields:
        if f.readonly:
            continue
        n = f.name
        val = {_FORM: "{ form.values.%s }" % n, _ROW: "{ %s }" % n}.get(source, "")

        def is_(v, f=f, n=n):
            if source == _FORM:
                return 'form.values.%s == "%s"' % (n, v)
            if f.type == "bool":
                return "%s == %s" % (n, v)
            return '%s == "%s"' % (n, v)

        req = " required" if f.required else ""
        b += "  <p><label>%s " % n
        if f.secret:
            b += '<input type="password" name="%s"%s>' % (n, req)
        elif f.type == "text":
            b += '<textarea name="%s" rows="6"%s>%s</textarea>' % (n, req, val)
        elif f.type in ("bool", "enum"):
            opts = ["false", "true"] if f.type == "bool" else list(f.values)
            b += '<select name="%s"%s>' % (n, req)
            if f.type == "enum":
                b += '<option value="">-</option>'
            for o in opts:
                if source == _EMPTY:
                    b += '<option value="%s">%s</option>' % (o, o)
                else:
                    b += ('<if %s><option value="%s" selected>%s</option><else><option value="%s">%s</option></if>'
                          % (is_(o), o, o, o, o))
            b += "</select>"
        else:
            typ = "number" if f.type == "int" else "text"
            v = ' value="%s"' % val if val else ""
            b += '<input type="%s" name="%s"%s%s>' % (typ, n, req, v)
        b += "</label></p>\n"
        if source == _FORM:
            b += '  <if form.errors.%s><p class="error">{ form.messages.%s }</p></if>\n' % (n, n)
    return b


def _view(path, m, action, want):
    name = m.name
    b = '<use layout="gallery">\n<fill zone="title">%s</fill>\n' % name
    b += '<nav class="crumbs"><a href="%s">%s</a></nav>\n' % (path, name)
    if action == "index":
        b += "<h1>%s</h1>\n" % name
        if "create" in want:
            b += '<details class="new">\n<summary>%s</summary>\n<form method="post" class="grid">\n' % t("New")
            b += _fields(m, _EMPTY)
            b += '  <p><button class="primary">%s</button></p>\n</form>\n</details>\n' % t("Create")
        b += "<table>\n<thead><tr><th>id</th>"
        for f in _listed(m):
            b += "<th>%s</th>" % f.name
        b += '</tr></thead>\n<tbody>\n<each item in items>\n<tr><td class="mono"><a href="%s/{ item.id }">{ item.id }</a></td>' % path
        for f in _listed(m):
            b += "<td>{ item.%s }</td>" % f.name
        b += ('</tr>\n<empty>\n<tr><td colspan="%d" class="mute">%s</td></tr>\n</each>\n</tbody>\n</table>\n'
              % (len(_listed(m)) + 1, t("No rows.")))
    elif action == "show":
        b += '<h1 class="mono">{ id }</h1>\n<dl>\n'
        for f in m.fields:
            if not f.secret:
                b += "  <dt>%s</dt><dd>{ %s }</dd>\n" % (f.name, f.name)
        b += "</dl>\n"
        if "update" in want:
            b += '<h2>%s</h2>\n<form method="post" class="grid">\n' % t("Edit")
            b += _fields(m, _ROW)
            b += '  <p><button class="primary">%s</button></p>\n</form>\n' % t("Save")
        if "delete" in want:
            b += ('<details class="danger">\n<summary>%s</summary>\n<form method="post">\n  <p>%s</p>\n'
                  '  <button formaction="%s/{ id }/delete">%s</button>\n</form>\n</details>\n'
                  % (t("Delete"), t("Delete this row? This cannot be undone."), path, t("Delete")))
    elif action in ("create", "update"):
        b += '<h1>%s</h1>\n<p class="error">%s</p>\n<form method="post" class="grid">\n' % (name, t("Some fields are invalid."))
        b += _fields(m, _FORM)
        b += '  <p><button class="primary">%s</button></p>\n</form>\n' % t("Save")
    else:
        b += '<h1>%s</h1>\n<p class="error">%s</p>\n' % (name, t("Not deleted."))
    return b
