"""Binds the controllers of app/controllers/ to the resources of the contract.
A controller is a module named after its resource; it defines a function per
action it writes (index, show, create, update, delete), each taking the
request like a handler. A declared action without a function gets the default
behaviour, served by the repository of the resource's model."""

import importlib.util
import os

from . import data, vein
from . import model as mdl
from .contract import ACTIONS
from .i18n import t
from .repo import DEFAULT_LIMIT, Repo


def _load(directory):
    mods = {}
    if not os.path.isdir(directory):
        return mods
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".py") or name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location("seha_controller_" + name[:-3], os.path.join(directory, name))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mods[name[:-3]] = mod
    return mods


def defaultable(model, action):
    """Why the default behaviour cannot serve this action, or None."""
    if action not in ("create", "update"):
        return None
    for f in model.fields:
        if f.secret:
            return t("secret field %s: write the action") % f.name
        if action == "create" and f.readonly and f.required and f.default is None:
            return t("readonly field %s is required: write the action") % f.name
    return None


def units(root):
    """The units of seha.toml and the name of the gateway unit."""
    from . import toml
    p = os.path.join(root, "seha.toml")
    declared = toml.load(p).get("unit", []) if os.path.isfile(p) else []
    names = [u.get("name") for u in declared if isinstance(u, dict)]
    gw = next((u.get("name") for u in declared if isinstance(u, dict) and u.get("gateway")), "app")
    return names, gw


def mount(gw, directory, cursor_key=None, db=None):
    """Registers the actions of every resource. cursor_key signs the list
    cursors; db returns the database (default: the shared one). Errors are
    reported by gw.check()."""
    c = gw.contract
    mods = _load(directory)
    errs = []
    declared, me = units(gw.root)
    for name in sorted(c.models):
        owner = c.models[name].unit
        if owner and owner != me and owner not in declared:
            errs.append(t("model %s: unit %q is not declared in seha.toml").replace("%q", '"%s"' % owner) % name)
    for rs in c.resources:
        name = rs["name"]
        mod = mods.get(name)
        if mod is None:
            errs.append(t("resource %s: no controller (app/controllers/%s)") % (name, name))
            continue
        for a in ACTIONS:
            if callable(getattr(mod, a, None)) and a not in rs["actions"]:
                errs.append(t("resource %s: action %s has code but is not declared") % (name, a))
        repo = []
        with_, seams = rs.get("with", []), rs.get("seams", [])
        owner = c.models[rs["model"]].unit
        if (with_ or seams) and owner and owner != me:
            errs.append(t("resource %s: with and seam need a model of this unit") % name)
            continue
        try:
            params = vein.seam_params(c.models, c.models[rs["model"]], seams)
        except mdl.ModelError as e:
            errs.append(t("resource %s: %w").replace("%w", "%s") % (name, e))
            continue
        for a in rs["actions"]:
            fn = getattr(mod, a, None)
            if callable(fn):
                gw.handle(name + "." + a, lambda call, fn=fn: fn(call.request()))
                continue
            why = defaultable(c.models[rs["model"]], a)
            if why is not None:
                errs.append(t("resource %s: action %s: %w").replace("%w", "%s") % (name, a, why))
                continue

            def get_repo(model=rs["model"], repo=repo):
                owner = c.models[model].unit
                if not repo and owner and owner != me:
                    from .repo import RemoteRepo
                    from .unit import Client, token_from_env
                    sock = os.path.join(gw.root, "var", "run", owner + ".sock")
                    repo.append(RemoteRepo(model, Client(sock, token_from_env())))
                if not repo:
                    if cursor_key is None:
                        raise RuntimeError("no cursor key: the controllers were mounted for a check only")
                    repo.append(Repo(c.models, model, (db or data.shared)(), cursor_key))
                return repo[0]

            gw.handle(name + "." + a, _default(a, get_repo, c.models[rs["model"]].key == "serial", with_, seams, params))
    for n in sorted(set(mods) - {rs["name"] for rs in c.resources}):
        errs.append(t("controller %s: no such resource in contract/routes.toml") % n)
    gw._reg_errors.extend(errs)


def _default(action, repo, serial, with_=(), seams=(), params=None):
    def ident(call):
        v = call.params.get("id", "")
        return int(v) if serial else v

    if action == "index":
        def index(call):
            q = dict(call.query or {})
            o = {"cursor": q.pop("cursor", ""), "order": q.pop("order", ""), "desc": bool(q.pop("desc", False)),
                 "limit": q.pop("limit", DEFAULT_LIMIT)}
            args = {k: q.pop(k) for k in list(q) if k in (params or {})}
            if with_ or seams:
                rows, nxt = repo().list(q, o["order"], o["desc"], o["cursor"], o["limit"],
                                        with_=list(with_), seams=list(seams), args=args)
            else:
                rows, nxt = repo().list(q, o["order"], o["desc"], o["cursor"], o["limit"])
            call.paginate(nxt, o["limit"])
            return {"items": rows}
        return index
    if action == "show":
        if with_:
            return lambda call: repo().find_with(ident(call), list(with_))
        return lambda call: repo().find(ident(call))
    if action == "create":
        return lambda call: repo().create(call.input_dict())
    if action == "update":
        return lambda call: repo().update(ident(call), call.input_dict())
    return lambda call: repo().delete(ident(call))
