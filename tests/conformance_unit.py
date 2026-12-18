"""Unit used by the Go conformance suite (cores/go/unit/conformance_test.go)."""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from seha.schema import Schema  # noqa: E402
from seha.unit import Server, UnitError, token_from_env  # noqa: E402


def bug(r):
    raise RuntimeError("db password=hunter2")


def fail(r):
    raise UnitError("resource.not_found", "no note")


def slow(r):
    time.sleep(0.3)
    return 1


unit = Server(token_from_env())
unit.handle("notes.show", lambda r: {"id": r.params.get("id", ""), "sub": r.subject})
unit.handle("notes.fail", fail)
unit.handle("notes.bug", bug)
unit.handle("notes.create", lambda r: {"title": r.input["title"]}, Schema.compile({
    "type": "object", "additionalProperties": False, "required": ["title"],
    "properties": {"title": {"type": "string", "maxLength": 5}},
}))
unit.handle("notes.slow", slow)
unit.handle("notes.empty", lambda r: {})


def paged(r):
    r.paginate("abc.def", 10)
    return {"items": []}


unit.handle("notes.paged", paged)
unit.serve(os.environ["SEHA_UNIT_SOCKET"])
