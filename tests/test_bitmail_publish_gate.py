"""A BitMail record is written to DNS only for a request on record, and never
over a record that is already there (2026-12-01).

`create_bip353_record` is the one function that writes one, so the rules are
tested where they are enforced, against the real file with only its database and
Cloudflare stubbed; and the callers are pinned source-side, because a fourth
caller that passes a made-up request id is the way round it.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG = ROOT.name
SP = "sp1qqexample"


class Row:
    def __init__(self, status="approved", final="daniel", sp=SP):
        self.status, self.final_username, self.sp_address = status, final, sp


@pytest.fixture(autouse=True)
def _restore_modules():
    """The stubs below replace package modules; put every one back afterwards so
    no other test sees them."""
    before = dict(sys.modules)
    yield
    for k in list(sys.modules):
        if k not in before:
            del sys.modules[k]
        else:
            sys.modules[k] = before[k]


def _load(rows: dict, existing: str | None):
    for m in ("lnbits", "lnbits.utils", "lnbits.utils.crypto"):
        sys.modules.setdefault(m, types.ModuleType(m))
    crud = types.ModuleType(f"{PKG}.crud")

    async def get_bip353_request(rid):
        return rows.get(rid)

    async def get_cloudflare_config():
        return None

    crud.get_bip353_request = get_bip353_request
    crud.get_cloudflare_config = get_cloudflare_config
    sys.modules[f"{PKG}.crud"] = crud
    for pk in (PKG, f"{PKG}.helpers"):
        if pk not in sys.modules:
            mod = types.ModuleType(pk)
            mod.__path__ = [str(ROOT if pk == PKG else ROOT / "helpers")]
            sys.modules[pk] = mod
    name = f"{PKG}.helpers.bip353_cloudflare"
    sys.modules.pop(name, None)
    spec = importlib.util.spec_from_file_location(name, ROOT / "helpers" / "bip353_cloudflare.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)

    calls = []

    async def find(api_token, zone_id, record_name):
        return existing

    class Resp:
        def json(self):
            return {"success": True}

    class Client:
        def __init__(self, *a, **k): ...
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, url, **k): calls.append(("POST", url)); return Resp()
        async def put(self, url, **k): calls.append(("PUT", url)); return Resp()

    m.find_existing_record = find
    m.httpx = types.SimpleNamespace(AsyncClient=Client)   # never the real module: it is shared
    return m, calls


def _go(m, rid, name="daniel", sp=SP, **kw):
    import asyncio
    return asyncio.run(m.create_bip353_record("t", "z", "example.com", name, sp, request_id=rid, **kw))


def test_a_request_on_record_publishes():
    m, calls = _load({"r": Row("pending")}, None)
    assert _go(m, "r")["action"] == "created"
    m, calls = _load({"r": Row("approved")}, None)
    assert _go(m, "r")["hr_address"] == "daniel@example.com"
    assert calls and calls[0][0] == "POST"


@pytest.mark.parametrize("rows,rid,name,sp", [
    ({}, "r", "daniel", SP),                                    # no row at all
    ({"r": Row()}, "", "daniel", SP),                           # no id
    ({"r": Row()}, "other", "daniel", SP),                      # another id
    ({"r": Row("rejected")}, "r", "daniel", SP),
    ({"r": Row("cancelled")}, "r", "daniel", SP),
    ({"r": Row(final="someone")}, "r", "daniel", SP),           # a row for another name
    ({"r": Row(final=None)}, "r", "daniel", SP),                # a name not fixed yet
    ({"r": Row()}, "r", "daniel", "sp1qqother"),                # another address
])
def test_nothing_is_written_without_a_matching_request(rows, rid, name, sp):
    m, calls = _load(rows, None)
    with pytest.raises(m.CloudflareError):
        _go(m, rid, name, sp)
    assert calls == []


def test_an_existing_record_is_never_overwritten_by_default():
    m, calls = _load({"r": Row()}, "cf-record-id")
    with pytest.raises(m.CloudflareError, match="already published"):
        _go(m, "r")
    assert calls == []


def test_only_an_explicit_update_of_an_issued_record_may_overwrite():
    m, calls = _load({"r": Row("approved")}, "cf-record-id")
    assert _go(m, "r", allow_update=True)["action"] == "updated"
    assert calls[0][0] == "PUT"
    # ...and even that needs the row.
    m, calls = _load({}, "cf-record-id")
    with pytest.raises(m.CloudflareError):
        _go(m, "r", allow_update=True)
    assert calls == []


def _body(src, name):
    i = src.index(f"async def {name}")
    j = src.find("\n@silnt_api_router", i)
    return src[i:j if j != -1 else None]


def test_every_caller_names_its_request_and_only_the_republish_may_update():
    views = (ROOT / "views_api.py").read_text()
    import re
    calls = [m.start() for m in re.finditer(r"await create_bip353_record\(", views)]
    assert len(calls) == 3, "a new caller of the DNS writer: it needs its own request row and a test here"
    for at in calls:
        assert "request_id" in views[at: at + 700], views[at: at + 200]
    assert views.count("allow_update=True") == 1
    assert "allow_update=True" in _body(views, "api_admin_republish_bip353")
    # Approval fixes the name on the row BEFORE the record is written.
    ap = _body(views, "api_admin_approve_request")
    assert ap.index("set_bip353_final_username(") < ap.index("create_bip353_record(")
    # The direct route makes its row first and cancels it when the write fails.
    d = _body(views, "api_setup_bip353")
    assert d.index("create_bip353_request(") < d.index("create_bip353_record(")
    assert 'status="cancelled"' in d


def test_the_writer_is_called_from_nowhere_else():
    for p in ROOT.rglob("*.py"):
        if "tests" in p.parts or p.name in ("views_api.py", "bip353_cloudflare.py"):
            continue
        assert "create_bip353_record" not in p.read_text(), p
