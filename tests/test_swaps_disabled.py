"""The Boltz swap endpoints are unreachable unless the operator switches them on.

2026-12-01: an account with a valid wallet used the swap routes against the
instance's Lightning node. Those routes took only LNbits' `require_admin_key`
(every wallet holder has one) and, for swap-in, minted the invoice on whichever
wallet id the body named. See helpers/swaps_switch.py.
"""

from __future__ import annotations

import ast
import asyncio
import pathlib
import re

import pytest
from fastapi import HTTPException

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _switch(monkeypatch, value):
    import importlib.util, sys
    name = "swaps_switch_under_test"
    # appenv is imported relatively; load it as the package would.
    pkg = ROOT.name
    spec = importlib.util.spec_from_file_location(
        f"{pkg}.helpers.swaps_switch", ROOT / "helpers" / "swaps_switch.py",
        submodule_search_locations=None,
    )
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = f"{pkg}.helpers"
    sys.modules.setdefault(pkg, __import__("types").ModuleType(pkg))
    sys.modules[pkg].__path__ = [str(ROOT)]
    sys.modules.setdefault(f"{pkg}.helpers", __import__("types").ModuleType(f"{pkg}.helpers"))
    sys.modules[f"{pkg}.helpers"].__path__ = [str(ROOT / "helpers")]
    spec.loader.exec_module(mod)
    from importlib import import_module
    appenv = import_module(f"{pkg}.helpers.appenv")
    monkeypatch.setattr(appenv, "silnt_env", lambda k, d="": value if k == "SILNT_SWAPS_ENABLED" else d)
    monkeypatch.setattr(mod, "silnt_env", appenv.silnt_env)
    return mod


@pytest.mark.parametrize("value", ["", "0", "false", "no", "off", "   ", "enabled-ish", "2"])
def test_off_by_default_and_for_anything_that_is_not_a_clear_yes(monkeypatch, value):
    m = _switch(monkeypatch, value)
    assert m.swaps_enabled() is False
    with pytest.raises(HTTPException) as e:
        asyncio.run(m.require_swaps_enabled())
    assert e.value.status_code == 404
    assert e.value.detail == "Not Found"          # same words as a route that never existed


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on", " On "])
def test_on_only_when_the_operator_says_so(monkeypatch, value):
    m = _switch(monkeypatch, value)
    assert m.swaps_enabled() is True
    assert asyncio.run(m.require_swaps_enabled()) is None


def _src(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_both_swap_routers_carry_the_switch_as_a_router_level_dependency():
    # Router-level, so it runs before the route's own auth and covers any route
    # added to the router later without anybody remembering to.
    assert "silnt_boltz_router = APIRouter(dependencies=[Depends(require_swaps_enabled)])" in _src("boltz_swap.py")
    assert "silnt_refund_router = APIRouter(dependencies=[Depends(require_swaps_enabled)])" in _src("boltz_refund_api.py")


def test_the_routers_are_mounted_only_when_the_switch_is_on():
    init = _src("__init__.py")
    guard = init.index("if swaps_enabled():")
    for line in ("siLNt_ext.include_router(silnt_boltz_router)", "siLNt_ext.include_router(silnt_refund_router)"):
        assert line in init
        at = init.index(line)
        assert at > guard, line
        # and it is indented under the guard, not a stray top-level include
        assert init[init.rindex("\n", 0, at) + 1:at].startswith("    "), line
    assert init.count("include_router(silnt_boltz_router)") == 1
    assert init.count("include_router(silnt_refund_router)") == 1


def test_no_other_router_or_module_mounts_a_swap_route():
    swap = re.compile(r'"/api/v1/swap')
    for p in ROOT.glob("*.py"):
        if p.name in ("boltz_swap.py", "boltz_refund_api.py"):
            continue
        assert not swap.search(p.read_text(encoding="utf-8")), p.name


def test_every_swap_route_is_on_one_of_the_two_guarded_routers():
    for name, router in (("boltz_swap.py", "silnt_boltz_router"), ("boltz_refund_api.py", "silnt_refund_router")):
        tree = ast.parse(_src(name))
        found = 0
        for node in ast.walk(tree):
            if isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)):
                for d in node.decorator_list:
                    if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and isinstance(d.func.value, ast.Name):
                        assert d.func.value.id == router, (name, node.name)
                        found += 1
        assert found >= 4, name


def test_swap_in_only_mints_an_invoice_on_the_wallet_whose_key_was_presented():
    src = _src("boltz_swap.py")
    body = src[src.index("async def api_create_swap_in"):src.index("@silnt_boltz_router.get(\"/api/v1/swap/in/{swap_id}\")")]
    assert "data.wallet_id != key_info.wallet.id" in body
    assert body.index("data.wallet_id != key_info.wallet.id") < body.index("create_invoice(")


def test_the_refund_loop_stays_unstarted():
    init = _src("__init__.py")
    assert '# task = create_permanent_unique_task("ext_silnt", _refund_loop)' in init
