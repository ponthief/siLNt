"""The Boltz swap endpoints are OFF unless the operator turns them on.

2026-12-01: an account made a valid wallet and then used the swap routes
against the instance's Lightning node. Those routes (`/api/v1/swap/*`, in
boltz_swap.py and boltz_refund_api.py) hang off LNbits' `require_admin_key`
alone, which any wallet holder has, and they are not behind the trusted-device
or two-factor gate every other route of this extension takes. Boltz has been
offline since September, so nothing legitimate was using them.

So they are not mounted at all (`__init__.py` includes the two routers only
when `swaps_enabled()`), and each router also carries `require_swaps_enabled`
as a router-level dependency, which runs BEFORE authentication and answers an
identical 404, so a probe cannot tell a switched-off route from one that never
existed.

Turning them back on is `SILNT_SWAPS_ENABLED=1` in the LNbits environment (or
.env) and a restart, and should be preceded by putting these routes behind
`require_trusted_device` and an ownership check, see the note in boltz_swap.py.
"""

from __future__ import annotations

from http import HTTPStatus

from fastapi import HTTPException

from .appenv import silnt_env

_ON = ("1", "true", "yes", "on")


def swaps_enabled() -> bool:
    return silnt_env("SILNT_SWAPS_ENABLED", "").strip().lower() in _ON


async def require_swaps_enabled() -> None:
    """Router-level dependency: a switched-off swap route is a plain 404."""
    if not swaps_enabled():
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not Found")
