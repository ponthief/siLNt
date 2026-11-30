"""
The checks a send must pass, independent of who builds the transaction.

Extracted from views_api.api_build_transaction so that /tx/prepare — which
exists so the client can build and sign without sending its spend key — runs
exactly the same guards rather than a second copy of them. A security check
that exists twice is a security check that will eventually differ in one place,
and the one that would drift here decides whether a payment goes to the
recipient or to whoever altered a DNS record.

Neither function takes or returns key material.
"""

from __future__ import annotations

import asyncio
import json
from http import HTTPStatus

from fastapi import HTTPException
from loguru import logger

from ..crud import (
    create_admin_alert,
    get_cloudflare_config,
    get_eligible_utxos,
    get_issued_bitmail_sp_address,
    send_ntfy_notification,
)
from .address_resolver import bip353_resolve
from .bip321 import sp_from_uri
from .chains import recipient_chain_mismatch


def require_recipient_network(recipient: str, network: str) -> None:
    """The same judgement as recipient_chain_mismatch, as a refusal.

    Sending to the other chain is the failure with no feedback loop anywhere:
    it builds, it signs, it confirms, and the recipient is scanning a chain
    that transaction is not on. See helpers/chains.py.
    """
    problem = recipient_chain_mismatch(recipient, network)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)


async def bitmail_chain_mismatch(recipient: str, network: str) -> str | None:
    """For SAVING a BitMail contact: the refusal text if the name resolves to the
    other chain, else None.

    recipient_chain_mismatch returns None for any name@domain, because a name
    carries no chain and is judged once resolved. A send resolves it and refuses
    (resolve_recipient), but saving a contact never did, so a mainnet BitMail
    could be saved from a signet app and fail only when somebody tried to pay it
    — a contact on the wrong chain is a send that cannot succeed, saved under a
    name that says it can.

    A lookup that cannot answer is NOT a verdict: DNS down, a name not published
    yet, a DNSSEC failure all return None here, so a contact is never refused
    for the resolver's trouble. The send will resolve it again and decide then.
    Same wording as the address case, on purpose; see helpers/chains.py.
    """
    recipient = (recipient or "").strip()
    if "@" not in recipient:
        return None
    try:
        resolved = await asyncio.to_thread(bip353_resolve, recipient)
        result = sp_from_uri(resolved["result"])
    except Exception:
        return None
    return recipient_chain_mismatch(result, network)


async def validate_spendable_utxos(
    wallet_id: str, utxos: list, scanning: bool
) -> list[dict]:
    """Refuse anything frozen, already spent, or belonging to another wallet.

    Returns the eligible rows as the DATABASE has them. The caller passes
    outpoints and gets amounts and keys back, so a client cannot build against
    a stale amount it cached before a rescan.
    """
    if not utxos:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="No UTXOs provided for the transaction.",
        )

    def _outpoint(u):
        """(txid, vout) from a dict or a model, or a 400. A caller can post
        anything here, and a KeyError is a 500 that reads as our bug."""
        try:
            txid = u["txid"] if isinstance(u, dict) else u.txid
            vout = u.get("vout", 0) if isinstance(u, dict) else getattr(u, "vout", 0)
            vout = int(vout or 0)
        except (KeyError, AttributeError, TypeError, ValueError):
            txid, vout = None, -1
        if not isinstance(txid, str) or not txid or vout < 0:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail="Each UTXO needs a txid and a vout.",
            )
        return txid, vout

    pairs = [_outpoint(u) for u in utxos]
    rows = await get_eligible_utxos(wallet_id=wallet_id, txid_vout_pairs=pairs)
    eligible = {(r["txid"], r["vout"]) for r in rows}

    rejected = [p for p in pairs if p not in eligible]
    if rejected:
        rejected_str = ", ".join(f"{t[:12]}…:{v}" for t, v in rejected)
        if scanning:
            detail = (
                f"Cannot spend these UTXOs ({rejected_str}) because a scan is "
                f"in progress and their state just changed. Refresh your UTXOs "
                f"and reselect, then try again."
            )
        else:
            detail = (
                f"Cannot spend these UTXOs ({rejected_str}). "
                f"They are either frozen, already spent, or don't belong "
                f"to this wallet. Unfreeze them or remove from selection."
            )
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=detail)

    return rows


async def resolve_recipient(recipient: str, network: str) -> str:
    """Resolve a BitMail to its Silent Payment address, refusing a tampered one.

    A plain sp1…/bc1… recipient comes back unchanged. A name@domain is resolved
    over DNSSEC, and if it is one WE issued on OUR configured domain the result
    must still match the address siLNt recorded for it. A mismatch means the TXT
    record was altered to redirect funds: the send is blocked, an admin alert is
    recorded and an urgent ntfy goes out.

    The alert and the notification are best-effort — neither failing may stop
    the block, which is the part that protects the money.

    `network` is the sending wallet's, and it is checked on BOTH the address
    given and the address a BitMail resolves to. Both can be the wrong chain,
    and the resolved one is not the caller's mistake to make — see
    recipient_chain_mismatch for why nothing downstream would notice.
    """
    recipient = (recipient or "").strip()
    require_recipient_network(recipient, network)
    if "@" not in recipient:
        return recipient

    user, _, domain = recipient.partition("@")
    if not user or not domain:
        return recipient

    # Off the event loop: a cold lookup is several DNS round trips now that the
    # DNSSEC chain is verified here rather than taken on a resolver's word.
    resolved = await asyncio.to_thread(bip353_resolve, recipient)
    result = sp_from_uri(resolved["result"])
    if not result.startswith("sp1") and not result.startswith("tsp1"):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Address must resolve to Silent Payment address (sp1).",
        )

    try:
        cf = await get_cloudflare_config()
        our_domain = (getattr(cf, "domain", "") or "").strip().lower()
    except Exception:
        our_domain = ""

    if our_domain and domain.strip().lower() == our_domain:
        expected = await get_issued_bitmail_sp_address(user.strip())
        if expected and expected.strip().lower() != result.strip().lower():
            detail = (
                f"BitMail {user}@{domain} resolved to {result} but siLNt "
                f"issued it for {expected}. The DNS record may have been "
                f"tampered with to redirect funds. Send blocked."
            )
            try:
                await create_admin_alert(
                    kind="bitmail_tamper",
                    severity="critical",
                    title=f"BitMail tampering: {user}@{domain}",
                    detail=detail,
                    meta=json.dumps({
                        "bitmail": f"{user}@{domain}",
                        "resolved_sp": result,
                        "expected_sp": expected,
                    }),
                )
            except Exception as e:
                logger.error(f"could not record bitmail-tamper alert: {e}")
            try:
                await send_ntfy_notification(
                    title="⚠ BitMail tampering detected",
                    message=detail,
                    tags=["rotating_light"],
                    priority="urgent",
                )
            except Exception as e:
                logger.warning(f"ntfy (bitmail tamper) failed: {e}")
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=(
                    "This BitMail resolves to an address that does not match "
                    "what was registered. The send has been blocked and an "
                    "administrator has been alerted. Do not retry — verify the "
                    "recipient address out of band."
                ),
            )

    # The resolved address gets the same check as a pasted one: a BitMail can
    # point at the other chain just as easily, and by here it is what the
    # builder will be handed.
    require_recipient_network(result, network)
    return result
