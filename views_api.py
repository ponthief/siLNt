import asyncio
import json
from http import HTTPStatus
from base64 import b64encode
import httpx
import hashlib
import re
import secrets
import time
import time as _time
from embit import script
from .helpers.wallet import (
    generate_silent_wallet_address,
    generate_labeled_sp_address,
    get_spend_pub_from_secret,
    _compute_amounts,
)
from .helpers.scan import (
    scan_wallet, get_scan_progress, request_scan_stop, get_tx_status,
    clear_wallet_scan_state, mark_scan_inactive,
    BIP352_LABELED_ADDRESS_INDICES,
)
from .helpers.address_resolver import bip353_resolve
from .helpers.bip321 import client_resolve_shape, sp_from_uri, sp_uri
from .helpers.textlimits import (
    EMAIL_MAX, LABEL_MAX, MEMO_MAX, PARTNER_LABEL_MAX,
    USERNAME_MAX, WALLET_TITLE_MAX, too_long,
)
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, Cookie
from lnbits.core.models import WalletTypeInfo
from lnbits.decorators import require_admin_key, require_invoice_key
from lnbits.helpers import urlsafe_short_hash
from lnbits.settings import settings as lnbits_settings
from loguru import logger
from typing import Optional
from .helpers.bip353_cloudflare import (
    create_bip353_record,
    get_zone_domain,
    delete_bip353_record,
    CloudflareError    
)
from .helpers.email_verification import (
    RegistrationRequest, VerifyRegistrationRequest, ConfirmRegistrationRequest,
    start_registration, complete_registration, confirm_registration,
)
from mnemonic import Mnemonic
from .helpers.dust_check import evaluate_dust_for_wallet
from .helpers.errors import exc_text as _exc_text
from .helpers.lnaddress import (
    LnAddressError,
    resolve as resolve_ln_address,
)
# The last gate in front of the money: an invoice for the wrong chain is not
# paid. PAYOUT_NETWORKS already refuses every chain but mainnet, so in normal
# service this never fires — it is what makes "a test chain's change never
# leaves as real sats" true of the code rather than of one constant.
from .helpers.bolt11net import network_mismatch as invoice_network_mismatch
from .helpers.tangopayout import (
    TANGO_ADDRESS_PIN_SERVICE,
    min_change_to_route,
    payout_plan,
)
from .helpers.scan_rate_limiter import (
    check_scan_allowed,
    clear_wallet_limits,
    mark_scan_finished,
)
from .helpers.invite_rate_limiter import check_invite_allowed, record_invite
from .helpers.forgot_password import request_password_reset
from .helpers.transactions import get_wallet_transaction_detail, list_wallet_transactions
from lnbits.core.crud import get_account, get_account_by_username, get_account_by_email
from lnbits.core.crud.users import delete_account
from lnbits.core.services.notifications import send_email_notification
from .helpers.device_auth import (
    require_trusted_device,
    require_trusted_device_admin,    
    set_device_cookie,
    clear_device_cookie,
    read_device_id,
    get_client_ip,
    cookie_name_for_user,    
    MAX_TRUSTED_DEVICES_PER_USER
)
from .helpers.appenv import silnt_env
from .helpers import totp as totp_helper
from .helpers.twofa import (
    EMAIL_CODE_TTL_SECONDS,
    SESSION_TTL_SECONDS,
    check_email_send_allowed,
    check_verify_allowed,
    clear_session_cookie,
    clear_verify_attempts,
    new_session_token,
    read_session_token,
    record_email_send,
    record_verify_attempt,
    requires_twofa,
    set_session_cookie,
)
from .helpers.user import is_lnbits_admin, require_admin, validate_born_height
from .helpers.scan import BlindBitOracleClient
from .helpers.fee_rates_backend import  get_recommended_fees, get_btc_usd_rate
from .helpers.send_guards import (
    require_recipient_network,
    bitmail_chain_mismatch,
    resolve_recipient,
    validate_spendable_utxos,
)
from .helpers.payjoin_wallet import sync_wallet, next_unused_receive_index
from .helpers.payjoin_merge import build_merged_payjoin
from .helpers.psbt_combine import combine_and_finalize
from .helpers.electrum_client import ElectrumClient
from .helpers.plain import (
    plan_plain_spend,
    hrp_for as plain_hrp_for,
    is_p2wpkh_for_network,
    scan_addresses,
)
from .crud import (
    get_silnt_wallets,
    record_plain_incoming,
    create_silnt_wallet,
    count_silnt_wallets_for_user_network,
    delete_payjoin_contacts_for_user_network,
    delete_silnt_wallet,
    list_live_tango_rounds_for_wallet,
    delete_utxos_for_wallet,
    get_sp_address,
    get_hr_address,
    update_hr_address,
    update_last_height,
    update_title,
    update_balance,
    get_silnt_wallet,
    get_backend_config,
    update_backend_config,
    get_utxos_for_wallet,
    insert_utxos_for_wallet,
    update_unconfirmed_utxo,
    save_wallet_address,
    get_wallet_addresses,
    count_wallet_addresses,
    insert_wallet_address,
    delete_wallet_label_address,
    delete_wallet_label_addresses,
    get_cloudflare_config,
    update_cloudflare_config,
    count_silnt_wallets,
    address_exists,
    update_utxo_label_by_txid,
    get_utxos_by_txid,
    get_next_label_index,
    label_index_taken,
    owner_check_dust,
    update_utxo_frozen,
    get_eligible_utxos,
    update_address_label,
    get_wallet_address,
    mark_utxos_spent_by_tx,
    set_utxo_freeze_manual,
    clear_utxo_freeze_manual,
    count_trusted_devices,
    list_trusted_devices,
    add_trusted_device,
    get_trusted_device,
    touch_trusted_device,
    revoke_trusted_device,
    revoke_all_other_devices,
    get_user_prefs,
    upsert_user_prefs,
    get_effective_dust_threshold,
    get_wallet_active_request,
    get_wallet_last_rejected_request,
    create_bip353_request,
    get_bip353_request,
    list_user_bip353_requests,
    list_pending_bip353_requests,
    is_username_taken,
    is_username_approved_elsewhere,
    sp_address_has_approved_bitmail,
    update_bip353_request_status,
    set_bip353_final_username,
    cancel_user_request,
    restore_utxo_to_unspent,
    get_wallet_unspent_balance,
    get_utxo,
    delete_all_silnt_data_for_user,
    get_user_hr_addresses,
    clear_wallet_hr_address,
    count_approved_bip353_for_wallet,
    address_has_approved_bitmail,
    update_label_hr_address,
    clear_label_hr_address,
    mark_utxos_confirmed_spent_by_tx,    
    cancel_pending_request_for_address,
    cancel_all_pending_requests_for_wallet,
    list_all_bip353_requests,
    delete_bip353_request_if_terminal,
    delete_terminal_bip353_requests,
    delete_bip353_requests_for_wallet,
    create_payjoin_descriptor,
    get_payjoin_descriptor,
    list_payjoin_descriptors,
    delete_payjoin_descriptor, 
    derive_descriptor_address,
    get_payjoin_request, 
    update_payjoin_request,
    list_silnt_user_ids_for_network,
    list_payjoin_requests_for_receiver, 
    list_payjoin_requests_for_sender,
    get_reserved_outpoints,
    create_tango_round,
    get_tango_round,
    update_tango_round,
    list_tango_rounds_for_user,
    list_live_tango_rounds_between,
    get_reserved_tango_outpoints,
    label_utxo_at_outpoint,
    create_payjoin_invoice, list_payjoin_invoices_for_payer,
    get_account_id_by_email,
    create_payjoin_contact,
    get_payjoin_contact,
    get_payjoin_contact_between,
    reopen_payjoin_contact,
    set_payjoin_contact_status,
    delete_payjoin_contact,
    list_payjoin_contacts,
    list_accepted_contact_user_ids,
    list_accepted_contacts_with_ids,
    set_payjoin_contact_label,
    get_payjoin_contact_labels,
    create_sp_contact,
    contact_value_problem,
    list_sp_contacts,
    sp_addresses_in_use,
    update_sp_contact_value,
    get_sp_contact_network,
    update_sp_contact_label,
    delete_sp_contact,
    get_tango_ln_address,
    set_tango_ln_address,
    set_tango_ln_address_enabled,
    delete_tango_ln_address,
    create_tango_payout,
    get_tango_payout,
    update_tango_payout,
    list_due_tango_payouts,
    list_tango_payouts,
    list_tango_payouts_for_user,
    tango_routing_counts,
    list_broadcast_tango_rounds_with_payouts,
    requeue_tango_payout,
    requeue_failed_tango_payouts,
    tango_txids_seen_by_user,
    tango_payout_totals,
    touch_sp_contact,
    list_silnt_user_ids,
    get_ntfy_config,
    update_ntfy_config,
    send_ntfy_notification,
    notify_service_health_change,
    service_health_state,
    create_admin_alert,
    list_admin_alerts,
    count_open_admin_alerts,
    acknowledge_admin_alert,
    delete_admin_alerts_for_wallet,
    get_issued_bitmail_sp_address,
    list_approved_bitmails,
    open_alert_exists_for,
    open_tamper_notified,
    mark_tamper_notified,
    resolve_open_alerts_for,
    tamper_signature_alerted,
    should_send_login_alert,
    create_device_code,
    verify_device_code,
    get_twofa,
    twofa_is_enabled,
    start_twofa_totp,
    confirm_twofa_totp,
    note_twofa_counter,
    disable_twofa,
    create_twofa_session,
    revoke_twofa_session,
    revoke_all_twofa_sessions,
    create_twofa_code,
    verify_twofa_code,
    twofa_session_valid,
    mark_self_revoke,
    in_self_revoke_grace,
    DEFAULT_CONFIG_NETWORK
)

from .models import (
    ProposalsAtRiskData,
    BackendConfig,
    CreateWallet,
    WalletAccount,
    PrepareTxRequest,
    BroadcastTxRequest,
    BroadcastPlainRequest,
    PreparePlainRequest,
    Config,
    ScanWalletRequest,
    SaveAddressRequest,
    PreviewAddressRequest,
    CloudflareConfig,
    SetupBip353Request,
    ForgotPasswordRequest,
    DeviceVerifyCodeRequest,
    UpdateUtxoLabel,
    UpdateUtxoFrozenRequest,
    UpdateAddressLabelRequest,
    TrustedDevice,
    DeviceCheckResponse,
    DeviceConfirmResponse,
    DeviceListResponse,
    WhoamiResponse,
    UserPrefs,
    UpdateUserPrefsRequest,
    CreateBip353Request,
    ApproveBip353Request,
    RejectBip353Request,
    RestoreUtxoRequest,
    InviteRequest,
    ImportDescriptorData,
    CreateInvoiceData,
    CancelTangoData,
    ProposeTangoData,
    PostTangoOfferData,
    BoardBanData,
    AcceptTangoData,
    SignTangoData,
    PayInvoiceData,
    SignPayjoinData,
    CreateContactData,
    ContactLabelData,
    CreateSpContactData,
    UpdateSpContactData,
    TangoLnAddressData,
    TangoLnAddressEnabledData,
    BackgroundScanData,
    FcmTokenData,
    AdminDeleteAccountData,
    NtfyConfig,
    RustMatcherConfig,
    TurnstileConfig,
    USERNAME_PATTERN,
    RESERVED_USERNAMES,
    RECENT_REJECT_COOLDOWN,
)

# COUPLED to the always-scanned labeled indices in helpers/scan.py
# (BIP352_LABELED_ADDRESS_INDICES). get_next_label_index() hands out the lowest
# free index >= 2, and this cap stops new saves once that many labeled rows
# exist, so the highest index the server ever assigns is MAX_ADDRESSES_PER_WALLET
# + 1. Every index in 2..(cap+1) MUST be in BIP352_LABELED_ADDRESS_INDICES,
# because that set is scanned regardless of whether a saved-address row exists —
# which is exactly what keeps a *deleted* labeled address still detectable (its
# label stays in the scan set, so payments to it are still found and the row is
# re-created). Raise this cap and you MUST widen BIP352_LABELED_ADDRESS_INDICES
# to match (or switch scanning to a high-water mark); otherwise a deleted
# high-index labeled address would silently stop being detected. The assert below
# fails fast at import if the two ever drift apart.
MAX_ADDRESSES_PER_WALLET = 2
assert set(range(2, MAX_ADDRESSES_PER_WALLET + 2)) <= set(BIP352_LABELED_ADDRESS_INDICES), (
    "MAX_ADDRESSES_PER_WALLET outgrew the always-scanned labeled indices "
    "(BIP352_LABELED_ADDRESS_INDICES); a deleted labeled address at an unscanned "
    "index would stop being detected. Widen the scanned set or use a high-water mark."
)
BIP352_CHANGE_LABEL_INDEX = 0
BITMAIL_MAX_ACQUISITIONS = 3
BLINDBIT_SYNC_TOLERANCE = 2
FULCRUM_SYNC_TOLERANCE = 2

silnt_api_router = APIRouter()

_BITMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# ── Wallets ──────────────────────────────────────────────────────────────────


@silnt_api_router.get("/api/v1/wallet", status_code=HTTPStatus.OK)
async def api_wallets_retrieve(
    network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> list[WalletAccount]:
    wallets = await get_silnt_wallets(key_info.wallet.user, network)
    return await _with_in_tango(key_info.wallet.user, wallets)


async def _with_in_tango(user_id: str, wallets: list) -> list:
    """Fill `in_tango` on each wallet (2026-12-19: the Wallet screen showed the whole
    balance while every coin was committed to a Tango).

    Best-effort: a failed read leaves 0, which is what every client assumed before,
    rather than turning the wallet list into an error.
    """
    from .helpers.tango import outpoint_key

    try:
        reserved = await get_reserved_tango_outpoints(user_id)
        if not reserved:
            return wallets
        for w in wallets:
            w.in_tango = sum(
                int(u.amount)
                for u in await get_utxos_for_wallet(w.id)
                if u.utxo_state == "unspent" and outpoint_key(u.txid, u.vout) in reserved
            )
    except Exception as e:  # noqa: BLE001
        logger.warning(f"in_tango not filled: {e}")
    return wallets


@silnt_api_router.get("/api/v1/wallet/{wallet_id}")
async def api_wallet_retrieve(
    wallet_id: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> WalletAccount:
    """One wallet, the caller's own.

    IT USED TO RETURN ANY WALLET BY ID. The dependency was declared as
    `dependencies=[Depends(require_trusted_device)]`, which proves the caller
    holds a key and then THROWS THE IDENTITY AWAY — so the handler had nothing
    to compare against and returned whatever row the id named: another user's
    LNbits user id, balance, SP address and scan heights, which for a wallet
    whose purpose is unlinkability is the disclosure that matters most.

    That form is the bug, not an accident of this one route. A handler cannot
    authorise what it cannot see, so any route naming a resource takes
    `key_info` as a parameter and resolves the id through _get_owned_wallet.
    """
    wallet = await _get_owned_wallet(wallet_id, key_info)
    return (await _with_in_tango(key_info.wallet.user, [wallet]))[0]


@silnt_api_router.post("/api/v1/wallet", status_code=HTTPStatus.OK)
async def api_wallet_create(
    data: CreateWallet, key_info: WalletTypeInfo = Depends(require_trusted_device)
) -> dict:
    # A title is the one free-text field of a new wallet. Refused rather than cut:
    # a wallet renamed behind the person's back is a wallet they cannot find.
    problem = too_long("A wallet name", data.title, WALLET_TITLE_MAX)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)
    try:
        wallet_id = urlsafe_short_hash()

        blindbit_cfg = await get_backend_config(data.network)
        min_height   = blindbit_cfg.min_scan_height or 0

        # ★ 1. Default last_height to oracle tip if not supplied
        last_height = data.last_height
        if last_height is None:
            try:
                oracle = BlindBitOracleClient(base_url=blindbit_cfg.blindbit_url)
                tip = await oracle.get_chain_tip()   # ← your existing tip helper
                last_height = int(tip) if tip else 0
            except Exception as e:
                logger.warning(f"Could not fetch oracle tip; defaulting to 0: {e}")
                last_height = 0
        else:
            last_height = int(data.last_height)

        # Clamp to configured minimum
        if min_height > 0 and last_height < min_height:
            # If the user explicitly entered a too-low height, error.
            # If we auto-defaulted to tip, tip is always >= min so no error.
            if data.last_height is not None:
                raise HTTPException(
                    status_code=HTTPStatus.BAD_REQUEST,
                    detail=(
                        f"Wallet birth height must be at least {min_height} on this server. "
                        f"You entered {data.last_height}."
                    ),
                )
            last_height = min_height

        new_wallet = WalletAccount(
            id=wallet_id,
            user=key_info.wallet.user,
            title=data.title,
            balance=0,
            hr_address=data.hr_address or "",
            network=data.network,
            last_height=last_height,
            sp_address="",
            spend_key="",
            scan_secret="",
        )

        # The client derives its keys on its own device and sends only the
        # address. There is no server-side derivation: nothing here ever holds a
        # seed phrase, a passphrase or a key (removed 2026-11-21).
        if not (data.sp_address or "").strip():
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=(
                    "sp_address is required. Update the app: wallet keys are "
                    "derived on your device and only the address is sent."
                ),
            )
        sp_address = data.sp_address.strip()
        expected_prefix = "sp1" if data.network == "mainnet" else "tsp1"
        if not sp_address.startswith(expected_prefix):
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=f"sp_address must start with '{expected_prefix}' for {data.network}.",
            )

        _stable_seed = f"{data.network}:{sp_address}".encode()
        wallet_id = "sp" + hashlib.sha256(_stable_seed).hexdigest()[:20]
        new_wallet.id = wallet_id

        wallets = await get_silnt_wallets(key_info.wallet.user, data.network)
        if any(w.sp_address == sp_address for w in wallets):
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail="Silent Payment Wallet already exists!",
            )

        # The limit is per-network: max_wallets_per_user comes from THIS network's
        # backend config, so count only the user's wallets on this network. A user
        # at the cap on signet can still create a wallet on mainnet.
        max_wallets = blindbit_cfg.max_wallets_per_user or 1
        if max_wallets > 0:
            current_count = await count_silnt_wallets(key_info.wallet.user, data.network)
            if current_count >= max_wallets:
                raise HTTPException(
                    status_code=HTTPStatus.BAD_REQUEST,
                    detail=(
                        f"Wallet limit reached. You can have at most {max_wallets} wallet"
                        f"{'s' if max_wallets != 1 else ''} on {data.network}. "
                        f"You currently have {current_count}."
                    ),
                )

        if data.hr_address:
            try:
                resolved = bip353_resolve(data.hr_address)
                result = resolved.get("result", "")
                result = sp_from_uri(result)
                if result.lower() != sp_address.lower():
                    raise HTTPException(
                        status_code=HTTPStatus.BAD_REQUEST,
                        detail="BIP353 address resolves to a different SP address than the wallet's.",
                    )
            except HTTPException:
                raise
            except Exception as e:
                raise HTTPException(
                    status_code=HTTPStatus.BAD_REQUEST,
                    detail=f"BIP353 resolution failed for {data.hr_address}: {str(e)}",
                )

        new_wallet.sp_address = sp_address
        await create_silnt_wallet(new_wallet)

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail=str(exc)
        ) from exc

    return {
        "wallet_id":   wallet_id,
        "sp_address":  sp_address,
        "last_height": last_height,
        "network":     data.network,
    }


@silnt_api_router.put("/api/v1/wallet/{wallet_id}", status_code=HTTPStatus.OK)
async def api_wallet_update(
    wallet_id: str,
    data: CreateWallet,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> dict:
    try:
        # OWNERSHIP, which this had `key_info` for and never used. It fetched
        # the wallet by id alone and wrote to it, so any account holder could
        # retitle a stranger's wallet — and, the field that matters, move its
        # `last_height`. A resume point pushed forward means blocks are never
        # read and a payment sits in one nothing will scan: silent, and
        # indistinguishable from the user's own mistake.
        wallet = await _get_owned_wallet(wallet_id, key_info)
        if data.hr_address is not None and data.hr_address != wallet.hr_address:
            # Validate BIP353 resolves to this wallet's SP address
            try:
                resolved = bip353_resolve(data.hr_address)
                result = resolved.get("result", "")
                result = sp_from_uri(result)
                if result.lower() != wallet.sp_address.lower():
                    raise HTTPException(
                        status_code=HTTPStatus.BAD_REQUEST,
                        detail=f"BIP353 address resolves to a different SP address than this wallet's.",
                    )
            except HTTPException:
                raise
            except Exception as e:
                raise HTTPException(
                    status_code=HTTPStatus.BAD_REQUEST,
                    detail=f"BIP353 resolution failed for {data.hr_address}: {str(e)}",
                )
            await update_hr_address(wallet.id, data.hr_address)
            logger.warning(
                f"BitMail {data.hr_address} attached to wallet {wallet.id} by its owner "
                f"through a wallet update (no request row)"
            )
        if data.last_height is not None and int(data.last_height) != wallet.last_height:
            validated_height = await validate_born_height(data.last_height, wallet.network)
            if validated_height is not None:
                await update_last_height(wallet.id, int(data.last_height))
        if data.title is not None and data.title != wallet.title:
            # Only a CHANGED title is held to the limit: a wallet named before
            # there was one must stay editable without being renamed.
            problem = too_long("A wallet name", data.title, WALLET_TITLE_MAX)
            if problem:
                raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)
            await update_title(wallet.id, data.title)
        if data.balance is not None and data.balance != wallet.balance:
            await update_balance(wallet.id, data.balance)
    except HTTPException:
        # BEFORE the catch-all, or every deliberate refusal in this function
        # comes back as a 400 whose detail is the string "404: Wallet does not
        # exist." — the status wrong, the message doubled up, and the
        # authorization refusal above indistinguishable from a validation
        # error. The same ordering /tx/broadcast and /swap/in/{id} already use.
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail=str(exc)
        ) from exc
    return {}


@silnt_api_router.delete("/api/v1/wallet/{wallet_id}")
async def api_wallet_delete(
    wallet_id: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    # THE WORST OF THE SET, and for the same reason as the GET above: declared
    # with `dependencies=[...]`, so the identity was discarded and this deleted
    # whatever wallet the id named. Since the id is derivable from a published
    # SP address (see _get_owned_wallet), one request computed from an address
    # anyone can read destroyed a stranger's wallet row, cancelled their
    # pending BitMail requests and removed their DNS records.
    wallet = await _get_owned_wallet(wallet_id, key_info)
    # In-memory scan state goes first, before anything can fail: a wallet id is
    # reproducible from the seed ("sp" + sha256(network:sp_address)), so
    # importing the same seed phrase again produces the SAME id. Anything
    # left in these dictionaries is inherited by the new wallet — an active
    # flag it cannot clear, a cooldown it did not earn, a concurrency slot that
    # blocks every scan on the account.
    #
    # It also stops a scan that is running right now: the wallet row is about to
    # disappear underneath it, and a stop request is the orderly way out.
    clear_wallet_scan_state(wallet_id)
    clear_wallet_limits(wallet_id, wallet.user)
    # After the clear, not before — clear_wallet_scan_state drops the stop flag
    # along with everything else, so setting it first would cancel this.
    request_scan_stop(wallet_id)
     # Clean up BitMail state before wiping the wallet:
    # 1. Cancel all pending requests so none linger in the admin queue.
    try:
        await cancel_all_pending_requests_for_wallet(wallet_id)
    except Exception as e:
        logger.warning(f"Could not cancel pending requests for deleted wallet {wallet_id}: {e}")

    # 2. Remove DNS records for any live BitMails (base + labeled) on this wallet.
    cf = await get_cloudflare_config()
    if cf and getattr(cf, "api_token", "") and getattr(cf, "zone_id", ""):
        hrs = []
        if (wallet.hr_address or "").strip():
            hrs.append(wallet.hr_address.strip())
        try:
            for a in await get_wallet_addresses(wallet_id):
                ahr = (a.get("hr_address") if isinstance(a, dict) else getattr(a, "hr_address", None)) or ""
                if ahr.strip():
                    hrs.append(ahr.strip())
        except Exception as e:
            logger.warning(f"Could not enumerate labeled BitMails for {wallet_id}: {e}")
        for hr in hrs:
            if "@" in hr:
                try:
                    await delete_bip353_record(cf.api_token, cf.zone_id, cf.domain, hr.split("@", 1)[0])
                    logger.info(f"Removed BitMail DNS {hr} for deleted wallet {wallet_id}")
                except Exception as e:
                    logger.warning(f"Could not remove BitMail DNS {hr} for deleted wallet {wallet_id}: {e}")
    # 3. Tango. Tell anyone mid-round before their round disappears: the rows
    #    are about to go, which frees their coins, but nothing would say so and
    #    their client would show a live round until it next reloaded and found
    #    it missing. Best effort — a push that fails must not block a deletion
    #    the user asked for.
    try:
        live = await list_live_tango_rounds_for_wallet(wallet_id)
        told = set()
        for rnd in live:
            other = (
                rnd.b_user_id if rnd.a_wallet_id == wallet_id else rnd.a_user_id
            )
            if other and other != wallet.user and other not in told:
                told.add(other)
                await _notify_tango(
                    other,
                    "Tango cancelled",
                    "The other side removed their wallet, so an unfinished "
                    "Tango is off and your coins are free again.",
                )
    except Exception as e:
        logger.warning(f"Could not announce Tango cancellations for {wallet_id}: {e}")

    await delete_silnt_wallet(wallet_id)
    await delete_utxos_for_wallet(wallet_id)
    # Connections are per user and per network, so they go with the LAST wallet
    # on that network rather than with any wallet. Checked after the delete
    # above, so the wallet being removed is not counted.
    try:
        net = getattr(wallet, "network", "") or ""
        if net and not await count_silnt_wallets_for_user_network(wallet.user, net):
            await delete_payjoin_contacts_for_user_network(wallet.user, net)
            # An advert for a mix goes with the last wallet that could honour it.
            from .crud import delete_tango_offers_for_user_network

            await delete_tango_offers_for_user_network(wallet.user, net)
    except Exception as e:
        logger.warning(f"Could not remove connections for deleted wallet {wallet_id}: {e}")
    await delete_wallet_label_addresses(wallet_id)
    # Purge records that reference this wallet by id so nothing is left orphaned:
    # its BitMail requests (else the tamper sweep keeps checking a dead wallet and
    # list_approved_bitmails returns it forever) and any admin alerts raised for it.
    try:
        await delete_bip353_requests_for_wallet(wallet_id)
        await delete_admin_alerts_for_wallet(wallet_id)
    except Exception as e:
        logger.warning(f"post-delete cleanup (bip353/alerts) failed for {wallet_id}: {e}")
    return "", HTTPStatus.NO_CONTENT


@silnt_api_router.get("/api/v1/wallet/{wallet_id}/addresses")
async def api_get_wallet_addresses(
    wallet_id: str, key_info: WalletTypeInfo = Depends(require_trusted_device)
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
    addresses = await get_wallet_addresses(wallet_id)
    return {"addresses": addresses, "max": MAX_ADDRESSES_PER_WALLET}


@silnt_api_router.post("/api/v1/wallet/{wallet_id}/addresses/preview")
async def api_preview_wallet_address(
    wallet_id: str,
    data: PreviewAddressRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")

    label_index = data.label_index
    # Only honor an explicit index if it's a real, free labeled slot. Anything
    # else — None, a reserved index (0 change / 1 legacy change), one outside the
    # always-scanned range, or an already-taken slot — falls back to the next
    # free slot, so a previewed address can never land outside the scan set (see
    # the MAX_ADDRESSES_PER_WALLET / BIP352_LABELED_ADDRESS_INDICES coupling).
    if (
        label_index is None
        or label_index not in BIP352_LABELED_ADDRESS_INDICES
        or await label_index_taken(wallet_id, label_index)
    ):
        label_index = await get_next_label_index(wallet_id)
    # Previewing a labelled address needs the scan secret (the label tweak is
    # hash(b_scan || m)) and the spend PUBLIC key — never the spend secret. This
    # used to take the secret and immediately reduce it to the public key with
    # get_spend_pub_from_secret, which put spend-capable material on the wire
    # for a read-only preview. B_spend is in the wallet's own sp_address, so
    # take it from there, exactly as the scan endpoint does. data.spend_key is
    # ignored if an older client still sends it.
    from .helpers.wallet import parse_sp_address
    try:
        _b_scan, _b_spend = parse_sp_address(wallet.sp_address)
        spend_pub_hex = _b_spend.hex()
    except Exception:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="This wallet has no usable Silent Payment address on file.",
        )
    hrp = "sp" if wallet.network == "mainnet" else "tsp"

    try:
        sp_address = generate_labeled_sp_address(
            scan_secret_hex=data.scan_secret,
            spend_pub_hex=spend_pub_hex,
            m=label_index,
            hrp=hrp,
        )
    except Exception as e:
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate address: {str(e)}",
        )
    return {
        "sp_address":  sp_address,
        "label_index": label_index,
    }


@silnt_api_router.delete("/api/v1/wallet/{wallet_id}/addresses/{address_id}")
async def api_delete_wallet_address(
    wallet_id: str,
    address_id: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
    # Clean up this address's BitMail state before deleting the row, so we don't
    # (a) orphan a pending request in the admin queue, or (b) leave a live DNS
    # record bound to an address that no longer exists.
    addr = await get_wallet_address(address_id)

    # 1. Cancel any pending BitMail request for this address.
    try:
        await cancel_pending_request_for_address(wallet_id, address_id, sp_address=(getattr(addr, "sp_address", None) if addr else None))
    except Exception as e:
        logger.warning(f"Could not cancel pending request for deleted address {address_id}: {e}")

    # 2. If the address had an approved BitMail, remove its DNS record. The
    #    approved bip353_requests row is intentionally LEFT intact: it preserves
    #    the wallet's lifetime BitMail cap and keeps the username reserved.
    hr = (addr.hr_address or "").strip() if addr else ""
    if hr and "@" in hr:
        cf = await get_cloudflare_config()
        if cf and getattr(cf, "api_token", "") and getattr(cf, "zone_id", ""):
            try:
                await delete_bip353_record(cf.api_token, cf.zone_id, cf.domain, hr.split("@", 1)[0])
                logger.info(f"Removed BitMail DNS {hr} for deleted labeled address {address_id}")
            except Exception as e:
                logger.warning(f"Could not remove BitMail DNS for deleted address {address_id}: {e}")
    await delete_wallet_label_address(address_id, wallet_id)
    return "", HTTPStatus.NO_CONTENT


@silnt_api_router.post("/api/v1/wallet/{wallet_id}/addresses")
async def api_save_generated_wallet_address(
    wallet_id: str,
    data: SaveAddressRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")

    count = await count_wallet_addresses(wallet_id)
    if count >= MAX_ADDRESSES_PER_WALLET:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"Maximum of {MAX_ADDRESSES_PER_WALLET} addresses per wallet reached.",
        )
    if await address_exists(wallet_id, data.sp_address):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="This address is already saved on this wallet. Generate a new one.",
        )
    problem = too_long("A label", data.label, LABEL_MAX)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)
    # Determine the label_index — trust server, not stale client state.
    label_index = data.label_index
    # A saved labeled address MUST land on an always-scanned index, or it would
    # silently stop being detected if later deleted (see the
    # MAX_ADDRESSES_PER_WALLET / BIP352_LABELED_ADDRESS_INDICES coupling). Unlike
    # preview, save can't regenerate the address (it has no keys) — the client's
    # sp_address is bound to its index — so an out-of-range/reserved explicit
    # index can't be safely remapped: reject it rather than persist a mismatched,
    # unscannable row.
    if label_index is not None and label_index not in BIP352_LABELED_ADDRESS_INDICES:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Invalid label index; regenerate the address and try again.",
        )
    # Auto-pick (None) or a race on an already-taken slot → next free in-range
    # slot. The cap check above guarantees a free scanned slot exists here.
    if label_index is None or await label_index_taken(wallet_id, label_index):
        label_index = await get_next_label_index(wallet_id)

    try:
        return await save_wallet_address(
            wallet_id   = wallet_id,
            sp_address  = data.sp_address,
            label       = data.label,
            label_index = label_index,
        )
    except Exception as e:
        logger.error(f"save_wallet_address failed: {e}")
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
            detail="Could not save labeled address. Please contact your administrator.",
        )    


@silnt_api_router.get(
    "/api/v1/oracle/tip",
    dependencies=[Depends(require_trusted_device)],
)
async def api_get_chain_tip(network: Optional[str] = Query(None)):
    # No silent signet fallback: a client that omits `network` (e.g. a mainnet
    # build) would otherwise get signet's tip. Require it explicitly.
    if not network:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="A `network` query parameter is required (e.g. ?network=mainnet).",
        )
    blindbit = await get_backend_config(network)
    if not blindbit.blindbit_url:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="BlindBit Oracle URL not configured.",
        )
    headers = {}
    try:
        async with httpx.AsyncClient(timeout=10.0, verify=False) as client:
            resp = await client.get(
                f"{blindbit.blindbit_url.rstrip('/')}/info", headers=headers
            )
            resp.raise_for_status()
            return resp.json()
    except Exception as e:
        raise HTTPException(
            status_code=HTTPStatus.BAD_GATEWAY,
            detail=f"Could not reach BlindBit Oracle: {str(e)}",
        )


# ── Backend config ───────────────────────────────────────────────────────────


# Said in two places — accept and A's sign — so it is one string. A routed
# change pays the instance, and only the payee can derive a BIP-352 output, so
# a client-supplied script would be one nobody checked. Refused rather than
# ignored: ignoring it would let a client believe it had chosen.
ROUTED_CHANGE_IS_OURS_TO_DERIVE = (
    "This round routes your change, so the server derives that output. "
    "Do not send a change script."
)

# Config fields no non-admin caller may read. By NAME rather than by a naming
# convention, so adding a secret and not listing it fails review rather than
# shipping quietly — the GET below hands this model to every authenticated
# user, which was harmless while nothing in it was a secret.
_REDACTED_CONFIG_FIELDS = ("tango_change_scan_secret",)


@silnt_api_router.get("/api/v1/backend/config")
async def api_get_backend_config(
    network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> BackendConfig:
    """Any authenticated user can read the blindbit endpoint (needed to trigger scan).
    Credentials (user/pass) are included so the scan proxy can use them server-side.

    EXCEPT THE SECRETS, and that exemption arrived with the first one.
    tango_change_scan_secret is the instance's Silent Payments scan key: a view
    key for the address Tango change is routed to. Returning it to every
    authenticated caller would hand each of them the ability to identify every
    coin the service has ever collected. Nothing else in this model is a
    secret today, which is exactly why handing the whole thing out was fine
    until now — so the redaction is by name, and a future secret that is not
    listed here is a leak. See _REDACTED_CONFIG_FIELDS.
    """
    cfg = await get_backend_config(network or DEFAULT_CONFIG_NETWORK)
    if is_lnbits_admin(key_info.wallet.user):
        return cfg
    return cfg.copy(update={f: "" for f in _REDACTED_CONFIG_FIELDS})


@silnt_api_router.put("/api/v1/backend/config")
async def api_update_backend_config(
    data: BackendConfig,  network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin)
) -> BackendConfig:
    """Only admin can write blindbit connection settings."""
    require_admin(key_info)

    # THE TWO TANGO CHANGE VALUES HAVE TO BE FROM THE SAME WALLET.
    #
    # An SP address carries B_scan as a public key, so the scan SECRET cannot
    # be derived from it — that is the discrete log, and if it were possible
    # Silent Payments would be worthless. The two are therefore entered
    # separately, and a mismatch is the worst kind of wrong because nothing
    # downstream notices: the output still derives, both clients still accept
    # it (they check B_spend, which is right), the round completes, and the
    # instance cannot find the coin because it would scan with a key the
    # output was never derived against. Money arrives somewhere real and
    # invisible. One scalar multiplication rules it out.
    addr = (data.tango_change_sp_address or "").strip()
    secret = (data.tango_change_scan_secret or "").strip()
    if addr and secret:
        from .helpers.tangochange import scan_key_matches

        if not scan_key_matches(addr, secret):
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=(
                    "That scan key does not belong to that Silent Payments "
                    "address. Both must come from the same wallet — otherwise "
                    "this server would derive change outputs it cannot "
                    "afterwards find."
                ),
            )
    if addr and data.tango_change_payout_enabled and not data.payout_offered(
        network or DEFAULT_CONFIG_NETWORK
    ):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                f"Tango change cannot be routed on "
                f"{network or DEFAULT_CONFIG_NETWORK} without a payout wallet "
                f"to send it from."
            ),
        )
    net = network or DEFAULT_CONFIG_NETWORK

    # REFUSED AT THE DOOR as well as at routing time. The route-time check is
    # the defence — an attacker writing the row directly never comes through
    # here — but an operator who changes the address and forgets the
    # environment would otherwise save a configuration that silently stops
    # routing, and find out from users rather than from this reply.
    if addr:
        from .helpers.appenv import silnt_env
        from .helpers.tangopayout import (
            PAYOUT_ADDRESS_PIN_ENV,
            payout_address_pin,
        )

        state, reason = payout_address_pin(
            addr, silnt_env(PAYOUT_ADDRESS_PIN_ENV)
        )
        if state == "mismatch":
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=(
                    f"This address does not match {PAYOUT_ADDRESS_PIN_ENV} in "
                    f"the server's environment. Change the environment first "
                    f"and restart, then save this — that order is what makes "
                    f"the pin worth having."
                ),
            )

    # WHAT IT WAS BEFORE, read while it still is. A change to the address
    # where routed change is paid is the one setting on this page that moves
    # other people's money, so it is announced rather than merely stored.
    was = ""
    try:
        was = ((await get_backend_config(net)).tango_change_sp_address or "").strip()
    except Exception as e:
        logger.warning(f"could not read the previous change address: {e}")

    saved = await update_backend_config(data, net)

    if addr != was:
        # Not a health transition, so not notify_service_health_change: this
        # is one event and every one of them matters.
        from .crud import send_ntfy_notification

        try:
            await send_ntfy_notification(
                title="Tango change address changed",
                message=(
                    f"The address routed Tango change is paid to on {net} was "
                    f"changed"
                    + (f" from {was}" if was else " (none was set)")
                    + (f" to {addr}." if addr else " to nothing.")
                    + " If this was not you, routed change is being paid"
                    " somewhere else."
                ),
                tags=["rotating_light"],
                priority="high",
            )
        except Exception as e:
            logger.warning(f"could not announce the change address: {e}")

    return saved


@silnt_api_router.post("/api/v1/admin/tango/change-address")
async def api_admin_tango_change_address(
    network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Make a fresh payout wallet and hand back everything needed to set it up.

    THE QUESTION THIS ANSWERS, and the one it cannot. The scan key cannot be
    derived from an address — see above. What CAN be done is generate both
    from one seed, so the operator never has to copy two values and hope they
    match.

    Returns the address, the scan key, and the MNEMONIC. Saves nothing and
    stores no spending key: the mnemonic is shown once, the operator writes it
    down, and it is the only way to ever spend what this address collects. The
    spend key derived here is discarded with the request.
    """
    require_admin(key_info)
    net = network or DEFAULT_CONFIG_NETWORK
    if not (await get_backend_config(net)).payout_offered(net):
        # NAMES THE ORDER, because there is one and it is not obvious: the
        # payout wallet has to be configured before an address to collect into
        # is worth generating, since off mainnet it is the wallet that decides
        # whether this chain can pay out at all.
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                f"Tango change payouts are not available on {net} from the "
                f"configured payout wallet. Save a payout wallet for {net} "
                f"first — off mainnet that means an NWC connection to a "
                f"wallet on {net}, since an LNbits wallet on this server "
                f"cannot be asked which chain it runs on."
            ),
        )
    mnemo = Mnemonic("english").generate(strength=128)
    sp_address, scan_key, _spend_key = await generate_silent_wallet_address(
        mnemo, "", net
    )
    # Belt and braces: if these two did not match, the config save would refuse
    # them and the operator would be left with a mnemonic for nothing.
    from .helpers.tangochange import scan_key_matches

    if not scan_key_matches(sp_address, scan_key):
        logger.error("generated Tango change address and scan key disagree")
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
            detail="Could not generate a payout address.",
        )
    return {
        "sp_address": sp_address,
        "scan_secret": scan_key,
        "mnemonic": mnemo,
        "network": net,
    }


# ── Scanning ──────────────────────────────────────────────────────────────────


@silnt_api_router.get(
    "/api/v1/utxos",
    description="Fetch UTXOs from blindbit",
    dependencies=[Depends(require_trusted_device)],
)
async def api_get_utxos(
    wallet_id: str = Query(...), key_info: WalletTypeInfo = Depends(require_trusted_device)
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
    utxos = await get_utxos_for_wallet(wallet_id)
    # Which coins a live Tango is holding. The server refuses to spend these
    # either way; saying so here is what lets a coin list show it as held
    # rather than offering it and failing at the end.
    from .helpers.tango import outpoint_key

    reserved = await get_reserved_tango_outpoints(key_info.wallet.user)
    out = []
    for u in utxos:
        d = u.dict()
        d["tango_reserved"] = outpoint_key(d["txid"], d["vout"]) in reserved
        out.append(d)
    return {"utxos": out}


@silnt_api_router.post("/api/v1/wallet/{wallet_id}/scan")
async def api_scan_wallet(
    wallet_id: str,
    data: ScanWalletRequest,
    request: Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist.")
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")

    # Enforce min scan height
    blindbit = await get_backend_config(wallet.network)
    min_height = blindbit.min_scan_height or 0

    requested_from = data.from_height if data.from_height is not None else wallet.last_height
    if min_height > 0 and requested_from < min_height:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                f"Scanning below block {min_height} is disabled on this server. "
                f"Requested start height was {requested_from}."
            ),
        )

    # Estimate block count for budget check
    # Use chain tip as fallback if to_height not given
    to_height_est = data.to_height
    if to_height_est is None:        
        oracle = BlindBitOracleClient(base_url=blindbit.blindbit_url)
        to_height_est = await oracle.get_chain_tip()
    estimated_blocks = max(1, to_height_est - requested_from)

    client_ip = request.client.host if request.client else "unknown"

    # Rate limit check (raises 429 if any limit exceeded)
    check_scan_allowed(
        user_id=key_info.wallet.user,
        wallet_id=wallet_id,
        ip=client_ip,
        estimated_blocks=estimated_blocks,
    )
    user_id = key_info.wallet.user

    # Scanning only needs the scan key + the spend PUBLIC key. Derive the spend
    # pubkey from the wallet's own sp_address (exactly like the background
    # scanner) instead of accepting the spend secret — a scan can then never
    # carry spend-capable material. data.spend_key is ignored if present.
    from .helpers.wallet import parse_sp_address
    try:
        _, _b_spend = parse_sp_address(wallet.sp_address)
        spend_pub_hex = _b_spend.hex()
    except Exception:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Wallet has no valid Silent Payments address to scan.",
        )

    async def _run_scan():
        result = None
        try:
            result = await scan_wallet(
                wallet_id=wallet_id,
                scan_secret_hex=data.scan_secret,
                spend_pub_hex=spend_pub_hex,
                from_height=data.from_height,
                to_height=data.to_height,
            )
            # Notify on any newly-found coins, not just when the background sweep
            # is the finder. Opening the app triggers this interactive scan, which
            # usually beats the 30-min sweep — so without this, an app-open find
            # would never notify. The client shows it as an in-app banner (app in
            # foreground) via the FCM onMessage handler.
            #
            # utxos_incoming, NOT utxos_found: a send that leaves change creates
            # a new UTXO in this wallet, and this used to announce it as
            # "Payment received". Sending money and being told you received some
            # is worse than saying nothing — it reads as a payment from
            # somebody else, and there is no way to tell from the banner that it
            # is your own change. See helpers/scan.is_own_change.
            new_found = (result or {}).get("utxos_incoming", 0) if isinstance(result, dict) else 0
            if new_found > 0:
                await _notify_payment_found(wallet, new_found, (result or {}).get("amount_incoming"))
            # Name any Tango coins this scan just turned up, while it is still
            # the moment they appeared. The send guard reads labels, so an
            # unlabelled share is one the guard cannot refuse — see
            # run_tango_labelling.
            try:
                await run_tango_labelling()
            except Exception as e:
                logger.warning(f"tango labelling after scan of {wallet_id}: {e}")
        # _mark_scan_failed used to be called here and DID NOT EXIST, so every
        # one of these handlers raised NameError instead of releasing the scan.
        # The wallet was left reporting active=True in memory for the lifetime
        # of the process: the app polled a scan that was not running, the
        # background sweep skipped the wallet, and — because ids are reproducible
        # from the seed — deleting and re-importing the same phrase inherited the
        # stuck flag and could never scan again. scan_wallet now clears the flag
        # itself; these calls are the explicit belt to that braces.
        except ValueError as e:
            logger.error(f"Scan value error for {wallet_id}: {e}"); mark_scan_inactive(wallet_id)
        except RuntimeError as e:
            logger.error(f"Scan runtime error for {wallet_id}: {e}"); mark_scan_inactive(wallet_id)
        except Exception as e:
            logger.error(f"Scan unexpected error for {wallet_id}: {e}", exc_info=True); mark_scan_inactive(wallet_id)
        finally:
            actual = (result or {}).get("blocks_scanned") if isinstance(result, dict) else None
            mark_scan_finished(
                user_id, wallet_id,
                actual_blocks=actual,
                estimated_blocks=estimated_blocks,
            )

    asyncio.create_task(_run_scan())
    return {"started": True}    

@silnt_api_router.post("/api/v1/wallet/{wallet_id}/scan/stop")
async def api_stop_scan(
    wallet_id: str, key_info: WalletTypeInfo = Depends(require_trusted_device)
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist.")
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
    request_scan_stop(wallet_id)
    # Charge only for blocks actually scanned so far, and clear the per-wallet
    # cooldown so the user can immediately retry (e.g. fix the range and rescan).
    actual = get_scan_progress(wallet_id).get("current", 0)
    # Report it stopped now rather than at the next batch boundary. This is also
    # the only way out of a wallet whose active flag outlived the scan behind it:
    # without it, Stop does nothing for a scan that is not running, and the
    # wallet stays unscannable until LNbits restarts. A scan that IS still
    # running exits at its next batch and writes the same thing again; the
    # concurrency limit and the cooldown keep a second one from overlapping it.
    mark_scan_inactive(wallet_id)
    mark_scan_finished(
        key_info.wallet.user, wallet_id,
        actual_blocks=actual,
        estimated_blocks=None,         # not reconciling here; just reset cooldown
        reset_wallet_cooldown=True,
    )
    return {"status": "stop requested"}


# ── Background scanning (opt-in "Remote Scanner") ─────────────────────────────
# Opting in uploads ONLY the wallet's scan key (detection capability) so the
# server can keep the wallet caught up on a timer while the user is away. The
# spend key is never uploaded; the background scanner derives the spend PUBLIC
# key from the wallet's sp_address. Disabling deletes the key from the server.

async def _get_owned_wallet(wallet_id: str, key_info: WalletTypeInfo):
    """The wallet, or a refusal. The ONLY way a handler should resolve a
    caller-supplied wallet id.

    SOMEBODY ELSE'S WALLET IS 404, NOT 403, and that is not cosmetic here.
    A wallet id is `"sp" + sha256(f"{network}:{sp_address}")[:20]`
    (api_wallet_create), and an SP address is PUBLISHED — handing it out is
    the entire product. So anyone who has ever been paid by a user can compute
    that user's wallet id with two lines of Python.

    Against a derivable id, 403 is an existence oracle: it answers "is this SP
    address registered on this instance, and does it belong to someone else"
    for any address an attacker cares to try. 404 for both cases answers
    nothing. A legitimate client never sees either code — it only ever asks
    for its own wallets — so there is no diagnostic value being given up.
    """
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet or wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist.")
    return wallet


@silnt_api_router.get("/api/v1/wallet/{wallet_id}/background-scan")
async def api_background_scan_status(
    wallet_id: str, key_info: WalletTypeInfo = Depends(require_trusted_device)
):
    from .crud import is_background_scan_enabled
    await _get_owned_wallet(wallet_id, key_info)
    return {"enabled": await is_background_scan_enabled(wallet_id)}


@silnt_api_router.put("/api/v1/wallet/{wallet_id}/background-scan")
async def api_background_scan_enable(
    wallet_id: str,
    data: BackgroundScanData,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    import coincurve
    from .crud import enable_background_scan
    from .helpers.wallet import parse_sp_address

    wallet = await _get_owned_wallet(wallet_id, key_info)
    sk = (data.scan_secret or "").strip().lower()
    try:
        sk_bytes = bytes.fromhex(sk)
        assert len(sk_bytes) == 32
    except Exception:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="scan_secret must be a 32-byte hex string.",
        )
    # Safety: the uploaded key must actually be THIS wallet's scan key (its public
    # key must match the B_scan in the wallet's sp_address). Rejects a wrong/typo'd
    # key that would silently scan nothing.
    try:
        b_scan_from_key = coincurve.PublicKey.from_secret(sk_bytes).format(compressed=True)
        b_scan_from_addr, _ = parse_sp_address(wallet.sp_address)
    except Exception:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Invalid scan key.")
    if b_scan_from_key != b_scan_from_addr:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="scan key does not match this wallet.",
        )
    await enable_background_scan(wallet_id, sk)
    return {"enabled": True}


@silnt_api_router.delete("/api/v1/wallet/{wallet_id}/background-scan")
async def api_background_scan_disable(
    wallet_id: str, key_info: WalletTypeInfo = Depends(require_trusted_device)
):
    from .crud import disable_background_scan
    await _get_owned_wallet(wallet_id, key_info)
    await disable_background_scan(wallet_id)
    return {"enabled": False}


@silnt_api_router.delete("/api/v1/background-scan/all")
async def api_background_scan_disable_all(
    key_info: WalletTypeInfo = Depends(require_trusted_device)
):
    """Revoke server-side background scanning for ALL of the user's wallets in one
    call. Used by the mobile duress action so a coerced unlock also removes the
    uploaded scan key from the server."""
    from .crud import disable_all_background_scans_for_user
    await disable_all_background_scans_for_user(key_info.wallet.user)
    return {"ok": True}


# ── Push notification device tokens (FCM) ─────────────────────────────────────
@silnt_api_router.post("/api/v1/fcm/token")
async def api_register_fcm_token(
    data: FcmTokenData, key_info: WalletTypeInfo = Depends(require_trusted_device)
):
    from .crud import register_fcm_token
    tok = (data.token or "").strip()
    if not tok:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="token is required.")
    await register_fcm_token(key_info.wallet.user, tok)
    return {"ok": True}


@silnt_api_router.delete("/api/v1/fcm/token")
async def api_unregister_fcm_token(
    data: FcmTokenData, key_info: WalletTypeInfo = Depends(require_trusted_device)
):
    from .crud import remove_fcm_token
    tok = (data.token or "").strip()
    if tok:
        await remove_fcm_token(tok)
    return {"ok": True}


@silnt_api_router.post("/api/v1/fcm/test")
async def api_test_fcm(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Send a diagnostic push to this user's registered devices and report the
    outcome. Lets the user verify the whole FCM pipeline (credentials on the
    server + a registered device token) without waiting for a real payment and
    the 30-min background sweep. The returned report says exactly why nothing
    arrived if it didn't."""
    from .crud import list_fcm_tokens_for_user
    from .helpers.fcm import send_fcm_report

    tokens = await list_fcm_tokens_for_user(key_info.wallet.user)
    report = await send_fcm_report(
        tokens,
        "WhiSPa test notification",
        "If you can see this, push notifications are working.",
        {"type": "test"},
    )
    return report


class MempoolNotConfigured(Exception):
    """No mempool/esplora URL for this wallet's network."""


async def check_send_confirmation(wallet, txid: str):
    """
    Has this wallet's outgoing send confirmed? One txid status lookup — NOT a
    scan, and no key material involved.

    On confirmation, finalize: flip this tx's inputs from 'unconfirmed_spent' to
    'spent' and persist the recomputed balance. That transition is also what
    clears the wallet's "pending" badge, so this is the single place both the
    client poll and the background sweep go through.

    Returns (confirmed, block_height, balance).
    """
    cfg = await get_backend_config(wallet.network)
    mempool = (cfg.mempool_url or "").rstrip("/")
    if not mempool:
        raise MempoolNotConfigured(wallet.network)

    confirmed = False
    block_height = None
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(f"{mempool}/api/tx/{txid}/status")
        if r.status_code == 200:
            # A 200 whose body is not the JSON we asked for is an interposed
            # error page, not a status — treated like a non-200 rather than
            # raising, because it says exactly as much: nothing about this tx.
            # It stays a warning: the difference matters when someone is asking
            # why a confirmed send still reads as pending.
            try:
                st = r.json()
            except ValueError:
                logger.warning(
                    f"[silnt] tx status for {txid}: 200 from {mempool} with a "
                    f"non-JSON body ({r.headers.get('content-type')})"
                )
                st = {}
            confirmed = bool(st.get("confirmed"))
            block_height = st.get("block_height")

    if confirmed:
        await mark_utxos_confirmed_spent_by_tx(wallet.id, txid)
        new_balance = await get_wallet_unspent_balance(wallet.id)
        await update_balance(wallet.id, new_balance)
    else:
        new_balance = await get_wallet_unspent_balance(wallet.id)

    return confirmed, block_height, new_balance


async def _notify_payment_found(wallet, new_found: int, amount_sats) -> None:
    """Best-effort push when a scan finds new funds.

    Deliberately GENERIC for privacy: an FCM 'notification' message has its
    title, body and data pass through Google in plaintext (that's how Android
    displays it while the app is closed). So we intentionally omit the amount,
    wallet name and count — the sensitive financial metadata — and leave only
    "a payment arrived". The exact amount is shown ONLY inside the app: the
    in-app banner is composed locally from scan data and never traverses FCM.
    (`new_found`/`amount_sats` are kept in the signature for callers but are
    intentionally NOT put into the message.)

    No-op if push isn't configured or the user has no registered device."""
    try:
        from .crud import list_fcm_tokens_for_user
        from .helpers.fcm import send_fcm

        tokens = await list_fcm_tokens_for_user(wallet.user)
        if not tokens:
            return
        await send_fcm(
            tokens,
            "Payment received",
            "You've received a new payment. Open WhiSPa to view.",
            {"type": "payment"},
        )
    except Exception as e:
        logger.warning(f"payment-found push failed for {getattr(wallet, 'id', '?')}: {e}")


async def _notify_send_confirmed(user_id: str) -> None:
    """Best-effort push when a user's outgoing send gets its first confirmation.

    Generic on purpose, for the same reason as _notify_payment_found: an FCM
    notification message passes title, body and data through Google in
    plaintext so Android can display it while the app is closed. The amount,
    the wallet and the txid are all financial metadata, so none of them go in.
    The app composes the detailed version locally.

    No-op if push isn't configured or the user has no registered device."""
    try:
        from .crud import list_fcm_tokens_for_user
        from .helpers.fcm import send_fcm

        tokens = await list_fcm_tokens_for_user(user_id)
        if not tokens:
            return
        await send_fcm(
            tokens,
            "Payment confirmed",
            "Your payment has its first confirmation. Open WhiSPa to view.",
            {"type": "send_confirmed"},
        )
    except Exception as e:
        logger.warning(f"send-confirmed push failed for user {user_id}: {e}")


async def run_send_confirmation_checks() -> int:
    """
    Confirm outstanding sends across all wallets and push on the first
    confirmation. Returns how many newly confirmed.

    Runs for EVERY wallet with a pending send, not just background-scan opt-ins:
    this needs no scan key, only a public txid lookup, so there is nothing extra
    to consent to. It is also what makes the notification work with the app
    closed — the in-app watcher only runs while the app is open.

    Dedup is structural rather than a flag: confirming flips the inputs to
    'spent', so the send drops out of the pending list and cannot be announced
    twice.
    """
    confirmed_count = 0
    try:
        from .crud import list_pending_send_txs

        pending = await list_pending_send_txs()
    except Exception as e:
        logger.warning(f"[silnt] could not list pending sends: {e}")
        return 0

    for row in pending:
        try:
            wallet = await get_silnt_wallet(row["wallet_id"])
            if not wallet:
                continue
            confirmed, _height, _balance = await check_send_confirmation(wallet, row["txid"])
            if confirmed:
                confirmed_count += 1
                await _notify_send_confirmed(row["user_id"])
        except MempoolNotConfigured:
            continue          # network not set up; nothing to do for this wallet
        except Exception as e:
            # One bad tx must not stop the sweep for everyone else.
            logger.warning(
                f"[silnt] send confirmation check failed for {row.get('txid')}: "
                f"{_exc_text(e)}"
            )
    return confirmed_count


# How often to poll each active network's chain tip for a new block. A sweep is
# triggered as soon as the tip advances, so a received payment is detected within
# ~a block instead of waiting out the full interval.
BACKGROUND_SCAN_POLL_SECONDS = 60
# Safety-net: sweep at least this often even if no new block was observed (covers
# newly opted-in wallets, missed tip updates, and server restarts).
BACKGROUND_SCAN_INTERVAL_SECONDS = 1800  # 30 min


async def background_tip_advanced(last_tip_by_network: dict) -> bool:
    """Poll each active network's chain tip once and report whether a new block
    has appeared since the previous check. Updates ``last_tip_by_network`` in
    place. Cheap enough to call every minute — one tip request per network with
    opted-in wallets, not one per wallet. Never raises."""
    advanced = False
    try:
        from .crud import list_background_scan_networks

        networks = await list_background_scan_networks()
    except Exception as e:
        logger.warning(f"background tip check: could not list networks: {e}")
        return False

    for net in networks:
        try:
            blindbit = await get_backend_config(net)
            if not blindbit.blindbit_url:
                continue
            oracle = BlindBitOracleClient(base_url=blindbit.blindbit_url)
            tip = await oracle.get_chain_tip()
            if not tip:
                continue
            if int(tip) > int(last_tip_by_network.get(net, 0)):
                last_tip_by_network[net] = int(tip)
                advanced = True
        except Exception as e:
            logger.warning(f"background tip check failed for {net}: {e}")
    return advanced


async def run_background_scans() -> None:
    """One sweep: catch up every opted-in wallet to the chain tip. Stores no
    spend key — derives the spend PUBLIC key from each wallet's sp_address."""
    from .crud import (
        list_background_scan_wallet_ids,
        get_background_scan_secret,
    )
    from .helpers.wallet import parse_sp_address

    wallet_ids = await list_background_scan_wallet_ids()
    for wid in wallet_ids:
        try:
            wallet = await get_silnt_wallet(wid)
            if not wallet:
                continue
            # Don't collide with a user-initiated scan already in flight.
            if get_scan_progress(wid).get("active"):
                continue
            blindbit = await get_backend_config(wallet.network)
            if not blindbit.blindbit_url:
                continue
            oracle = BlindBitOracleClient(base_url=blindbit.blindbit_url)
            tip = await oracle.get_chain_tip()
            if not tip:
                continue
            birth = int(wallet.last_height or 0)
            last_scan = int(wallet.last_scan_height or 0)
            covered = max(last_scan, birth)
            if covered >= tip:
                continue  # already caught up
            scan_secret = await get_background_scan_secret(wid)
            if not scan_secret:
                continue
            _, b_spend = parse_sp_address(wallet.sp_address)
            resume = last_scan + 1 if last_scan > birth else birth
            logger.info(f"Background scan {wid}: blocks {resume}–{tip}")
            result = await scan_wallet(
                wallet_id=wid,
                scan_secret_hex=scan_secret,
                spend_pub_hex=b_spend.hex(),
                from_height=resume,
                to_height=tip,
            )
            # utxos_incoming, not utxos_found — this wallet's own change is a
            # find and not a payment to it. See the interactive scan above.
            new_found = (result or {}).get("utxos_incoming", 0)
            if new_found > 0:
                await _notify_payment_found(
                    wallet, new_found, (result or {}).get("amount_incoming")
                )
        except Exception as e:
            logger.warning(f"Background scan failed for {wid}: {e}")
            continue


# BIP353
@silnt_api_router.get("/api/v1/bip353/resolve")
async def api_resolve_bip353(
    address: str = Query(
        ..., description="BIP353 address in email format, e.g. alice@domain.com"
    ),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> dict:
    # Legacy-shaped `result` so builds that predate tsp= do not call a correct
    # record tampering; see helpers/bip321.py::client_resolve_shape.
    return client_resolve_shape(await asyncio.to_thread(bip353_resolve, address.strip()))


@silnt_api_router.get("/api/v1/bip353/available")
async def api_bip353_available(
    username: str = Query(..., description="Desired BitMail username (no domain)"),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> dict:
    """
    Live availability check for a BitMail username, used by clients before
    submitting a request. Applies the same rules as api_create_bip353_request:
    format, reserved list, already-approved, and existing DNS record.
    Returns {available: bool, reason: 'invalid'|'reserved'|'taken'|None}.
    """
    u = (username or "").strip().lower()
    if not USERNAME_PATTERN.match(u):
        return {"available": False, "reason": "invalid"}
    if u in RESERVED_USERNAMES:
        return {"available": False, "reason": "reserved"}
    if await is_username_taken(u):
        return {"available": False, "reason": "taken"}
    try:
        _cf = await get_cloudflare_config()
        if _cf and _cf.domain and _bip353_exists_in_dns(u, _cf.domain):
            return {"available": False, "reason": "taken"}
    except Exception:
        # A DNS/config hiccup shouldn't block the check — the authoritative
        # validation still runs on submit in api_create_bip353_request.
        pass
    return {"available": True, "reason": None}
    

# Transactions
@silnt_api_router.post(
    "/api/v1/tx/prepare", dependencies=[Depends(require_trusted_device_admin)]
)
async def api_prepare_transaction(
    data: PrepareTxRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Everything needed to build a send, with no key material either way.

    The client takes this, derives its outputs and signs on the device
    (src/services/spSign.ts), then posts the finished tx_hex to /tx/broadcast.
    That removes the only remaining reason to send a spend key: /tx/build.

    What stays here is the work that needs the server's DATA rather than the
    user's secret — the eligibility check and the BitMail tampering guard, both
    shared with /tx/build through helpers/send_guards.py so the two cannot
    drift. The arithmetic is _compute_amounts, the same function the builder
    calls, so the fee the client signs is the fee quoted here.
    """
    wallet = await get_silnt_wallet(data.wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")

    rows = await validate_spendable_utxos(
        data.wallet_id,
        data.utxos,
        bool(get_scan_progress(data.wallet_id).get("active")),
    )
    # A coin a live Tango is holding is not spendable here either. Without
    # this, the send succeeds and the round dies at its last step.
    await _refuse_tango_reserved(key_info.wallet.user, data.utxos)
    recipient = await resolve_recipient(data.recipient, wallet.network)

    # The client only implements the Silent Payments derivation. Every other
    # address type is turned into a scriptPubKey here, where the conversion
    # already exists and needs no secret.
    is_sp = recipient.startswith("sp1") or recipient.startswith("tsp1")
    recipient_script = None
    if not is_sp:
        try:
            recipient_script = bytes(
                script.address_to_scriptpubkey(recipient).data
            ).hex()
        except Exception as e:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=f"Invalid recipient address: {e}",
            )

    utxos = [
        {
            "txid": r["txid"],
            "vout": r["vout"],
            "amount": r["amount"],
            "pub_key": r["pub_key"],
            "priv_key_tweak": r["priv_key_tweak"],
        }
        for r in rows
    ]

    try:
        # The recipient's output is sized from its real script. A Silent
        # Payments recipient has none yet — the client derives it — but it is
        # always P2TR, which is what _compute_amounts assumes when given None.
        total_input, fee, change, vsize = _compute_amounts(
            utxos,
            data.amount,
            data.fee_rate,
            bytes.fromhex(recipient_script) if recipient_script else None,
        )
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))

    return {
        "recipient": recipient,
        "recipient_script": recipient_script,
        "is_silent_payment": is_sp,
        "network": wallet.network,
        "utxos": utxos,
        "amount": data.amount,
        "fee": fee,
        "change": change,
        "vsize": vsize,
        "total_input": total_input,
        "fee_rate": data.fee_rate,
    }


@silnt_api_router.post(
    "/api/v1/tx/broadcast", dependencies=[Depends(require_trusted_device_admin)]
)
async def api_broadcast_transaction(
    data: BroadcastTxRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    try:
        # The check /tx/prepare and /tx/build both have, and this one did not.
        # Without it a caller could pass somebody else's wallet_id with any
        # `spent_outpoints` and have mark_utxos_spent_by_tx below write
        # `unconfirmed_spent` over their coins: the balance drops and the send
        # path excludes them until a rescan reconciles. Not theft — the coins
        # cannot be signed away — but a denial of funds against a wallet the
        # caller has no relationship with.
        _bwallet = await _get_owned_wallet(data.wallet_id, key_info)
        blindbit = await get_backend_config(_bwallet.network)
        base = (blindbit.mempool_url or "https://mempool.space").rstrip("/")
        mempool_url = f"{base}/api/tx"

        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                mempool_url, content=data.tx_hex, headers={"Content-Type": "text/plain"}
            )
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=HTTPStatus.BAD_GATEWAY,
                    detail=f"Broadcast failed: {resp.text}",
                )

            txid = resp.text.strip()

            # ── Mark the spent inputs immediately so Activity shows the Sent tx
            #    without waiting for a rescan. Use the exact outpoints the client
            #    sent; this is keyed on (txid, vout), so it never over-marks.
            if data.wallet_id and data.spent_outpoints:
                # data.spent_outpoints is a list of {txid, vout} models/dicts.
                input_outpoints = [
                    (op.txid, op.vout) if hasattr(op, "txid") else (op["txid"], op["vout"])
                    for op in data.spent_outpoints
                ]
                marked = await mark_utxos_spent_by_tx(
                    wallet_id=data.wallet_id,
                    input_outpoints=input_outpoints,
                    spending_txid=txid,
                )
                logger.info(
                    f"Broadcast {txid}: marked {marked} input UTXO(s) unconfirmed_spent"
                )
            else:
                logger.warning(
                    f"Broadcast {txid}: no spent_outpoints supplied; the Sent tx "
                    f"will only appear in Activity after the next rescan"
                )

            # Remember who was paid, now that they actually have been. Moved
            # here from /tx/build, which no longer sees every send — and which
            # recorded a contact for a transaction that might never go out.
            # Best-effort: a contact that fails to save must not turn a
            # broadcast payment into an error the user reads as "it didn't go".
            if data.recipient:
                try:
                    await touch_sp_contact(
                        key_info.wallet.user, data.recipient.strip(), _bwallet.network
                    )
                except Exception as e:
                    logger.warning(
                        f"could not record sp contact after broadcast: {_exc_text(e)}"
                    )

            return {"txid": txid}

    except HTTPException:
        raise
    # Timeout first: httpx.TimeoutException is itself a TransportError, so the
    # broader clause below would otherwise swallow it and lose the distinction.
    except httpx.TimeoutException:
        raise HTTPException(
            status_code=HTTPStatus.GATEWAY_TIMEOUT, detail="mempool.space timed out"
        )
    # Was ConnectError alone, which left a read error, a protocol error or a
    # proxy failure to surface as a 500 with a traceback. They all mean the
    # same thing to the caller — the transaction did not go out, and nothing
    # has been marked spent, because that happens after the txid comes back.
    except httpx.TransportError as exc:
        # The type goes to the log, not to the user: "ProxyError" tells an
        # operator which leg failed and tells whoever is sending coins nothing.
        logger.warning(f"broadcast to {base} failed: {_exc_text(exc)}")
        raise HTTPException(
            status_code=HTTPStatus.BAD_GATEWAY,
            detail=f"Could not connect to {base}",
        )


@silnt_api_router.get("/api/v1/config")
async def api_get_config(
    network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> dict:
    # No silent signet fallback: require the client's network explicitly so a
    # mainnet build can't be served signet's min_scan_height / dust threshold.
    if not network:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="A `network` query parameter is required (e.g. ?network=mainnet).",
        )
    blindbit = await get_backend_config(network)
    config = Config()
    # Per-network count so the UI's "wallets used" matches the per-network create
    # limit enforced in api_wallet_create.
    current  = await count_silnt_wallets(key_info.wallet.user, network)
    return {
        # mempool_endpoint stays for clients already in the field that read it
        # to build explorer links; explorer_endpoint is what new ones should
        # use. They differ only once an admin points mempool_url at a private
        # instance, which is exactly when an old client would start producing
        # links nobody can open — nothing can be done about an APK already
        # installed, but the key must not be repurposed underneath it.
        "mempool_endpoint": blindbit.mempool_url or "https://mempool.space",
        "explorer_endpoint": blindbit.explorer_base(),
        "sats_denominated": config.sats_denominated,
        "network": config.network,
        "min_scan_height":   blindbit.min_scan_height or 0,
        "wallet_count":         current,
        "dust_threshold_sats": blindbit.dust_threshold_sats or 5000
    }

@silnt_api_router.get("/api/v1/blocks/indexed-range")
async def api_indexed_range(
    network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> dict:
    """How far back a rescan can reach, as HEIGHTS AND DATES.

    The phone's rescan chooser asks the user when, and the honest floor on
    "when" is the oldest block the oracle has indexed — not a fixed number of
    days. A date below `min_scan_height` is refused by the scan endpoint with a
    400, and one just above it reads blocks the oracle cannot answer for, which
    comes back as a scan gap rather than as an answer. So the client is told
    both ends and offers nothing outside them.

    `min_time` and `tip_time` are best-effort: a client that gets 0 for either
    falls back to offering the last week, which is the one span it can estimate
    from the tip without asking anything.
    """
    if not network:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="A `network` query parameter is required (e.g. ?network=mainnet).",
        )
    from .helpers.scan import get_block_time

    cfg = await get_backend_config(network)
    min_height = int(cfg.min_scan_height or 0)
    oracle = BlindBitOracleClient(base_url=cfg.blindbit_url)
    try:
        tip = int(await oracle.get_chain_tip() or 0)
    except Exception as e:
        logger.warning(f"indexed-range: no chain tip for {network}: {e}")
        tip = 0
    mempool = cfg.mempool_url or "https://mempool.space"
    return {
        "min_height": min_height,
        "min_time": await get_block_time(mempool, min_height) if min_height else 0,
        "tip": tip,
        "tip_time": await get_block_time(mempool, tip) if tip else 0,
    }


@silnt_api_router.get("/api/v1/blocks/height-at")
async def api_height_at(
    ts: int = Query(..., description="Unix seconds. The client sends a moment, "
                                    "not a date, so the timezone stays its own."),
    network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> dict:
    """The first indexed block at or after `ts`.

    LOOKED UP, not estimated. Ten minutes a block is good enough to turn a
    few days into a height off the tip, and useless over years: at a planning
    rate of nine minutes, five years back overshoots by about five months,
    which for a seven-day window is the wrong window rather than a rounding
    error. helpers/blocktime.py bisects the explorer's timestamps instead —
    twenty-odd probes on mainnet, cached, for an action somebody took on
    purpose.

    The answer is clamped into the indexed range, and `clamped` says so, so a
    client can tell "this is your date" from "this is as far back as there is".
    """
    if not network:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="A `network` query parameter is required (e.g. ?network=mainnet).",
        )
    from .helpers.blocktime import clamp, height_at
    from .helpers.scan import get_block_time

    cfg = await get_backend_config(network)
    min_height = int(cfg.min_scan_height or 0) or 1
    oracle = BlindBitOracleClient(base_url=cfg.blindbit_url)
    try:
        tip = int(await oracle.get_chain_tip() or 0)
    except Exception as e:
        raise HTTPException(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            detail="The chain tip is not available right now.",
        ) from e
    if not tip or tip < min_height:
        raise HTTPException(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            detail="The indexed range is not available right now.",
        )

    mempool = cfg.mempool_url or "https://mempool.space"

    async def _bt(h: int) -> int:
        return await get_block_time(mempool, h)

    found = await height_at(int(ts), min_height, tip, _bt)
    if found is None:
        # A probe the explorer could not answer. Refused rather than
        # estimated: a window in the wrong place reports "nothing found" about
        # blocks it never read, which is the failure the rescan exists to undo.
        raise HTTPException(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            detail="Could not read block times from the explorer. Try again shortly.",
        )
    height = clamp(found, min_height, tip)
    return {
        "height": height,
        "block_time": await _bt(height),
        "clamped": height != found,
        "min_height": min_height,
        "tip": tip,
    }


@silnt_api_router.get(
    "/api/v1/wallet/{wallet_id}/scan/progress",
)
async def api_scan_progress(
    wallet_id: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    # Reported another wallet's scan state to anyone with an account: the
    # height it has reached, how much it has found, whether it has a gap.
    # Less than the GET above returns, and the same missing check.
    await _get_owned_wallet(wallet_id, key_info)
    return get_scan_progress(wallet_id)


# ── GET Cloudflare config (admin only) ───────────────────────────────────────
@silnt_api_router.get("/api/v1/cloudflare/config")
async def api_get_cloudflare_config(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> CloudflareConfig:
    cf = await get_cloudflare_config()
    # Backfill domain if credentials are present but domain is missing
    # (e.g. config saved before the domain field existed)
    if cf.api_token and cf.zone_id and not cf.domain:
        try:
            cf.domain = await get_zone_domain(cf.api_token, cf.zone_id)
            await update_cloudflare_config(cf)
        except Exception:
            pass
    return cf


# ── PUT Cloudflare config (admin only) ───────────────────────────────────────
@silnt_api_router.put("/api/v1/cloudflare/config")
async def api_update_cloudflare_config(
    data: CloudflareConfig,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> CloudflareConfig:
    require_admin(key_info)
    # Verify token + zone by fetching domain — also auto-populates data.domain
    if data.api_token and data.zone_id:
        try:
            data.domain = await get_zone_domain(data.api_token, data.zone_id)
        except Exception as e:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=f"Could not verify Cloudflare zone: {str(e)}",
            )
    else:
        data.domain = ""
    return await update_cloudflare_config(data)


# ── POST setup BIP-353 for a wallet via Cloudflare ───────────────────────────
@silnt_api_router.post("/api/v1/wallet/{wallet_id}/bip353/setup")
async def api_setup_bip353(
    wallet_id: str,
    data: SetupBip353Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
    # THIS PUBLISHES A BITMAIL WITHOUT THE APPROVAL QUEUE, so it is the operator's
    # alone (2026-12-01). It was open to any signed-in user, who could claim a
    # reserved or taken name, overwrite another user's record (Cloudflare "updates"
    # a record that already exists), and leave no request row for Admin to show.
    # Users ask through POST /bip353/request.
    require_admin(key_info)

    # Reject if wallet already has BIP-353 — users must remove first, then create
    if wallet.hr_address:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"Wallet already has BIP-353 address: {wallet.hr_address}. "
            "Remove it first before creating a new one.",
        )
    # Validate username format
    if not re.match(r"^[a-zA-Z0-9._-]+$", data.username):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Username must contain only letters, numbers, dots, hyphens, underscores.",
        )

    cf = await get_cloudflare_config()
    if not cf.api_token or not cf.zone_id:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Cloudflare API not configured. Ask your administrator to set it up.",
        )
    # Never overwrite: a name that is taken, reserved or already published is not
    # this call's to take, whoever is asking.
    uname_l = data.username.lower()
    if (
        uname_l in RESERVED_USERNAMES
        or await is_username_taken(uname_l)
        or (cf.domain and _bip353_exists_in_dns(uname_l, cf.domain))
    ):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="That BitMail username is already taken or reserved.",
        )

    # The request row comes FIRST: the publisher writes nothing without one.
    direct = await create_bip353_request(
        user_id=wallet.user, wallet_id=wallet_id, sp_address=wallet.sp_address,
        requested_username=uname_l, message="Published directly by an admin.",
        address_id=None,
    )
    await set_bip353_final_username(direct.id, uname_l)
    try:
        result = await create_bip353_record(
            api_token=cf.api_token,
            zone_id=cf.zone_id,
            domain=cf.domain,
            username=uname_l,
            sp_address=wallet.sp_address,
            ttl=data.ttl,
            request_id=direct.id,
        )
    except Exception as e:
        # Nothing was published, so the row must not hold the name or burn the
        # address's one BitMail.
        await update_bip353_request_status(
            req_id=direct.id, status="cancelled", processed_by=wallet.user,
            reject_reason="publish failed",
        )
        if isinstance(e, CloudflareError):
            raise HTTPException(status_code=HTTPStatus.BAD_GATEWAY, detail=str(e))
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail=str(e))

    await update_hr_address(wallet_id, result["hr_address"])
    await update_bip353_request_status(
        req_id=direct.id, status="approved", processed_by=wallet.user,
        final_username=uname_l,
    )
    logger.warning(
        f"BitMail published directly by admin {wallet.user}: {result['hr_address']} "
        f"({result['action']}) for wallet {wallet_id}"
    )

    return {
        "hr_address": result["hr_address"],
        "record_name": result["record_name"],
        "action": result["action"],
        "sp_address": wallet.sp_address,
    }


# ── DELETE BIP-353 record for a wallet ───────────────────────────────────────
@silnt_api_router.delete("/api/v1/wallet/{wallet_id}/bip353")
async def api_delete_bip353(
    wallet_id: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
    if not wallet.hr_address:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail="No BIP-353 address set."
        )

    cf = await get_cloudflare_config()
    if not cf.api_token or not cf.zone_id:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail="Cloudflare API not configured."
        )

    try:
        username = wallet.hr_address.split("@")[0]
        deleted = await delete_bip353_record(cf.api_token, cf.zone_id, cf.domain, username)
    except CloudflareError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_GATEWAY, detail=str(e))

    # Clear hr_address from wallet
    await update_hr_address(wallet_id, "")

    return {"deleted": deleted, "was": wallet.hr_address}

@silnt_api_router.post("/api/v1/auth/register-start")
async def api_register_start(data: RegistrationRequest, request: Request) -> dict:
    return await start_registration(data, request)

@silnt_api_router.post("/api/v1/auth/register-verify")
async def api_register_verify(data: VerifyRegistrationRequest) -> dict:
    return await complete_registration(data.token)

@silnt_api_router.post("/api/v1/auth/register-confirm")
async def api_register_confirm(data: ConfirmRegistrationRequest) -> dict:
    """Complete registration from the emailed 6-digit code.

    The app-facing counterpart of register-verify: it needs no browser and no
    reachable web app, only this API. Public for the same reason
    register-verify is — the caller has no account yet, so there is nothing to
    authenticate with. Guessing is bounded by the attempt cap and TTL on the
    pending row (see crud.take_pending_registration).
    """
    return await confirm_registration(data)

@silnt_api_router.post("/api/v1/auth/forgot-password")
async def api_forgot_password(data: ForgotPasswordRequest, request: Request) -> dict:
    """
    User requests a password reset link by email.
    The link is emailed to them and contains a signed reset_key that can be
    submitted to LNbits's PUT /api/v1/auth/reset endpoint.
    """
    if not data.email or "@" not in data.email:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Valid email address required.",
        )
    return await request_password_reset(data.email.strip().lower(), request)


_INVITE_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@silnt_api_router.post(
    "/api/v1/invite", dependencies=[Depends(require_trusted_device)]
)
async def api_send_invite(
    data: InviteRequest,
    request: Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
) -> dict:
    """Invite a friend to WhiSPa by email.

    Sends a fixed invite template (naming the inviter) with a link to the
    sign-up page. Rate-limited per user; requires a trusted device. The invitee
    email is used only to send this one message — it is not stored.
    """
    email = (data.email or "").strip().lower()
    if not _INVITE_EMAIL_RE.match(email) or len(email) > EMAIL_MAX:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Enter a valid email address.",
        )
    if not lnbits_settings.lnbits_email_notifications_enabled:
        raise HTTPException(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            detail="Email sending isn't available right now. Try again later.",
        )

    user_id = key_info.wallet.user
    check_invite_allowed(user_id, email)

    # Don't email addresses that already have an account (avoids nagging existing
    # users). The response is identical either way, so this doesn't reveal
    # whether an address is registered.
    already = await get_account_by_email(email)
    if not already:
        inviter = await get_account(user_id)
        inviter_name = (inviter.username if inviter else None) or "A WhiSPa user"

        from .helpers.appenv import frontend_base_url

        origin = frontend_base_url(request)
        signup_url = f"{origin}/register"
        subject = f"{inviter_name} invited you to try WhiSPa"
        body = (
            f"Hi,\n\n"
            f"{inviter_name} is using WhiSPa — a Bitcoin wallet built on Silent "
            f"Payments, so you can receive to one reusable address without "
            f"reusing it on-chain — and thought you'd want to try it.\n\n"
            f"Create your free account here:\n\n"
            f"    {signup_url}\n\n"
            f"Not interested? You can ignore this email — you won't be contacted "
            f"again.\n\n"
            f"— The WhiSPa team"
        )
        try:
            res = await send_email_notification(
                to_emails=[email], message=body, subject=subject
            )
            if res.get("status") != "ok":
                logger.warning(f"Invite email failed: {res}")
                raise HTTPException(
                    status_code=HTTPStatus.BAD_GATEWAY,
                    detail="Could not send the invitation. Please try again later.",
                )
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning(f"Invite email raised: {exc}")
            raise HTTPException(
                status_code=HTTPStatus.BAD_GATEWAY,
                detail="Could not send the invitation. Please try again later.",
            )
        logger.info(f"Invite sent by {user_id} to {email}")

    record_invite(user_id, email)
    return {"success": True, "message": f"Invitation sent to {email}."}


# UTXO Labels
@silnt_api_router.put("/api/v1/utxos/{txid}/label")
async def api_update_utxo_label(
    txid: str,
    data: UpdateUtxoLabel,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    problem = too_long("A label", data.label, LABEL_MAX)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)
     # Verify the caller owns the target wallet
    wallet = await get_silnt_wallet(data.wallet_id)
    if not wallet or wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")

    # Update only rows in that wallet — never globally by txid
    updated = await update_utxo_label_by_txid(txid, data.label, wallet_id=data.wallet_id)
    if updated == 0:
        # A label lives on a coin this wallet owns, found by funding txid. The
        # only output a send gives back is its change, which does not exist
        # until the send confirms and a scan records it — so this is what an
        # attempt to label an unconfirmed send hits. Say that, rather than
        # "UTXO not found", which reads as data loss.
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND,
            detail=(
                "This wallet has no coin from that transaction yet. A send can "
                "be labelled once it confirms and its change is scanned."
            ),
        )

    return {"txid": txid, "label": data.label, "updated": updated}

@silnt_api_router.put("/api/v1/wallet/{wallet_id}/addresses/{addr_id}/label")
async def api_update_address_label(
    wallet_id: str,
    addr_id: str,
    data: UpdateAddressLabelRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist.")
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")

    # Lookup the address to verify it belongs to this wallet AND grab its old label
    addr = await get_wallet_address(addr_id)
    if not addr:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Labeled address not found.")
    if addr.wallet_id != wallet_id:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Address does not belong to this wallet.")

    new_label = (data.label or "").strip() or None
    problem = too_long("A label", new_label, LABEL_MAX)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)

    await update_address_label(addr_id, new_label)

    return {
        "id":          addr_id,
        "label":       new_label,
        "label_index": addr.label_index,
        "sp_address":  addr.sp_address,
    }

@silnt_api_router.put("/api/v1/utxos/{txid}/{vout}/frozen")
async def api_set_utxo_frozen(
    txid: str,
    vout: int,
    data: UpdateUtxoFrozenRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    utxos = await get_utxos_by_txid(txid)
    if not utxos:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="UTXO not found.")
    owned_wallet_ids = {w.id for w in await get_silnt_wallets(key_info.wallet.user)}
    matching = next(
        (u for u in utxos if u.vout == vout and u.wallet_id in owned_wallet_ids),
        None,
    )
    if not matching:
        if any(u.vout == vout for u in utxos):
            raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="UTXO not found at that vout.")

    if data.frozen:
        # A coin a live Tango holds is not the user's to freeze: the round has
        # it, and freezing it would take it out of the spendable set that the
        # round's own checks read, which strands the other side (2026-11-29).
        # Unfreezing is never refused.
        from .helpers.tango import outpoint_key

        if outpoint_key(txid, vout) in await get_reserved_tango_outpoints(
            key_info.wallet.user
        ):
            raise HTTPException(
                status_code=HTTPStatus.CONFLICT,
                detail="Coins cannot be Frozen while in Tango.",
            )
        await set_utxo_freeze_manual(txid, vout)
    else:
        await clear_utxo_freeze_manual(txid, vout)

    return {"txid": txid, "vout": vout, "frozen": data.frozen}

@silnt_api_router.get("/api/v1/wallet/{wallet_id}/transactions")
async def api_list_wallet_transactions(
    wallet_id: str,
    limit:     int = 50,
    offset:    int = 0,
    key_info:  WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist.")
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")

    txs = await list_wallet_transactions(wallet_id, limit=limit, offset=offset)
    return {"transactions": txs}


@silnt_api_router.get("/api/v1/wallet/{wallet_id}/transactions/{txid}")
async def api_get_wallet_transaction(
    wallet_id: str,
    txid:      str,
    key_info:  WalletTypeInfo = Depends(require_trusted_device),
):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist.")
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")

    return await get_wallet_transaction_detail(wallet_id, txid, wallet.network)

@silnt_api_router.post("/api/v1/auth/device-check")
async def api_device_check(
    request:  Request,
    response: Response,
    key_info: WalletTypeInfo = Depends(require_invoice_key),
):
    user_id = key_info.wallet.user
    # cookie  = request.cookies.get(cookie_name_for_user(user_id))
    cookie  = read_device_id(request, user_id)
    ua      = request.headers.get("user-agent", "")[:512]
    # Brave (and some others) masquerade as Chrome in the UA. The client sends a
    # reliable brand hint when it can detect one; prefix it so the UA-based label
    # reflects the real browser. Whitelist known values to avoid header injection.
    brand   = (request.headers.get("x-client-brand", "") or "").strip()[:16]
    if brand in ("Brave",) and "Brave" not in ua:
        ua = f"{brand} {ua}"[:512]
    ip      = get_client_ip(request)

    if cookie:
        existing = await get_trusted_device(user_id, cookie)
        if existing:
            await touch_trusted_device(user_id, cookie)
            set_device_cookie(response, user_id, cookie)            # refresh expiry
            return DeviceCheckResponse(
                status       = "trusted",
                device_count = await count_trusted_devices(user_id),
                cap          = MAX_TRUSTED_DEVICES_PER_USER,
            )

    # NO VALID TRUSTED-DEVICE COOKIE — somebody has signed in to this account on
    # a device that is not one of its confirmed ones. That is the event worth
    # telling the owner about, and this is the only endpoint that sees it.
    #
    # This endpoint stays CHECK-ONLY in every other respect: it sends no
    # confirmation code and mutates no device state. The code goes out only when
    # the user explicitly asks, via /auth/device-request-confirm — which is why
    # this alert does NOT belong there, where it sat until 2026-11-07 and
    # answered "yes, this device is mine" with "someone may have your password".
    #
    # WHAT MAKES IT SAFE TO PUT ON A POLLED ENDPOINT: should_send_login_alert
    # dedupes on (user, sha256(ua|ip)) for 12 hours, which is what its docstring
    # was written for — "prevents spamming the user when an untrusted device
    # repeatedly hits device-check (refreshes, VPN flaps, dropped cookies)".
    # PendingDeviceView polls this on mount and LoginView calls it on every
    # sign-in, so without that dedupe this would be a mail loop.
    #
    # Only when the account ALREADY HAS a confirmed device. On a brand-new
    # account the first sign-in is by definition from an unconfirmed device, and
    # warning somebody that their own new account was accessed by an unknown
    # device is noise that teaches them to ignore the real one.
    #
    # Never fatal: the caller is asking "is this device trusted", and a mail
    # failure must not turn that into an error.
    try:
        if await count_trusted_devices(user_id) > 0:
            sig = hashlib.sha256(f"{ua}|{ip}".encode()).hexdigest()[:32]
            if await should_send_login_alert(user_id, sig):
                account = await get_account(user_id)
                if account and account.email:
                    subject = "New device sign-in to your wallet"
                    body = (
                        f"Hi {account.username or 'there'},\n\n"
                        f"Your account was just signed in to from a device that isn't "
                        f"one of your confirmed devices:\n\n"
                        f"  Browser: {ua or 'unknown'}\n"
                        f"  IP:      {ip or 'unknown'}\n"
                        f"  Time:    {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}\n\n"
                        f"If this was you, just confirm the device from the app to start "
                        f"using it — nothing else to do.\n\n"
                        f"If this WASN'T you, someone may have your password. Your wallet "
                        f"is still safe (they can't use it without also confirming the "
                        f"device by email), but you should change your password and "
                        f"contact your administrator.\n\n"
                        f"(Note: the IP shown may be a CDN/proxy IP and may not "
                        f"reflect the actual location.)"
                    )
                    res = await send_email_notification(
                        to_emails=[account.email], message=body, subject=subject
                    )
                    if res.get("status") != "ok":
                        logger.warning(f"Login-alert email failed for {user_id}: {res}")
    except Exception as e:
        logger.warning(f"Login-alert send skipped: {e}")

    return DeviceCheckResponse(
        status       = "untrusted",
        device_count = await count_trusted_devices(user_id),
        cap          = MAX_TRUSTED_DEVICES_PER_USER,
    )

@silnt_api_router.post("/api/v1/auth/device-request-confirm")
async def api_device_request_confirm(
    request:  Request,
    response: Response,
    key_info: WalletTypeInfo = Depends(require_invoice_key),
):
    """Explicitly send a new-device confirmation email. Called ONLY when the user
    chooses to confirm this device (the 'Send confirmation email' action on the
    pending-device screen) — never automatically. This is the email-sending half
    that used to live inside device-check."""
    user_id = key_info.wallet.user
    # cookie  = request.cookies.get(cookie_name_for_user(user_id))
    cookie  = read_device_id(request, user_id)
    ua      = request.headers.get("user-agent", "")[:512]
    brand   = (request.headers.get("x-client-brand", "") or "").strip()[:16]
    if brand in ("Brave",) and "Brave" not in ua:
        ua = f"{brand} {ua}"[:512]
    ip      = get_client_ip(request)

    # Already trusted on this browser? Nothing to send.
    if cookie:
        existing = await get_trusted_device(user_id, cookie)
        if existing:
            await touch_trusted_device(user_id, cookie)
            set_device_cookie(response, user_id, cookie)
            return {"status": "already-trusted"}

    new_device_id = secrets.token_urlsafe(24)

    current_count = await count_trusted_devices(user_id)
    if current_count >= MAX_TRUSTED_DEVICES_PER_USER:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                f"This account already has {MAX_TRUSTED_DEVICES_PER_USER} "
                f"trusted devices (the maximum). Sign in from a trusted device "
                f"and revoke one in Settings → Devices before continuing."
            ),
        )

    account = await get_account(user_id)
    if not account or not account.email:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="This account has no email address. Cannot send confirmation.",
        )

    code = f"{secrets.randbelow(1000000):06d}"
    await create_device_code(user_id, code, new_device_id, ua, ip, ttl_secs=600)
    subject = "Your device confirmation code"
    body = (
        f"Hi {account.username or 'there'},\n\n"
        f"Your device confirmation code is:\n\n    {code}\n\n"
        f"Enter it in the app on the device you're signing in from. "
        f"This code expires in 10 minutes.\n\n"
        f"A sign-in was attempted from:\n"
        f"  Browser: {ua or 'unknown'}\n  IP:      {ip or 'unknown'}\n"
        f"  Time:    {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}\n\n"
        f"If this WASN'T you, someone may have your password. Change your "
        f"password and contact your administrator. (The IP shown may be a "
        f"CDN/proxy IP and may not reflect the actual location.)"
    )
    res = await send_email_notification(to_emails=[account.email], message=body, subject=subject)
    if res.get("status") != "ok":
        logger.warning(f"Device code email failed: {res}")
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                            detail="Could not send confirmation code. Please contact your administrator.")
    # EXACTLY ONE EMAIL LEAVES THIS ENDPOINT, and that is the whole point of it.
    #
    # The "New device sign-in to your wallet" alert used to be sent from here
    # too, immediately after the code (reported 2026-11-07 as "confirming a
    # device sends an email that new sign in attempt, but there is no email
    # with the code"). It never belonged: this endpoint is reached only when
    # the user presses "Send confirmation email", which is them saying the
    # device is theirs — and answering that with "someone may have your
    # password" is both alarming and wrong. It now lives in device-check, where
    # its own comment and should_send_login_alert's docstring always said it
    # was: both describe device-check by name.
    #
    # Two emails to one address in one request is also the likeliest reason one
    # of them went missing, so the code mail no longer races an alarm out of
    # the same handler.
    return {"status": "sent"}
   
@silnt_api_router.post("/api/v1/auth/device-verify-code")
async def api_device_verify_code(request: Request, response: Response,
                                 key_info: WalletTypeInfo = Depends(require_invoice_key)):
    user_id = key_info.wallet.user
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    code = str((payload or {}).get("code", "")).strip()
    if not code.isdigit() or len(code) != 6:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Enter the 6-digit code.")
    pending = await verify_device_code(user_id, code)
    if not pending:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="That code is incorrect or expired. Request a new one if needed.")
    current_count = await count_trusted_devices(user_id)
    if current_count >= MAX_TRUSTED_DEVICES_PER_USER:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail=f"This account already has {MAX_TRUSTED_DEVICES_PER_USER} trusted devices. Revoke one before adding another.")
    device_id = pending["device_id"]
    await add_trusted_device(user_id=user_id, device_id=device_id,
                             user_agent=pending.get("user_agent") or "", ip=pending.get("ip") or "")
    set_device_cookie(response, user_id, device_id)
    return DeviceConfirmResponse(confirmed=True, device_count=current_count + 1, cap=MAX_TRUSTED_DEVICES_PER_USER, device_id = device_id)


@silnt_api_router.get("/api/v1/devices")
async def api_list_devices(
    request:  Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    user_id = key_info.wallet.user
    devices = await list_trusted_devices(user_id)
    # current = request.cookies.get(cookie_name_for_user(user_id))
    current  = read_device_id(request, user_id)
    return DeviceListResponse(
        devices        = devices,
        current_device = current,
        cap            = MAX_TRUSTED_DEVICES_PER_USER,
    )


@silnt_api_router.delete("/api/v1/devices/{device_row_id}")
async def api_revoke_device(
    device_row_id: str,
    request:  Request,
    response: Response,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    user_id = key_info.wallet.user
    devices = await list_trusted_devices(user_id)
    target  = next((d for d in devices if d.id == device_row_id), None)
    if not target:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Device not found.")

    deleted = await revoke_trusted_device(user_id, device_row_id)

    # current = request.cookies.get(cookie_name_for_user(user_id))
    current  = read_device_id(request, user_id)
    was_current = (target.device_id == current)
    if was_current:
        clear_device_cookie(response, user_id)

    return {"deleted": bool(deleted), "device_row_id": device_row_id, "was_current": was_current}


@silnt_api_router.post("/api/v1/devices/sign-out-others")
async def api_sign_out_others(
    request:  Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    user_id = key_info.wallet.user
    # current = request.cookies.get(cookie_name_for_user(user_id))
    current  = read_device_id(request, user_id)
    if not current:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="No active device.")
    removed = await revoke_all_other_devices(user_id, current)
    return {"removed_count": removed}

async def _json_body(request: Request) -> dict:
    """The request body as a dict, or {} — never a raise.

    Every one of these endpoints validates the FIELDS it needs and says what is
    missing, so a malformed body should reach that message rather than a bare
    422 from the parser. The device endpoints inline this same try/except; it
    is named here because four of them would otherwise repeat it.
    """
    try:
        body = await request.json()
    except Exception:
        return {}
    return body if isinstance(body, dict) else {}


# ── Two-factor authentication ─────────────────────────────────────────────────
#
# WHAT THESE GATE, and the limit of it, is in helpers/twofa.py's docstring: the
# account's sign-in belongs to LNbits core and cannot be gated here, so the
# second factor stands in front of the WALLET — every endpoint hanging off
# require_trusted_device — and only for the browser surface.
#
# WHICH DEPENDENCY EACH ONE TAKES IS THE DESIGN.
#
#   verify / email-send / status / revoke  →  require_invoice_key
#       These are the way OUT of the locked state, so they cannot sit behind
#       the lock. A 2FA-gated verify endpoint is a wallet nobody can open.
#
#   totp start / confirm / disable         →  require_trusted_device
#       Setting the factor up or taking it off is exactly what somebody with
#       only the password would do, so it belongs behind the device gate — and
#       once 2FA is on, behind 2FA as well, which that dependency now enforces
#       by itself. Disable additionally demands a current code.


@silnt_api_router.get("/api/v1/auth/2fa")
async def api_twofa_status(
    request: Request,
    key_info: WalletTypeInfo = Depends(require_invoice_key),
):
    """What the app needs to lay out the screen, and nothing about the secret.

    `verified` answers "does this session already hold a factor", which is what
    decides whether a gate renders at all. It is reported even when 2FA is off
    (as true), because the alternative makes every caller special-case the off
    state to avoid showing a lock that does not apply.
    """
    user_id = key_info.wallet.user
    row = await get_twofa(user_id)
    enabled = bool(row and row["enabled"])
    verified = True
    if enabled and requires_twofa(request):
        token = read_session_token(request, user_id)
        verified = bool(token and await twofa_session_valid(user_id, token))
    account = await get_account(user_id)
    return {
        "enabled": enabled,
        "totp": bool(row and row["totp_confirmed"]),
        "verified": verified,
        # Whether the fallback can be offered at all. An account with no
        # address cannot be emailed a code, and a button that cannot work is
        # worse than one that is not there.
        "email_available": bool(account and account.email),
        "applies": requires_twofa(request),
    }


@silnt_api_router.post("/api/v1/auth/2fa/totp/start")
async def api_twofa_totp_start(
    request: Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Generate a secret and hand back what an authenticator app scans.

    The secret is returned ONCE, here, and never read back out — there is no
    endpoint that returns an existing one. Somebody who loses the QR before
    confirming starts again, which costs nothing because an unconfirmed secret
    was never a login requirement.
    """
    user_id = key_info.wallet.user
    account = await get_account(user_id)
    secret = totp_helper.generate_secret()
    try:
        await start_twofa_totp(user_id, secret)
    except ValueError:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Two-factor is already set up. Turn it off first to set up a new app.",
        )
    issuer = (silnt_env("SILNT_APP_NAME") or "WhiSPa").strip() or "WhiSPa"
    label = (account.username if account else "") or (account.email if account else "") or "wallet"
    return {
        "secret": secret,
        "uri": totp_helper.provisioning_uri(secret, label, issuer),
    }


@silnt_api_router.post("/api/v1/auth/2fa/totp/confirm")
async def api_twofa_totp_confirm(
    request: Request,
    response: Response,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """A correct code proves the app holds the secret; only then is it on."""
    user_id = key_info.wallet.user
    payload = await _json_body(request)
    code = str((payload or {}).get("code", "")).strip()
    row = await get_twofa(user_id)
    if not row or not row["totp_secret"]:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="Start the setup again — there is no pending secret.")
    if row["enabled"] and row["totp_confirmed"]:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="Two-factor is already set up.")
    # `replace` says WHICH app this code is from. Both can exist at once while
    # 2FA is off: the confirmed one, and a replacement somebody started with
    # "Use a different app". Guessing from the code would accept either, which
    # is not the question the screen asked.
    replace = bool((payload or {}).get("replace"))
    if replace:
        if not row["pending_secret"]:
            raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                                detail="Start the setup again — there is no pending app.")
        secret, last = row["pending_secret"], None
    else:
        secret, last = row["totp_secret"], row["last_counter"]
    check_verify_allowed(user_id)
    counter = totp_helper.verify(secret, code, last_counter=last)
    if counter is None:
        record_verify_attempt(user_id)
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="That code is not right. Check your authenticator app and try again.")
    clear_verify_attempts(user_id)
    await confirm_twofa_totp(user_id, counter, promote=replace)
    # THE SESSION THAT TURNED IT ON IS VERIFIED, or enabling 2FA would lock the
    # user out of the very screen they are standing on until they signed out
    # and back in. The code they just typed is what verified it.
    token = new_session_token()
    await create_twofa_session(
        user_id, token, read_device_id(request, user_id), "totp", SESSION_TTL_SECONDS
    )
    set_session_cookie(response, user_id, token)
    return {"enabled": True, "session": token}


@silnt_api_router.post("/api/v1/auth/2fa/disable")
async def api_twofa_disable(
    request: Request,
    response: Response,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Off, behind a current code.

    The dependency already requires a verified session, so this second check
    looks redundant — it is not. A session lasts twelve hours; a browser left
    open and walked away from is exactly the situation where turning the
    second factor OFF must cost a fresh code rather than a click.
    """
    user_id = key_info.wallet.user
    payload = await _json_body(request)
    code = str((payload or {}).get("code", "")).strip()
    row = await get_twofa(user_id)
    if not row or not row["enabled"]:
        return {"enabled": False}
    check_verify_allowed(user_id)
    ok = False
    if row["totp_secret"]:
        counter = totp_helper.verify(row["totp_secret"], code, last_counter=row["last_counter"])
        if counter is not None:
            await note_twofa_counter(user_id, counter)
            ok = True
    if not ok:
        ok = await verify_twofa_code(user_id, code)
    if not ok:
        record_verify_attempt(user_id)
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="That code is not right.")
    clear_verify_attempts(user_id)
    await disable_twofa(user_id)
    clear_session_cookie(response, user_id)
    return {"enabled": False}


@silnt_api_router.post("/api/v1/auth/2fa/email/send")
async def api_twofa_email_send(
    request: Request,
    key_info: WalletTypeInfo = Depends(require_invoice_key),
):
    """Mail a six-digit code — the fallback that keeps a lost phone from
    becoming a lost wallet.

    The honest cost of having it at all: the second factor is then only as
    strong as the mailbox. That was chosen deliberately over recovery codes,
    because a self-custodial wallet whose owner is locked out of their own
    account by a dead handset is the worse failure.
    """
    user_id = key_info.wallet.user
    if not await twofa_is_enabled(user_id):
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="Two-factor is not switched on for this account.")
    account = await get_account(user_id)
    if not account or not account.email:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="This account has no email address, so a code cannot be sent.")
    check_email_send_allowed(user_id)
    code = f"{secrets.randbelow(1000000):06d}"
    await create_twofa_code(user_id, code, ttl_secs=EMAIL_CODE_TTL_SECONDS)
    ua = request.headers.get("user-agent", "")[:512]
    ip = get_client_ip(request)
    subject = "Your sign-in code"
    body = (
        f"Hi {account.username or 'there'},\n\n"
        f"Your sign-in code is:\n\n    {code}\n\n"
        f"It expires in {EMAIL_CODE_TTL_SECONDS // 60} minutes.\n\n"
        f"Requested from:\n"
        f"  Browser: {ua or 'unknown'}\n  IP:      {ip or 'unknown'}\n"
        f"  Time:    {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}\n\n"
        f"If this wasn't you, someone may have your password. Change it and "
        f"contact your administrator. (The IP shown may be a proxy's.)"
    )
    res = await send_email_notification(to_emails=[account.email], message=body, subject=subject)
    if res.get("status") != "ok":
        logger.warning(f"2FA code email failed: {res}")
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                            detail="Could not send the code. Please contact your administrator.")
    # Stamped after the send: a code nobody received must not refuse the retry
    # that would deliver one.
    record_email_send(user_id)
    return {"status": "sent"}


@silnt_api_router.post("/api/v1/auth/2fa/verify")
async def api_twofa_verify(
    request: Request,
    response: Response,
    key_info: WalletTypeInfo = Depends(require_invoice_key),
):
    """Present the second factor and get a verified session.

    ONE ENDPOINT FOR BOTH FACTORS, and it does not ask which was used. The app
    code is tried first and the emailed one second, so a user who has an
    authenticator and also asked for an email can type whichever arrived — a
    screen that makes somebody declare which six digits they are holding is a
    screen that can be answered wrongly.
    """
    user_id = key_info.wallet.user
    payload = await _json_body(request)
    code = str((payload or {}).get("code", "")).strip()
    if not code.isdigit() or len(code) != 6:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Enter the 6-digit code.")
    row = await get_twofa(user_id)
    if not row or not row["enabled"]:
        # Nothing to present. Not an error: the app may have raced a disable.
        return {"verified": True, "enabled": False}
    check_verify_allowed(user_id)

    method = None
    if row["totp_secret"]:
        counter = totp_helper.verify(row["totp_secret"], code, last_counter=row["last_counter"])
        if counter is not None:
            await note_twofa_counter(user_id, counter)
            method = "totp"
    if method is None and await verify_twofa_code(user_id, code):
        method = "email"
    if method is None:
        record_verify_attempt(user_id)
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="That code is incorrect or expired.",
        )

    clear_verify_attempts(user_id)
    token = new_session_token()
    await create_twofa_session(
        user_id, token, read_device_id(request, user_id), method, SESSION_TTL_SECONDS
    )
    set_session_cookie(response, user_id, token)
    # The token is returned as well as set as a cookie, for a client that
    # cannot keep a cross-site one — the same two-way arrangement the device id
    # already has.
    return {"verified": True, "enabled": True, "session": token, "method": method}


@silnt_api_router.post("/api/v1/auth/2fa/session/revoke")
async def api_twofa_session_revoke(
    request: Request,
    response: Response,
    key_info: WalletTypeInfo = Depends(require_invoice_key),
):
    """Signing out drops the verified session.

    Without this the cookie is a session cookie and would survive a sign-out
    inside the same browser window, so the next sign-in would not ask — which
    is the whole thing this feature is for.
    """
    user_id = key_info.wallet.user
    payload = await _json_body(request)
    token = read_session_token(request, user_id) or str((payload or {}).get("session", "")).strip()
    removed = 0
    if str((payload or {}).get("all", "")).lower() in ("1", "true", "yes"):
        removed = await revoke_all_twofa_sessions(user_id)
    elif token:
        removed = await revoke_twofa_session(user_id, token)
    clear_session_cookie(response, user_id)
    return {"revoked": int(removed or 0)}


@silnt_api_router.get("/api/v1/auth/is-admin")
async def api_is_admin(key_info: WalletTypeInfo = Depends(require_invoice_key)):
    return {"is_admin": is_lnbits_admin(key_info.wallet.user)}
    
@silnt_api_router.get("/api/v1/auth/me")
async def api_whoami(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Return basic info about the current authenticated user."""    
    account = await get_account(key_info.wallet.user)
    return WhoamiResponse(
        user_id  = key_info.wallet.user,
        username = account.username if account else None,
        email    = account.email    if account else None,
        is_admin = is_lnbits_admin(key_info.wallet.user),
    )

@silnt_api_router.get("/api/v1/user/prefs")
async def api_get_user_prefs(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """
    Get the current user's prefs + the admin default (so the UI can show
    'You have no override set — using admin default of N sats').
    """
    user_id  = key_info.wallet.user
    prefs    = await get_user_prefs(user_id)
    backend  = await get_backend_config(DEFAULT_CONFIG_NETWORK)
    admin_default = int(backend.dust_threshold_sats or 5000)
    return {
        "user_id":                    user_id,
        "dust_threshold_sats":        prefs.dust_threshold_sats if prefs else None,
        "admin_default_dust":         admin_default,
        "effective_dust_threshold":   await get_effective_dust_threshold(user_id),
    }


@silnt_api_router.put("/api/v1/user/prefs")
async def api_update_user_prefs(
    data: UpdateUserPrefsRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """
    Update the current user's prefs. Passing dust_threshold_sats=None (or 0)
    clears the override — user falls back to admin default.
    """
    user_id = key_info.wallet.user

    dts = data.dust_threshold_sats
    if dts is not None:
        try:
            dts = int(dts)
        except (TypeError, ValueError):
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail="dust_threshold_sats must be an integer or null.",
            )
        if dts <= 0:
            # Treat 0 / negative as "revert to admin default"
            dts = None
        elif dts > 10_000:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail="dust_threshold_sats too large (max 10000).",
            )

    await upsert_user_prefs(user_id, dts)
    # Re-evaluate existing UTXOs against the new threshold so the change applies
    # to what's already in the wallet — not just to UTXOs found on the next scan.
    reevaluated = 0
    try:
        for w in await get_silnt_wallets(user_id):
            try:
                await evaluate_dust_for_wallet(w.id)
                reevaluated = 1
            except Exception as e:
                logger.warning(f"dust re-eval failed for wallet {w.id}: {e}")
    except Exception as e:
        logger.warning(f"dust re-eval skipped after prefs update: {e}")
    backend = await get_backend_config(DEFAULT_CONFIG_NETWORK)
    return {
        "user_id":                    user_id,
        "dust_threshold_sats":        dts,
        "admin_default_dust":         int(backend.dust_threshold_sats or 5000),
        "effective_dust_threshold":   await get_effective_dust_threshold(user_id),
        "wallets_reevaluated":        reevaluated
    }

@silnt_api_router.post("/api/v1/bip353/request")
async def api_create_bip353_request(
    data: CreateBip353Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    user_id  = key_info.wallet.user    
    username = (data.requested_username or "").strip().lower()

    if not USERNAME_PATTERN.match(username):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Username must be 3–20 chars, lowercase letters, digits, dash, or underscore.",
        )
    if username in RESERVED_USERNAMES:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="This username is reserved. Choose another.",
        )
    if await is_username_taken(username):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="That BitMail username is already taken. Choose another.",
        )
    _cf = await get_cloudflare_config()
    if _cf and _cf.domain and _bip353_exists_in_dns(username, _cf.domain):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="That BitMail username is already taken. Choose another.",
        )
    # Verify wallet ownership FIRST so all checks below are wallet-scoped
    wallet = await get_silnt_wallet(data.wallet_id)
    if not wallet or wallet.user != user_id:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Wallet not found.")
    if not wallet.sp_address:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Wallet has no SP address yet — scan first.",
        )

    # Resolve the TARGET address: None = wallet base address; else a labeled address row.
    address_id = data.address_id
    if address_id is None:
        target_sp_address = wallet.sp_address
        current_hr        = (wallet.hr_address or "").strip()
    else:
        addr = await get_wallet_address(address_id)
        if not addr or addr.wallet_id != data.wallet_id:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail="Labeled address not found on this wallet.",
            )
        target_sp_address = addr.sp_address
        current_hr        = (addr.hr_address or "").strip()

    # This specific address already HAS a BitMail right now.
    if current_hr:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"This address already has the BitMail {current_hr}. "
                   f"Remove it first — note a removed BitMail cannot be re-added to the same address.",
        )

    # Assign-once: this address was granted a BitMail before (even if since removed).
    if await address_has_approved_bitmail(data.wallet_id, address_id) or await sp_address_has_approved_bitmail(target_sp_address):
        raise HTTPException(
            status_code=HTTPStatus.FORBIDDEN,
            detail="This address previously had a BitMail and cannot be assigned another. "
                   "BitMail assignment is permanent per address.",
        )

    # Wallet-wide cap across base + labeled addresses (base + 2 labeled = 3).
    used = await count_approved_bip353_for_wallet(data.wallet_id)
    if used >= BITMAIL_MAX_ACQUISITIONS:
        raise HTTPException(
            HTTPStatus.FORBIDDEN,
            f"This wallet has reached the limit of {BITMAIL_MAX_ACQUISITIONS} "
            f"BitMail addresses and cannot request another.",
        )
    req = await create_bip353_request(
            user_id            = user_id,
            wallet_id          = data.wallet_id,
            sp_address         = target_sp_address,            
            requested_username = username,
            message            = data.message,
            address_id         = address_id,
        )
    # The only line that says a request was written (2026-12-01: an admin was
    # pinged by ntfy and then found no row and no log of the request).
    logger.info(
        f"BitMail request {req.id} created: user {user_id} wallet {data.wallet_id} "
        f"username '{username}'"
    )
    # Notify admins there's a new BitMail request awaiting review (best-effort).
    try:        
        acct = await get_account(user_id)
        requester = (getattr(acct, "username", None) or "").strip() if acct else ""
        requester_label = requester or user_id
        await send_ntfy_notification(
            title="New BitMail request",
             message=(
                f"User '{requester_label}' requested the BitMail username "
                f"'{username}' and is awaiting approval."
            ),
            tags=["email"],
        )
    except Exception as e:
        logger.warning(f"ntfy notify (new bitmail request) failed: {e}")     
    return req

@silnt_api_router.get("/api/v1/bip353/requests")
async def api_list_user_requests(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    requests = await list_user_bip353_requests(key_info.wallet.user)
    return {"requests": requests}


@silnt_api_router.delete("/api/v1/bip353/requests/{req_id}")
async def api_cancel_user_request(
    req_id: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    cancelled = await cancel_user_request(req_id, key_info.wallet.user)
    if not cancelled:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND,
            detail="No pending request found with that ID.",
        )
    return {"cancelled": True}

def _bip353_exists_in_dns(username: str, domain: str) -> bool:
    """True if {username}@{domain} already resolves as a BIP-353 DNS record."""
    if not domain:
        return False
    try:
        res = bip353_resolve(f"{username}@{domain}")
        return bool(res and res.get("result"))
    except HTTPException as e:
        if e.status_code == HTTPStatus.NOT_FOUND:
            return False
        return True
    except Exception:
        return False

@silnt_api_router.get("/api/v1/bip353/admin/requests")
async def api_admin_list_requests(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    require_admin(key_info)
    pending = await list_pending_bip353_requests()
    # Enrich each with requester info for easier display
    enriched = []
    for r in pending:
        account = await get_account(r.user_id)
        enriched.append({
            **r.dict(),
            "requester_username": account.username if account else None,
            "requester_email":    account.email    if account else None,
        })
    return {"requests": enriched}


@silnt_api_router.post("/api/v1/bip353/admin/republish")
async def api_admin_republish_bip353(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Rewrite issued BitMail records so they use the BIP-321 key for their network.

    Records written before 2026-11-21 carry ``bitcoin:?sp=tsp1…`` on signet, which
    Sparrow does not read (it looks for ``tsp=``). Only the KEY changes: a record is
    rewritten solely when it already resolves to the address siLNt issued it for.
    One that points anywhere else is somebody else's change - or a tamper - and is
    reported, never overwritten here. Idempotent: a record already canonical is
    left alone.
    """
    require_admin(key_info)
    cf = await get_cloudflare_config()
    if not cf.api_token or not cf.zone_id or not cf.domain:
        raise HTTPException(
            status_code=HTTPStatus.PRECONDITION_FAILED,
            detail="Cloudflare integration is not configured.",
        )
    out = {"rewritten": [], "already_current": 0, "skipped": []}
    for row in await list_approved_bitmails():
        name = (row.get("final_username") or "").strip().lower()
        sp = (row.get("sp_address") or "").strip()
        if not name or not sp:
            continue
        want = sp_uri(sp)
        try:
            current = (bip353_resolve(f"{name}@{cf.domain}").get("result") or "").strip()
        except Exception as e:
            out["skipped"].append({"name": name, "reason": f"not resolvable: {getattr(e, 'detail', e)}"})
            continue
        if current == want:
            out["already_current"] += 1
            continue
        if sp_from_uri(current).lower() != sp.lower():
            out["skipped"].append({"name": name, "reason": "record points at a different address; left alone"})
            continue
        try:
            await create_bip353_record(
                api_token=cf.api_token, zone_id=cf.zone_id, domain=cf.domain,
                username=name, sp_address=sp, request_id=row["id"],
                allow_update=True,   # only ever an ALREADY-ISSUED record, which just changes its key
            )
            out["rewritten"].append(name)
        except Exception as e:
            out["skipped"].append({"name": name, "reason": f"write failed: {e}"})
    return out


@silnt_api_router.post("/api/v1/bip353/admin/requests/{req_id}/approve")
async def api_admin_approve_request(
    req_id: str,
    data: ApproveBip353Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    require_admin(key_info)
    req = await get_bip353_request(req_id)
    if not req:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Request not found.")
    if req.status != "pending":
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"Request is already {req.status}.",
        )

    final_username = (data.final_username or req.requested_username).strip().lower()
    if not USERNAME_PATTERN.match(final_username):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Final username is invalid.",
        )
    if await sp_address_has_approved_bitmail(req.sp_address):
        raise HTTPException(
            status_code=HTTPStatus.FORBIDDEN,
            detail="This address previously had a BitMail and cannot be assigned "
                   "another. BitMail assignment is permanent per address.",
        )
    _cf_check = await get_cloudflare_config()
    if await is_username_approved_elsewhere(final_username, req_id) or (
        _cf_check and _cf_check.domain
        and _bip353_exists_in_dns(final_username, _cf_check.domain)
    ):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="That username is already taken (already published).",
        )

   # Verify CF integration is configured
    cf_config = await get_cloudflare_config()
    if not cf_config or not cf_config.api_token or not cf_config.zone_id or not cf_config.domain:
        raise HTTPException(
            status_code=HTTPStatus.PRECONDITION_FAILED,
            detail="Cloudflare integration is not configured. "
                   "Set it up in Settings → Cloudflare first.",
        )

    # 1. Write the Cloudflare TXT record. The publisher refuses unless this very
    #    request row names the final username, so record it first.
    if not await set_bip353_final_username(req_id, final_username):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Request is no longer pending.",
        )
    try:
        await create_bip353_record(
            api_token  = cf_config.api_token,
            zone_id    = cf_config.zone_id,
            domain     = cf_config.domain,
            username   = final_username,
            sp_address = req.sp_address,
            request_id = req_id,
        )
    except Exception as e:
        logger.error(f"Cloudflare BIP-353 create failed for {final_username}: {e}")
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
            detail=f"Cloudflare record creation failed: {str(e)}",
        )

    full_address = f"{final_username}@{cf_config.domain}"
    try:
        if req.address_id is None:
            await update_hr_address(req.wallet_id, full_address)         # base address
        else:
            await update_label_hr_address(req.address_id, full_address)  # labeled address
    except Exception as e:
        logger.error(f"hr_address update failed after CF create: {e}")
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
            detail="Cloudflare record was created but the wallet update failed. "
                   "Contact your administrator.",
        )

    # 3. Mark the request approved
    await update_bip353_request_status(
        req_id         = req_id,
        status         = "approved",
        processed_by   = key_info.wallet.user,
        final_username = final_username,
    )

    logger.info(
        f"BitMail request {req_id} approved by {key_info.wallet.user}: {full_address} "
        f"for wallet {req.wallet_id}"
    )
    return {
        "approved":       True,
        "final_username": final_username,
        "hr_address":     full_address,
    }

@silnt_api_router.post("/api/v1/bip353/admin/requests/{req_id}/reject")
async def api_admin_reject_request(
    req_id: str,
    data: RejectBip353Request,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    require_admin(key_info)
    req = await get_bip353_request(req_id)
    if not req:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Request not found.")
    if req.status != "pending":
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"Request is already {req.status}.",
        )

    await update_bip353_request_status(
        req_id        = req_id,
        status        = "rejected",
        processed_by  = key_info.wallet.user,
        reject_reason = data.reason.strip()[:500],
    )
    return {"rejected": True}

@silnt_api_router.get("/api/v1/bitmail/domain")
async def api_get_bitmail_domain(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """
    BitMail domain for display. Read from the existing cloudflare_config.domain.
    No secrets (api_token/zone_id) are returned.
    """
    cf = await get_cloudflare_config()      # your existing getter
    domain = ""
    if cf:
        # cf may be a model or a dict — handle both
        domain = getattr(cf, "domain", None) or (cf.get("domain") if isinstance(cf, dict) else "") or ""
    return {"domain": domain}

@silnt_api_router.post(
    "/api/v1/utxos/restore"
)
async def api_restore_utxo(
    data: RestoreUtxoRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    # Same `dependencies=[...]` shape, same consequence: it resolved
    # data.wallet_id with no owner and then wrote UTXO state and recomputed
    # `balance` on it. Narrower than the others — only an `unconfirmed_spent`
    # coin whose spending transaction has vanished — and still a write into a
    # wallet the caller does not own.
    wallet = await _get_owned_wallet(data.wallet_id, key_info)

    # Find the UTXO and confirm it's unconfirmed_spent
    utxo = await get_utxo(data.wallet_id, data.txid, data.vout)
    if not utxo:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="UTXO not found.")
    if utxo["utxo_state"] != "unconfirmed_spent":
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"UTXO is '{utxo['utxo_state']}', not 'unconfirmed_spent' — nothing to restore.",
        )

    # Verify the spending tx is actually gone (don't restore a still-pending or
    # confirmed spend — that would corrupt state).
    blindbit = await get_backend_config(wallet.network)
    status = await get_tx_status(
        blindbit.mempool_url or "https://mempool.space", utxo["spent_in_txid"]
    )
    if status is not None and not status.get("unknown"):
        if status.get("confirmed"):
            # Finalise it. The row is 'unconfirmed_spent' only because nothing
            # has revisited it: the reconciler that would is part of a scan, so
            # a coin whose spend confirmed after the last scan sits provisional
            # indefinitely, and the one button offered for it refuses to act.
            # We have just learned the answer — writing it down is the whole of
            # what was missing, and it is what stops the coin coming back.
            finalised = await mark_utxos_confirmed_spent_by_tx(
                data.wallet_id, utxo["spent_in_txid"]
            )
            if finalised:
                await update_balance(
                    data.wallet_id,
                    await get_wallet_unspent_balance(data.wallet_id),
                )
            raise HTTPException(
                status_code=HTTPStatus.CONFLICT,
                detail=(
                    "The spending transaction has confirmed — this coin is "
                    "genuinely spent, and is now recorded that way."
                ),
            )
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="The spending transaction is still pending in the mempool. "
                   "Wait until it drops before restoring.",
        )
    if status is not None and status.get("unknown"):
        raise HTTPException(
            status_code=HTTPStatus.BAD_GATEWAY,
            detail="Couldn't verify the transaction status right now. Try again shortly.",
        )

    # status is None → tx is gone → safe to restore
    restored = await restore_utxo_to_unspent(data.wallet_id, data.txid, data.vout)
    if restored == 0:
        # Race: state changed between read and write (e.g. a concurrent scan).
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="UTXO state changed before it could be restored. Refresh and try again.",
        )

    # Recompute and persist balance from the now-updated UTXO set
    balance = await get_wallet_unspent_balance(data.wallet_id)
    await update_balance(data.wallet_id, balance)

    return {"restored": True, "txid": data.txid, "vout": data.vout, "balance": balance}

@silnt_api_router.delete("/api/v1/wallet/{wallet_id}/bip353")
async def api_remove_bip353(
    wallet_id: str,
    address_id: Optional[str] = Query(None),   # None = wallet base address; else a labeled address
    key_info: WalletTypeInfo = Depends(require_trusted_device),  # any logged-in user
):
    # 1. Resolve the wallet and ENFORCE OWNERSHIP — the whole security boundary.
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Wallet not found.")
    if wallet.user != key_info.wallet.user:
        raise HTTPException(HTTPStatus.FORBIDDEN, "Not your wallet.")

    # 2. Resolve which address's BitMail we're removing.
    label_addr = None
    if address_id is None:
        hr = (wallet.hr_address or "").strip()
    else:
        label_addr = await get_wallet_address(address_id)
        if not label_addr or label_addr.wallet_id != wallet_id:
            raise HTTPException(HTTPStatus.BAD_REQUEST, "Labeled address not found on this wallet.")
        hr = (label_addr.hr_address or "").strip()

    if not hr:
        return {"removed": False, "reason": "no BitMail address on this address"}

    # 3. Delete the DNS record (Cloudflare). The DNS-write capability is contained
    #    to the caller's OWN address by the ownership check above.
    cf = await get_cloudflare_config()
    if cf and getattr(cf, "api_token", "") and getattr(cf, "zone_id", ""):
        if "@" in hr:
            uname = hr.split("@", 1)[0]
            try:                
                await delete_bip353_record(cf.api_token, cf.zone_id, cf.domain, uname)
                logger.info(f"Removed BitMail DNS for {hr} (owner {key_info.wallet.user})")
            except Exception as e:
                logger.error(f"BitMail DNS removal failed for {hr}: {e}")
                raise HTTPException(
                    HTTPStatus.BAD_GATEWAY,
                    "Could not remove the BitMail DNS record. Please try again.",
                )
    else:
        logger.warning("Cloudflare not configured; clearing hr_address without DNS delete.")

    # 4. Clear hr_address on the right row. The bip353_requests 'approved' row is
    #    left intact, so address_has_approved_bitmail() keeps the slot burned —
    #    a removed BitMail cannot be re-added to the same address.
    if address_id is None:
        await clear_wallet_hr_address(wallet_id)
    else:
        await clear_label_hr_address(address_id)
    return {"removed": True, "hr_address": hr}

@silnt_api_router.post(
    "/api/v1/account/close", dependencies=[Depends(require_trusted_device)]
)
async def api_close_account(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    user_id = key_info.wallet.user

    # 1. Best-effort: remove any BitMail DNS records this user's wallets own, so
    #    we don't leave dangling TXT records pointing at deleted wallets.    
    try:
        cf = await get_cloudflare_config()
        if cf and getattr(cf, "api_token", "") and getattr(cf, "zone_id", ""):
            hr_addresses = await get_user_hr_addresses(user_id)
            for hr in hr_addresses:
                if "@" in hr:
                    uname = hr.split("@", 1)[0]
                    try:                        
                        await delete_bip353_record(cf.api_token, cf.zone_id, cf.domain, uname)
                        logger.info(f"Removed BitMail DNS for {hr} during account close")
                    except Exception as e:
                        logger.warning(f"Could not remove BitMail DNS for {hr}: {e}")
    except Exception as e:
        logger.warning(f"BitMail cleanup skipped during account close: {e}")

    # 2. Delete all siLNt data for this user
    deleted_wallet_ids = []
    try:
        stats = await delete_all_silnt_data_for_user(user_id)
        deleted_wallet_ids = stats.get("wallet_ids", [])
        logger.info(f"Deleted siLNt data for user {user_id}: {stats}")
    except Exception as e:
        logger.error(f"Failed to delete siLNt data for {user_id}: {e}")
        raise HTTPException(
            HTTPStatus.INTERNAL_SERVER_ERROR,
            "Could not remove wallet data. Account not closed — please try again.",
        )

    # 3. Delete the LNbits account itself (removes the user, their wallets, keys)
    try:
        await delete_account(user_id)        # delete_account(account_id) — user_id IS the account id
        logger.info(f"LNbits account deleted: {user_id}")
    except Exception as e:
        logger.error(f"Failed to delete LNbits account {user_id}: {e}")
        raise HTTPException(
            HTTPStatus.INTERNAL_SERVER_ERROR,
            "Wallet data was removed but the account could not be fully deleted. "
            "Please contact the administrator.",
        )

    return {"closed": True, "wallet_ids": deleted_wallet_ids}

@silnt_api_router.get(
    "/api/v1/fees/recommended", dependencies=[Depends(require_trusted_device)]
)
async def api_recommended_fees(network: str = Query(DEFAULT_CONFIG_NETWORK)):
    """Recommended fee tiers (sat/vB) for the configured network."""
    return await get_recommended_fees(network)

@silnt_api_router.get(
    "/api/v1/rate/usd", dependencies=[Depends(require_trusted_device)]
)
async def api_btc_usd_rate():
    """BTC/USD rate for the unit toggle. {'rate': <float>} (0 if unavailable)."""
    return {"rate": await get_btc_usd_rate()}

@silnt_api_router.get("/api/v1/tx/{txid}/confirmation")
async def api_tx_confirmation(
    txid: str,
    wallet_id: str,
    key_info: WalletTypeInfo = Depends(require_admin_key),
):
    """
    Check whether an outgoing send tx has confirmed. If confirmed, transition the
    wallet's spent inputs from 'unconfirmed_spent' to 'spent' and refresh balance.
    Lightweight: one mempool/esplora lookup for this txid — NOT a scan.
    Returns {confirmed: bool, block_height: int|None, balance: int}.
    """
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Wallet not found.")
    # Ownership: only let a caller query a tx sent by a wallet they own. This
    # was previously left as a TODO, which let any authenticated user probe
    # another wallet's txid and force a balance recompute on it.
    if wallet.user != key_info.wallet.user:
        raise HTTPException(HTTPStatus.FORBIDDEN, "Access denied.")

    try:
        confirmed, block_height, new_balance = await check_send_confirmation(wallet, txid)
    except MempoolNotConfigured:
        raise HTTPException(HTTPStatus.SERVICE_UNAVAILABLE, "Mempool URL not configured.")
    # mempool.space being unreachable is an outage, not a bug, and this endpoint
    # is polled every few seconds by every open app — so an unhandled
    # httpx.ConnectTimeout here logged a full ASGI traceback with an Exception
    # ID for what is a third party being slow. Answer the same way /tx/broadcast
    # does. Both clients already treat a failed poll as "ask again shortly".
    except httpx.TimeoutException:
        raise HTTPException(HTTPStatus.GATEWAY_TIMEOUT, "mempool.space timed out")
    except httpx.HTTPError as e:
        logger.warning(f"confirmation check for {txid} could not reach mempool: {_exc_text(e)}")
        raise HTTPException(HTTPStatus.BAD_GATEWAY, "Could not reach mempool.space")

    return {"confirmed": confirmed, "block_height": block_height, "balance": new_balance}


@silnt_api_router.get("/api/v1/admin/blindbit/health")
async def api_blindbit_health(
    network: str = Query("signet"),
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """
    Health = BlindBit reachable AND in sync with the chain tip (mempool/esplora).
    Comparing heights is robust to bursty block production (mainnet can go hours
    with no block); a real stall shows up as BlindBit falling behind the tip.
    Returns up/down + whether the heights diverge (+ the heights only when they do).
    """
    blindbit = await get_backend_config(network)
    bb_url = (blindbit.blindbit_url or "").rstrip("/")
    mp_url = (blindbit.mempool_url or "").rstrip("/")
    if not bb_url:
        return {"ok": False, "in_sync": False, "error": "BlindBit Oracle URL not configured.",
                "blindbit_height": None, "tip_height": None, "behind_by": None, "latency_ms": None}

    started = _time.monotonic()
    # 1) BlindBit height (the thing we're checking)
    try:
        async with httpx.AsyncClient(timeout=8.0, verify=False) as c:
            r = await c.get(f"{bb_url}/info")
        latency_ms = int((_time.monotonic() - started) * 1000)
        if r.status_code != 200:
            await notify_service_health_change("BlindBit Oracle", False, f"HTTP {r.status_code}")
            return {"ok": False, "in_sync": False, "error": f"Oracle returned HTTP {r.status_code}.",
                    "blindbit_height": None, "tip_height": None, "behind_by": None, "latency_ms": latency_ms}
        bb_height = int(r.json().get("height"))
    except Exception as exc:
        latency_ms = int((_time.monotonic() - started) * 1000)
        await notify_service_health_change("BlindBit Oracle", False, str(exc)[:120])
        return {"ok": False, "in_sync": False, "error": str(exc)[:200],
                "blindbit_height": None, "tip_height": None, "behind_by": None, "latency_ms": latency_ms}

    # 2) Chain tip from mempool/esplora (the reference). If we can't get it, we
    #    can still report BlindBit is UP, just can't assess sync.
    tip_height = None
    if mp_url:
        try:
            async with httpx.AsyncClient(timeout=8.0, verify=False) as c:
                rt = await c.get(f"{mp_url}/api/blocks/tip/height")
            if rt.status_code == 200:
                tip_height = int(rt.text.strip())
        except Exception:
            tip_height = None

    if tip_height is None:
        await notify_service_health_change("BlindBit Oracle", True)
        # BlindBit is up but we couldn't fetch the tip to compare.
        return {"ok": True, "in_sync": None, "error": "Could not fetch chain tip to compare.",
                "blindbit_height": bb_height, "tip_height": None, "behind_by": None, "latency_ms": latency_ms}

    behind_by = tip_height - bb_height           # positive = BlindBit is behind
    in_sync = behind_by <= BLINDBIT_SYNC_TOLERANCE   # ahead or within tolerance = healthy
    await notify_service_health_change("BlindBit Oracle", True)
    return {
        "ok": True,
        "in_sync": in_sync,
        "error": None,
        "blindbit_height": bb_height,
        "tip_height": tip_height,
        "behind_by": behind_by,
        "latency_ms": latency_ms,
    }

@silnt_api_router.get("/api/v1/bip353/admin/requests/history")
async def api_admin_request_history(
    limit: int = 13,
    offset: int = 0,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    require_admin(key_info)
    reqs = await list_all_bip353_requests(limit=limit, offset=offset)
    enriched = []
    for r in reqs:
        account = await get_account(r.user_id)
        enriched.append({
            **r.dict(),
            "requester_username": account.username if account else None,
            "requester_email":    account.email    if account else None,
        })
    return {"requests": enriched}


@silnt_api_router.delete("/api/v1/bip353/admin/requests/{req_id}")
async def api_admin_purge_request(
    req_id: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    require_admin(key_info)
    deleted = await delete_bip353_request_if_terminal(req_id)
    if not deleted:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Only rejected or cancelled requests can be purged.",
        )
    return {"purged": True, "id": req_id}


@silnt_api_router.post("/api/v1/bip353/admin/requests/purge-terminal")
async def api_admin_purge_terminal(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    require_admin(key_info)
    count = await delete_terminal_bip353_requests()
    return {"purged": count}

# ── fulcrum config (host/port for SYNC) ───────────────────────────────────────
# Sync uses Fulcrum; broadcast uses mempool (reused). Pull Fulcrum host/port from
# blindbit config — add fields there, or hardcode per-instance for now.
async def _fulcrum_cfg(network: str):
    cfg = await get_backend_config(network)
    return (
        getattr(cfg, "fulcrum_host", "127.0.0.1"),
        int(getattr(cfg, "fulcrum_port", 50001)),
        bool(getattr(cfg, "fulcrum_tls", False)),
        network,
    )


async def _broadcast_via_mempool(tx_hex: str, network: str) -> str:
    """Reuse siLNt's mempool broadcast path (same as /api/v1/tx/broadcast)."""
    blindbit = await get_backend_config(network)
    base = (blindbit.mempool_url or "https://mempool.space").rstrip("/")
    url = f"{base}/api/tx"
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(url, content=tx_hex, headers={"Content-Type": "text/plain"})
        if resp.status_code != 200:
            raise HTTPException(status_code=HTTPStatus.BAD_GATEWAY,
                                detail=f"Broadcast failed: {resp.text}")
        return resp.text.strip()


# ── plain addresses: a bech32 pocket beside the Silent Payments wallet ───────
#
# For being paid by, and paying, anything that cannot handle a Silent Payments
# address. The coins live on their own BIP-84 chain and are spent straight out of
# it — they never enter the SP wallet, which is what keeps them unlinked from the
# rest of the balance. See helpers/plain.py.

# The client walks its own BIP-84 chain, so it decides how many addresses to ask
# about. Cap it: each address costs two Fulcrum round trips, and a gap-limit walk
# needs nowhere near this many.
MAX_PLAIN_ADDRESSES = 50


async def _plain_wallet_or_403(wallet_id: str, key_info: WalletTypeInfo):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Wallet not found.")
    if wallet.user != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
    return wallet


def _require_p2wpkh(address: str, network: str) -> None:
    """
    Only a native segwit v0 address on this wallet's network. The preview below
    queries Fulcrum for whatever address it is handed, so without this it would
    be a general-purpose address lookup service for anyone with a login.
    """
    if not is_p2wpkh_for_network(address, network):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                f"Not a native segwit ({plain_hrp_for(network)}1q…) address for "
                f"this network."
            ),
        )


@silnt_api_router.get("/api/v1/plain/{wallet_id}")
async def api_plain_preview(
    wallet_id: str,
    address: list[str] = Query(
        ..., description="BIP-84 plain addresses to check, repeated"
    ),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """
    Which of these addresses have been used, and what is unspent on them.

    The client derives its own addresses and asks about a window of them, so the
    server is told the addresses actually in play and cannot derive the next one
    — which is the whole reason it is never given the xpub.
    """
    from .helpers.scan_rate_limiter import check_plain_preview_allowed

    wallet = await _plain_wallet_or_403(wallet_id, key_info)
    # The one read in the app that had no limit of any kind, and it opens a
    # connection to the chain index on every call. Checked after ownership, so
    # a stranger's request cannot spend the owner's allowance.
    check_plain_preview_allowed(key_info.wallet.user)
    if not address:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail="No addresses supplied."
        )
    if len(address) > MAX_PLAIN_ADDRESSES:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"At most {MAX_PLAIN_ADDRESSES} addresses per request.",
        )
    for a in address:
        _require_p2wpkh(a, wallet.network)

    host, port, tls, _ = await _fulcrum_cfg(wallet.network)
    try:
        # Blocking socket client — keep it off the event loop.
        return await asyncio.to_thread(scan_addresses, address, host, port, tls)
    except Exception as e:
        logger.warning(f"plain preview failed ({len(address)} addresses): {e}")
        raise HTTPException(
            status_code=HTTPStatus.BAD_GATEWAY,
            detail=f"Could not reach the chain index: {e}",
        )


@silnt_api_router.post(
    "/api/v1/plain/prepare", dependencies=[Depends(require_trusted_device_admin)]
)
async def api_plain_prepare(
    data: PreparePlainRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """
    Everything a plain-chain spend needs decided, without a private key in it.

    What /plain/spend does minus the signing: find the confirmed coins on these
    addresses, check the destination, order the inputs, and work out the fee and
    the change. The client then signs on its own device and posts the finished
    transaction to /plain/broadcast.

    `destination_script` is null for a Silent Payments destination and nothing
    else — that output key is derived from the input private keys, so only the
    holder of them can compute it. Its SIZE is fixed, so the fee here is still
    the real one.
    """
    wallet = await _plain_wallet_or_403(data.wallet_id, key_info)
    if not data.addresses:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail="addresses is required."
        )
    if len(data.addresses) > MAX_PLAIN_ADDRESSES:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"At most {MAX_PLAIN_ADDRESSES} addresses per spend.",
        )
    # Same gate as the preview: without it this is an address-lookup service for
    # anyone with a login.
    for a in data.addresses:
        _require_p2wpkh(a, wallet.network)
    if not (data.destination or "").strip():
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail="A destination is required."
        )

    host, port, tls, _ = await _fulcrum_cfg(wallet.network)
    try:
        found = await asyncio.to_thread(scan_addresses, data.addresses, host, port, tls)
    except Exception as e:
        logger.warning(
            f"pool prepare utxo fetch failed ({len(data.addresses)} addresses): {e}"
        )
        raise HTTPException(
            status_code=HTTPStatus.BAD_GATEWAY,
            detail=f"Could not reach the chain index: {e}",
        )

    try:
        plan = plan_plain_spend(
            destination=data.destination.strip(),
            utxos=found["utxos"],
            fee_rate=data.fee_rate,
            network=wallet.network,
            amount=data.amount,
            change_address=data.change_address,
        )
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))

    plan["unconfirmed_sats"] = found["unconfirmed_sats"]
    return plan


@silnt_api_router.post(
    "/api/v1/plain/broadcast", dependencies=[Depends(require_trusted_device_admin)]
)
async def api_plain_broadcast(
    data: BroadcastPlainRequest,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """
    Broadcast a built plain-chain transaction. Separate from /tx/broadcast
    because these coins were never in silnt.utxos — there are no input UTXOs to
    mark spent, and nothing for the wallet's transaction list to record.
    """
    wallet = await _plain_wallet_or_403(data.wallet_id, key_info)
    txid = await _broadcast_via_mempool(data.tx_hex, wallet.network)
    logger.info(f"Broadcast plain-chain tx {txid} for wallet {data.wallet_id}")

    # A payment into this wallet is worth recording; one out of it is not. See
    # BroadcastPlainRequest and migrations.m027 for why the line is drawn there.
    if data.incoming_amount and data.incoming_amount > 0:
        try:
            await record_plain_incoming(wallet.id, txid, data.incoming_amount)
        except Exception as e:
            # Display metadata only — never fail a broadcast that already went
            # out over a bookkeeping row.
            logger.warning(f"could not record incoming plain tx {txid}: {e}")

    return {"txid": txid}


# ── descriptors ───────────────────────────────────────────────────────────────
@silnt_api_router.post("/api/v1/payjoin/descriptors")
async def api_payjoin_import_descriptor(
    data: ImportDescriptorData,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    network = data.network
    problem = too_long("A label", data.label, LABEL_MAX)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)
    try:
        d = await create_payjoin_descriptor(
            user_id=key_info.wallet.user, descriptor=data.descriptor,
            network=network, label=data.label,
        )
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))
    return d.dict()


@silnt_api_router.get("/api/v1/payjoin/descriptors")
async def api_payjoin_list_descriptors(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    rows = await list_payjoin_descriptors(key_info.wallet.user)
    return [r.dict() for r in rows]


@silnt_api_router.delete("/api/v1/payjoin/descriptors/{did}")
async def api_payjoin_delete_descriptor(
    did: str, key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    d = await get_payjoin_descriptor(did)
    if not d or d.user_id != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not found.")
    await delete_payjoin_descriptor(did, key_info.wallet.user)
    return {"deleted": True}


@silnt_api_router.get("/api/v1/payjoin/descriptors/{did}/utxos")
async def api_payjoin_utxos(
    did: str, key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    d = await get_payjoin_descriptor(did)
    if not d or d.user_id != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not found.")
    host, port, tls, network = await _fulcrum_cfg(d.network)
    try:
        res = sync_wallet(d.descriptor, network, host, port, use_tls=tls)
    except Exception as e:
        logger.warning(f"payjoin sync failed: {e}")
        raise HTTPException(status_code=HTTPStatus.BAD_GATEWAY,
                            detail=f"Fulcrum sync failed: {e}")
    reserved = await get_reserved_outpoints(key_info.wallet.user)
    utxos_out = []
    for u in res.utxos:
        d2 = dict(u.__dict__)
        d2["reserved"] = f"{u.txid}:{u.vout}" in reserved
        d2["unconfirmed"] = int(getattr(u, "height", 0) or 0) <= 0
        utxos_out.append(d2)
    return {
        "confirmed_sats": res.confirmed_sats,
        "unconfirmed_sats": res.unconfirmed_sats,
        "utxos": utxos_out,
    }


# ── propose (sender) ──────────────────────────────────────────────────────────
async def _contacts_across(uid: str, network: Optional[str]) -> dict:
    """This user's connections, on one network or on all of them.

    The "all" case is only for a client too old to say which network it is on.
    Rows are per-network since m037, so the union is a view no screen should
    want: it is what showed signet accounts in the mainnet app.
    """
    if network:
        return await list_payjoin_contacts(uid, network)
    merged = {"accepted": [], "incoming": [], "outgoing": [], "declined": []}
    for net in sorted({w.network for w in await get_silnt_wallets(uid) if w.network}):
        part = await list_payjoin_contacts(uid, net)
        for key, rows in part.items():
            merged.setdefault(key, []).extend(rows)
    return merged


async def _accepted_across(uid: str, network: Optional[str]) -> list:
    """Accepted connections, on one network or on all of them. Same reasoning
    as _contacts_across."""
    if network:
        return await list_accepted_contacts_with_ids(uid, network)
    out = []
    for net in sorted({w.network for w in await get_silnt_wallets(uid) if w.network}):
        out.extend(await list_accepted_contacts_with_ids(uid, net))
    return out


@silnt_api_router.post("/api/v1/payjoin/contacts")
async def api_payjoin_contact_request(
    data: CreateContactData,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    uid = key_info.wallet.user
    username = (data.username or "").strip().lower()
    if not username:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Enter a username.")
    # No account here has a longer name (registration refuses it), so this tells
    # nobody anything about who exists: it only stops a pasted essay reaching the
    # lookup and the log.
    if len(username) > USERNAME_MAX:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"A username can be up to {USERNAME_MAX} characters.",
        )

    target = await get_account_by_username(username)
    target_id = target.id if target else None

    # Clear error if you enter your OWN username (harmless self-oracle — you know
    # your own handle).
    me = await get_account(uid)
    if me and me.username and me.username.strip().lower() == username:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="That's your own username — connect with someone else.")

    # A MISTYPED NAME IS TOLD SO, which reverses the choice this endpoint used
    # to make: it answered "sent" either way, so as not to be an oracle for
    # which usernames exist on the instance.
    #
    # That neutrality was already absent. GET /payjoin/contacts lists outgoing
    # pending requests, and a request to a name nobody holds creates no row —
    # so any caller could send one, read the list, and learn the answer from
    # whether it appeared. Two requests instead of one, available to anyone
    # with an account. Silence here bought nothing and cost the user the one
    # thing they needed: knowing they had typed it wrong, rather than waiting
    # on an approval that was never going to come.
    #
    # What still guards the list is the gate above this function:
    # require_trusted_device means an authenticated account on an approved
    # device, so enumeration is not something a passer-by can do.
    if not target_id:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND,
            detail=f"No account here is called '{username}'. Check the spelling.",
        )

    # WHICH NETWORK IS THIS CONNECTION ON. Settled before anything else is
    # looked up, because a connection belongs to one network since m037 and
    # every question below is asked of that network alone: whether a row
    # already exists between these two, and whether the other person could
    # take part at all.
    #
    # An LNbits account is global; a siLNt wallet belongs to one network. The
    # app is network-locked per build even though the account is not, so the
    # client says which one it is on. It is believed only so far as the
    # caller's own wallets bear it out — naming a network you have no wallet on
    # is refused rather than trusted, so the claim gains nothing.
    my_networks = {w.network for w in await get_silnt_wallets(uid) if w.network}
    if not my_networks:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Create a wallet before connecting with anyone.",
        )
    asked = (data.network or "").strip().lower() or None
    if asked and asked not in my_networks:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"You have no wallet on {asked}.",
        )
    if asked:
        on = asked
    elif len(my_networks) == 1:
        # An older client, on an account with nowhere else it could mean.
        on = next(iter(my_networks))
    else:
        # An older client on an account with wallets on several networks. There
        # is no right guess here, and guessing is what produced a connection
        # that belonged to every network at once.
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                "This app is too old to say which network it is on, and your "
                "account has wallets on more than one. Update the app."
            ),
        )

    # IS THERE ALREADY SOMETHING BETWEEN US, ON THIS NETWORK? The same two
    # people may be connected on signet and strangers on mainnet, so the answer
    # has to come from this network's row and not the other's.
    #
    # create_payjoin_contact returns the existing row when one exists, in
    # either direction and in any status, and this endpoint used to answer
    # "sent" regardless — so asking again someone who had declined, or someone
    # who had asked YOU, reported success and did nothing.
    from .helpers.connections import may_reopen, refusal_for_existing

    existing = await get_payjoin_contact_between(uid, target_id, on)
    mine_to_reopen = existing and may_reopen(
        existing.status, existing.requester_user_id == uid
    )
    if existing and not mine_to_reopen:
        why = refusal_for_existing(
            existing.status, existing.requester_user_id == uid, username
        )
        if why:
            raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=why)

    # AND THEY HAVE TO BE ON IT TOO. A connection to somebody whose only wallet
    # is on another network looks exactly like a working one — it sits pending,
    # they can approve it, they appear in the partner picker — and then every
    # Tango with them is refused, because /accept requires both wallets on the
    # round's network.
    if target_id not in set(await list_silnt_user_ids_for_network(on)):
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND,
            detail=(
                f"'{username}' has an account but no wallet on {on}, so a "
                f"Tango with them could never be built. Ask them to open the "
                f"app on {on} first."
            ),
        )

    # After the network check either way: reopening a row towards somebody
    # off-network would make a pending request that could never produce a
    # round, which is the thing that check exists to prevent.
    if mine_to_reopen:
        await reopen_payjoin_contact(existing.id, uid, target_id)
    elif target_id != uid:
        await create_payjoin_contact(uid, target_id, on)
    # A request sits waiting on somebody who has no reason to open the app.
    # Every step of a ROUND was pushed and this, the step before any round can
    # exist, was not — so the first thing either side does went unannounced.
    #
    # No name and no amount, the same rule as every other push here: these go
    # through Google, and who is connecting to whom is exactly the graph this
    # feature exists to keep off other people's servers.
    await _notify_tango(
        target_id,
        "Tango",
        "Someone wants to connect so you can Tango. Open WhiSPa to look.",
    )
    return {"status": "sent", "username": username}


@silnt_api_router.get("/api/v1/payjoin/contacts")
async def api_payjoin_contacts(
    network: Optional[str] = None,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """All of my connections: accepted, incoming pending, outgoing pending.
    Usernames + this user's private labels resolved here (never stored
    together).

    SCOPED to `network`: a connection belongs to one network since m037, and
    listing another network's connections here is what put signet accounts on
    the mainnet app — where the only honest thing to say about them was "not on
    mainnet", and removing one removed it on signet too, because there was only
    ever the one row. Without `network`, every connection, which is what an
    older client already gets.

    Each row still carries `on_network`: whether that person has a wallet there
    NOW. A connection is only made when they do, so this is about somebody who
    has since removed their wallet — annotated rather than filtered, so the
    user can see why a connection has stopped being useful and remove it. The
    pickers leave them out.
    """
    uid = key_info.wallet.user
    asked = (network or "").strip().lower() or None
    res = await _contacts_across(uid, asked)
    labels = await get_payjoin_contact_labels(uid)

    on_network = None
    if asked:
        on_network = set(await list_silnt_user_ids_for_network(asked))

    cache = {}
    async def uname(u):
        if u not in cache:
            acct = await get_account(u)
            cache[u] = (acct.username if acct and acct.username else u)
        return cache[u]
    for group in res.values():
        for d in group:
            d["counterparty_username"] = await uname(d["counterparty_user_id"])
            d["label"] = labels.get(d["id"], "")
            if on_network is not None:
                d["on_network"] = d["counterparty_user_id"] in on_network
    return res


@silnt_api_router.post("/api/v1/payjoin/contacts/{cid}/approve")
async def api_payjoin_contact_approve(
    cid: str, key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """The TARGET of a pending request approves it -> ACCEPTED (mutual)."""
    c = await get_payjoin_contact(cid)
    if not c or c.target_user_id != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Request not found.")
    if c.status != "PENDING":
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Not pending.")
    await set_payjoin_contact_status(cid, "ACCEPTED")
    await _notify_tango(
        c.requester_user_id,
        "Tango",
        "Your connection request was accepted. You can send a Tango proposal now.",
    )
    return {"status": "ACCEPTED"}


@silnt_api_router.post("/api/v1/payjoin/contacts/{cid}/decline")
async def api_payjoin_contact_decline(
    cid: str, key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """The TARGET declines a pending request -> status DECLINED (kept so the
    requester sees the outcome; they dismiss it to remove)."""
    c = await get_payjoin_contact(cid)
    if not c or c.target_user_id != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Request not found.")
    if c.status != "PENDING":
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Not pending.")
    # NOT NOTIFIED, on purpose. A push is the wrong way to be told no: it
    # arrives on a lock screen, it cannot be softened, and the requester loses
    # nothing by finding out when they next open the app, where the outcome is
    # already listed under Connections. Accepting is news the other side is
    # waiting for; declining is not.
    await set_payjoin_contact_status(cid, "DECLINED")
    return {"status": "DECLINED"}


@silnt_api_router.delete("/api/v1/payjoin/contacts/{cid}")
async def api_payjoin_contact_remove(
    cid: str, key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Either party removes the connection (pending or accepted).

    ANY UNFINISHED TANGO BETWEEN THEM GOES WITH IT. A round that is not
    terminal holds both sides' coins, and /accept and /sign do not re-check the
    connection — only /rounds does, at proposal. So without this a severed
    connection left a live round behind: the coins stayed reserved until it
    expired, and the other side could still carry it through to a broadcast
    with somebody who had just cut them off.

    Cancelled BEFORE the connection row goes, so a failure leaves both in
    place. The other order could sever the connection and leave the round it
    was supposed to take with it, which is the state this exists to prevent.
    """
    from .helpers.tango import CONNECTION_REMOVED

    c = await get_payjoin_contact(cid)
    uid = key_info.wallet.user
    if not c or uid not in (c.requester_user_id, c.target_user_id):
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not found.")

    other_uid = (
        c.target_user_id if c.requester_user_id == uid else c.requester_user_id
    )
    cancelled = 0
    for rnd in await list_live_tango_rounds_between(uid, other_uid, c.network):
        await update_tango_round(
            rnd.id, status="CANCELLED", reject_reason=CONNECTION_REMOVED
        )
        cancelled += 1
    if cancelled and other_uid:
        # No amount, the same rule as every other push here.
        await _notify_tango(
            other_uid,
            "Tango cancelled",
            "A connection was removed. Any unfinished Tango with them is off "
            "and your coins are free again.",
        )

    await delete_payjoin_contact(cid)
    return {"status": "REMOVED", "tangos_cancelled": cancelled}


@silnt_api_router.post("/api/v1/payjoin/contacts/{cid}/label")
async def api_payjoin_contact_label(
    cid: str, data: ContactLabelData,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Set/clear this user's PRIVATE label for a connection (only they see it)."""
    c = await get_payjoin_contact(cid)
    uid = key_info.wallet.user
    if not c or uid not in (c.requester_user_id, c.target_user_id):
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not found.")
    problem = too_long("A label", data.label, PARTNER_LABEL_MAX)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)
    await set_payjoin_contact_label(cid, uid, data.label or "")
    return {"status": "ok"}


@silnt_api_router.get("/api/v1/payjoin/payers")
async def api_payjoin_payers(
    network: Optional[str] = None,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """My connected counterparties, for the partner and payer pickers. Only
    ACCEPTED connections. Includes this user's private label (shown if set).

    With `network`, only those who have a wallet on it. Connections made before
    the request endpoint started refusing off-network ones are still in the
    table, and offering them here is offering a round that /accept will refuse
    — the dead end three screens from the choice that caused it. Without it,
    every connection, which is what older clients already get.
    """
    uid = key_info.wallet.user
    asked = (network or "").strip().lower() or None
    pairs = await _accepted_across(uid, asked)
    labels = await get_payjoin_contact_labels(uid)

    on_network = None
    if asked:
        on_network = set(await list_silnt_user_ids_for_network(asked))

    payers = []
    for p in pairs:
        if on_network is not None and p["user_id"] not in on_network:
            continue
        acct = await get_account(p["user_id"])
        if acct and acct.username:
            payers.append({
                "user_id": p["user_id"], "username": acct.username,
                "label": labels.get(p["contact_id"], ""),
            })
    payers.sort(key=lambda x: (x["label"] or x["username"]).lower())
    return {"payers": payers}


@silnt_api_router.post("/api/v1/payjoin/invoices")
async def api_payjoin_create_invoice(
    data: CreateInvoiceData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """A (payee) creates a directed invoice for payer B. A picks their receiving
    wallet + one contributed input + B (from the dropdown) + amount/memo."""
    payee_uid = key_info.wallet.user
    problem = too_long("A memo", data.memo, MEMO_MAX)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)

    # A's receiving wallet
    rd = await get_payjoin_descriptor(data.receiver_descriptor_id)
    if not rd or rd.user_id != payee_uid:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Your wallet not found.")

    # resolve payer B
    payer = await get_account_by_username(data.payer_username)
    if not payer:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Payer username not found.")
    if payer.id == payee_uid:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="You can't invoice yourself.")

    # payer must be an accepted connection ON THIS DESCRIPTOR'S NETWORK
    # (consent-based; no invoicing strangers, and no borrowing consent given
    # for another network).
    connected = await list_accepted_contact_user_ids(payee_uid, rd.network)
    if payer.id not in set(connected):
        raise HTTPException(
            status_code=HTTPStatus.FORBIDDEN,
            detail=(
                f"You can only invoice someone you are connected to on "
                f"{rd.network}. Send a connection request first."
            ),
        )

    # A's contributed input must not already be reserved
    reserved = await get_reserved_outpoints(payee_uid)
    ri = data.receiver_input
    if f"{ri['txid']}:{ri['vout']}" in reserved:
        raise HTTPException(status_code=HTTPStatus.CONFLICT,
                            detail="That input is already reserved by another pending PayJoin.")

    # A's payment address at next-unused receive index (avoid reuse)
    host, port, tls, network = await _fulcrum_cfg(rd.network)
    try:
        pay_index = next_unused_receive_index(rd.descriptor, network, host, port, use_tls=tls)
    except Exception as e:
        logger.warning(f"payjoin: next-index sync failed, using 0: {e}")
        pay_index = 0
    payment_address = derive_descriptor_address(rd.descriptor, network, 0, pay_index)

    payee_acct = await get_account(payee_uid)
    payee_username = (payee_acct.username if payee_acct else None) or payee_uid

    inv = await create_payjoin_invoice(
        payee_user_id=payee_uid, payee_username=payee_username,
        payee_descriptor_id=rd.id, payee_input=data.receiver_input,
        payment_address=payment_address,
        payer_user_id=payer.id, payer_username=data.payer_username,
        amount_sats=data.amount_sats, fee_rate=data.fee_rate, memo=data.memo,
    )
    return inv.dict()


@silnt_api_router.get("/api/v1/payjoin/invoices")
async def api_payjoin_invoices(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Open invoices directed to me (to pay)."""
    uid = key_info.wallet.user
    payable = await list_payjoin_invoices_for_payer(uid)
    return {"payable": [r.dict() for r in payable]}


@silnt_api_router.post("/api/v1/payjoin/invoices/{rid}/pay")
async def api_payjoin_pay_invoice(
    rid: str, data: PayInvoiceData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """B (payer) pays an OPEN invoice: commits wallet + inputs. siLNt builds the
    merged PSBT (B's inputs + A's pre-chosen input) and moves to CLAIMED. Both
    then sign the same unsigned PSBT."""
    req = await get_payjoin_request(rid)
    if not req or req.sender_user_id != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Invoice not found.")
    if req.status != "OPEN":
        raise HTTPException(status_code=HTTPStatus.CONFLICT,
                            detail=f"Invoice is no longer open (state {req.status}).")

    # B's wallet
    sd = await get_payjoin_descriptor(data.sender_descriptor_id)
    if not sd or sd.user_id != key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Your wallet not found.")

    # B's inputs must not be reserved
    reserved = await get_reserved_outpoints(key_info.wallet.user)
    clash = [f"{u['txid']}:{u['vout']}" for u in data.sender_inputs
             if f"{u['txid']}:{u['vout']}" in reserved]
    if clash:
        raise HTTPException(status_code=HTTPStatus.CONFLICT,
                            detail="Some of your selected inputs are already reserved.")

    # A's wallet + pre-chosen input (stored at invoice creation)
    rd = await get_payjoin_descriptor(req.receiver_descriptor_id)
    if not rd:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Payee wallet missing.")
    payee_input = json.loads(req.receiver_input)

    host, port, tls, network = await _fulcrum_cfg(rd.network)
    try:
        built = build_merged_payjoin(
            sender_descriptor=sd.descriptor,           # payer B
            sender_inputs=data.sender_inputs,
            receiver_descriptor=rd.descriptor,         # payee A
            receiver_input=payee_input,
            network=network,
            destination=req.payment_address,           # A's address
            amount=req.amount_sats,
            fee_rate=req.fee_rate,
        )
    except Exception as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=f"Build failed: {e}")

    await update_payjoin_request(
        rid, status="CLAIMED",
        sender_descriptor_id=sd.id,
        sender_inputs=json.dumps(data.sender_inputs),
        fee_sats=built["fee"],
        unsigned_psbt=built["psbt_base64"],
    )
    return {"status": "CLAIMED", "unsigned_psbt": built["psbt_base64"]}


# ── list requests ─────────────────────────────────────────────────────────────
@silnt_api_router.get("/api/v1/payjoin/requests")
async def api_payjoin_requests(
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    uid = key_info.wallet.user
    incoming = await list_payjoin_requests_for_receiver(uid)
    outgoing = await list_payjoin_requests_for_sender(uid)
    try:
        blindbit = await get_backend_config(DEFAULT_CONFIG_NETWORK)
        mempool_base = blindbit.mempool_url or "https://mempool.space"
        seen = set()
        for r in [*incoming, *outgoing]:
            if r.status == "BROADCAST" and r.txid and r.id not in seen:
                seen.add(r.id)
                try:
                    st = await get_tx_status(mempool_base, r.txid)
                    if st and st.get("confirmed"):
                        await update_payjoin_request(r.id, status="CONFIRMED")
                        r.status = "CONFIRMED"
                except Exception:
                    pass  # explorer hiccup — leave as BROADCAST, retry next fetch
    except Exception:
        pass  # config/explorer unavailable — non-fatal, statuses unchanged
    return {
        "incoming": [r.dict() for r in incoming],
        "outgoing": [r.dict() for r in outgoing],
    }


@silnt_api_router.get("/api/v1/payjoin/requests/{rid}/unsigned")
async def api_payjoin_unsigned(
    rid: str, key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    req = await get_payjoin_request(rid)
    uid = key_info.wallet.user
    if not req or uid not in (req.sender_user_id, req.receiver_user_id):
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Request not found.")
    if not req.unsigned_psbt:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="No unsigned PSBT yet — invoice not paid.")
    return {"status": req.status, "unsigned_psbt": req.unsigned_psbt}


# ── either party submits their signed copy; broadcast when BOTH present ───────
@silnt_api_router.post("/api/v1/payjoin/requests/{rid}/sign")
async def api_payjoin_sign(
    rid: str, data: SignPayjoinData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    req = await get_payjoin_request(rid)
    uid = key_info.wallet.user
    if not req or uid not in (req.sender_user_id, req.receiver_user_id):
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Request not found.")
    if req.status != "CLAIMED":
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail=f"Cannot sign in state {req.status}.")

    # store this party's signed copy in their slot (payee=receiver, payer=sender)
    if uid == req.receiver_user_id:
        await update_payjoin_request(rid, receiver_signed_psbt=data.signed_psbt)
    else:
        await update_payjoin_request(rid, sender_signed_psbt=data.signed_psbt)

    req = await get_payjoin_request(rid)
    # still waiting on the other party?
    if not (req.receiver_signed_psbt and req.sender_signed_psbt):
        return {"status": "CLAIMED", "waiting_for_other": True}

    # both present → combine + broadcast
    try:
        result = combine_and_finalize([req.receiver_signed_psbt, req.sender_signed_psbt])
    except Exception as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=f"Combine failed: {e}")
    if not result["finalized"]:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail=f"Not fully signed: {result.get('finalize_error')}")

    tx_hex = result["tx_hex"]    
    _sd = await get_payjoin_descriptor(req.sender_descriptor_id)
    _net = _sd.network if _sd else "signet"
    try:
        txid = await _broadcast_via_mempool(tx_hex, _net)
    except HTTPException:
        await update_payjoin_request(rid, tx_hex=tx_hex)
        raise
    except Exception as e:
        await update_payjoin_request(rid, tx_hex=tx_hex)
        raise HTTPException(status_code=HTTPStatus.BAD_GATEWAY, detail=f"Broadcast failed: {e}")

    await update_payjoin_request(rid, status="BROADCAST", tx_hex=tx_hex, txid=txid)
    return {"status": "BROADCAST", "txid": txid, "waiting_for_other": False}


# ── cancel (payee cancels OPEN invoice) / abandon (payer backs out) ──────────
@silnt_api_router.post("/api/v1/payjoin/requests/{rid}/cancel")
async def api_payjoin_cancel(
    rid: str, key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    req = await get_payjoin_request(rid)
    uid = key_info.wallet.user
    if not req or uid not in (req.sender_user_id, req.receiver_user_id):
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Request not found.")
    if req.status in ("BROADCAST", "CANCELLED"):
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Already terminal.")
    who = "payee" if uid == req.receiver_user_id else "payer"
    await update_payjoin_request(rid, status="CANCELLED", reject_reason=f"cancelled by {who}")
    return {"status": "CANCELLED"}


@silnt_api_router.get("/api/v1/admin/fulcrum/health")
async def api_fulcrum_health(
    network: str = Query("signet"),
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """
    Health = Fulcrum reachable AND in sync with the chain tip (mempool/esplora).
    Mirrors the BlindBit health check. Returns up/down + whether heights diverge.
    """    
    cfg = await get_backend_config(network)
    host = getattr(cfg, "fulcrum_host", "") or ""
    port = int(getattr(cfg, "fulcrum_port", 50003) or 50003)
    tls = bool(getattr(cfg, "fulcrum_tls", False))
    mp_url = (getattr(cfg, "mempool_url", "") or "").rstrip("/")

    if not host:
        await notify_service_health_change("Fulcrum", False, "Fulcrum host not configured.")
        return {"ok": False, "in_sync": False, "error": "Fulcrum host not configured.",
                "fulcrum_height": None, "tip_height": None, "behind_by": None, "latency_ms": None}

    started = _time.monotonic()
    try:
        c = ElectrumClient(host, port, use_tls=tls)
        c.connect()
        ver = c.server_version()
        fh = c.server_height()
        c.close()
        latency_ms = int((_time.monotonic() - started) * 1000)
    except Exception as exc:
        latency_ms = int((_time.monotonic() - started) * 1000)
        await notify_service_health_change("Fulcrum", False, str(exc)[:120])
        return {"ok": False, "in_sync": False, "error": str(exc)[:200],
                "fulcrum_height": None, "tip_height": None, "behind_by": None,
                "latency_ms": latency_ms}
    try:
        fh_int = int(fh)
    except (TypeError, ValueError):
        fh_int = 0
    if not fh_int or fh_int <= 0:
        await notify_service_health_change("Fulcrum", False, "No block height returned.")
        return {"ok": False, "in_sync": False, "error": "Fulcrum returned no block height.",
                "fulcrum_height": fh, "tip_height": None, "behind_by": None,
                "latency_ms": latency_ms}
    fh = fh_int

    # chain tip from mempool/esplora for the sync comparison
    tip_height = None
    if mp_url:
        try:
            async with httpx.AsyncClient(timeout=8.0, verify=False) as client:
                rt = await client.get(f"{mp_url}/api/blocks/tip/height")
            if rt.status_code == 200:
                tip_height = int(rt.text.strip())
        except Exception:
            tip_height = None

    if tip_height is None:
        await notify_service_health_change("Fulcrum", True)
        return {"ok": True, "in_sync": None, "error": "Could not fetch chain tip to compare.",
                "fulcrum_height": fh, "tip_height": None, "behind_by": None,
                "latency_ms": latency_ms, "server_version": ver}

    behind_by = tip_height - fh
    in_sync = behind_by <= FULCRUM_SYNC_TOLERANCE
    await notify_service_health_change("Fulcrum", True)
    return {
        "ok": True, "in_sync": in_sync, "error": None,
        "fulcrum_height": fh, "tip_height": tip_height, "behind_by": behind_by,
        "latency_ms": latency_ms, "server_version": ver,
    }

# ── SP send contacts (per-user private address book) ──────────────────────────
@silnt_api_router.get("/api/v1/contacts")
async def api_sp_contacts_list(
    network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    # The address book is per-network; require it explicitly so a mainnet build
    # can't be served a signet account's contacts (and vice versa).
    if not network:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="A `network` query parameter is required (e.g. ?network=mainnet).",
        )
    rows = await list_sp_contacts(key_info.wallet.user, network)
    # Is a saved SP address still one a WhiSPa wallet holds?
    #
    # A raw address is frozen at the moment it was saved. Its owner can delete
    # that wallet and make another, and nothing tells the sender: the name in
    # their address book still looks right, and a payment to it is gone. So
    # each one is checked against the wallets that exist now.
    #
    # `whispa` is TRUE (a live WhiSPa wallet holds it), FALSE (no live WhiSPa
    # wallet does — which is a non-WhiSPa recipient OR a wallet that is gone,
    # and the server cannot tell those apart), or NULL for a BitMail contact,
    # which is resolved through DNS at send time and so is never stale.
    out = []
    verified = await sp_addresses_in_use(
        {c.value for c in rows if c.kind == "sp"}, network
    )
    for c in rows:
        d = c.dict()
        d["whispa"] = (
            None if c.kind != "sp" or c.unreadable
            else (c.value or "").strip().lower() in verified
        )
        out.append(d)
    return {"contacts": out}


@silnt_api_router.post("/api/v1/contacts")
async def api_sp_contacts_create(
    data: CreateSpContactData,
    network: Optional[str] = Query(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    if not network:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="A `network` query parameter is required (e.g. ?network=mainnet).",
        )
    value = (data.value or "").strip()
    if not value:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Recipient is required.")
    if "@" in value:
        user, _, domain = value.partition("@")
        if not user or not domain or "." not in domain:
            raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Invalid BitMail name.")
    elif not (value.startswith("sp1") or value.startswith("tsp1")):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Recipient must be a BitMail name (name@domain) or an SP address (sp1…/tsp1…).",
        )
    # A contact is stored per network and only ever offered on that network, so
    # one on the wrong chain is a send that cannot succeed, saved under a name
    # that says it can. Same rule and same wording as the send itself.
    require_recipient_network(value, network)
    # A BitMail carries no chain, so the line above let it through. Resolve it
    # once: one that points at the other chain is refused here, not on the day
    # somebody pays it. A lookup that cannot answer does not refuse.
    problem = await bitmail_chain_mismatch(value, network)
    if problem:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)
    try:
        c = await create_sp_contact(key_info.wallet.user, data.label, value, network)
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))
    return c.dict()

@silnt_api_router.patch("/api/v1/contacts/{cid}")
async def api_sp_contacts_update(
    cid: str,
    data: UpdateSpContactData,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    if data.label is None and data.value is None:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Nothing to change.",
        )
    try:
        if data.value is not None:
            value = (data.value or "").strip()
            problem = contact_value_problem(value)
            if problem:
                raise ValueError(problem)
            # Same shapes create accepts: a BitMail name or an SP address.
            if "@" in value:
                user, _, domain = value.partition("@")
                if not user or not domain or "." not in domain:
                    raise ValueError("Invalid BitMail name.")
            elif not (value.startswith("sp1") or value.startswith("tsp1")):
                raise ValueError(
                    "Recipient must be a BitMail name (name@domain) or an SP "
                    "address (sp1…/tsp1…)."
                )
            if "@" in value:
                net = await get_sp_contact_network(cid, key_info.wallet.user)
                problem = await bitmail_chain_mismatch(value, net) if net else None
                if problem:
                    raise ValueError(problem)
            await update_sp_contact_value(cid, key_info.wallet.user, value)
        if data.label is not None:
            await update_sp_contact_label(cid, key_info.wallet.user, data.label)
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))
    return {"ok": True}


@silnt_api_router.delete("/api/v1/contacts/{cid}")
async def api_sp_contacts_delete(
    cid: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    await delete_sp_contact(cid, key_info.wallet.user)
    return {"ok": True}


# ── Tango change: the Lightning address it is sent to ───────────────────────
#
# Optional, per user, per network. With one set, a round's change output is
# paid to the INSTANCE's SP address and the value sent here minus a fee;
# without one, the change lands in the user's own wallet exactly as it does
# today. See TANGO_CHANGE_CREDIT.md and helpers/tangopayout.py.

async def _require_payout_network(network: str) -> None:
    """Mainnet, and somewhere to pay from.

    A Lightning payout off mainnet would have the instance buying faucet coins
    with real sats — see tangopayout.PAYOUT_NETWORKS, which is not an operator
    preference. Off mainnet the change stays on chain in its owner's wallet,
    which is what every round did before this feature existed.
    """
    cfg = await get_backend_config(network)
    if not cfg.payout_offered(network):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                f"Tango change is not paid out over Lightning on {network}; "
                f"it stays in your wallet on chain. A Lightning address is a "
                f"mainnet endpoint and {network} coins are not worth real "
                f"sats."
            ),
        )


@silnt_api_router.get("/api/v1/tango/ln-address")
async def api_tango_ln_address_get(
    network: str = Query(...),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """What is saved, and what this instance would do with it.

    Returns the configuration alongside the address so the clients do not
    hardcode a fee or a threshold that the backend can change under them —
    and so the setting can state the smallest change worth routing rather
    than leaving the user to discover it.
    """
    cfg = await get_backend_config(network)
    offered = cfg.payout_offered(network)
    saved = (
        await get_tango_ln_address(key_info.wallet.user, network)
        if offered
        else None
    )
    # `ready` folds in whether the payout wallet can currently cover a payout,
    # so a depleted server stops offering the setting rather than accepting an
    # address it cannot pay. The REASON is deliberately not returned: "the
    # service is low on Lightning funds" is an invitation to work out how low.
    ready = cfg.tango_payout_ready(network)
    if ready:
        ready = bool((await tango_payout_liquidity(network)).get("ok"))
    return {
        "offered": offered,
        "ready": ready,
        "address": (saved or {}).get("address") or "",
        # An address with the switch off: kept, not routing. The clients show
        # it as off with a way back on, rather than an empty field.
        "enabled": bool((saved or {}).get("enabled")),
        "min_sendable": (saved or {}).get("min_sendable"),
        "max_sendable": (saved or {}).get("max_sendable"),
        "fee_pct": cfg.tango_change_fee_pct,
        "fee_floor_sats": cfg.tango_change_fee_floor_sats,
        "min_change_sats": min_change_to_route(
            cfg.tango_change_fee_pct, cfg.tango_change_fee_floor_sats
        ),
    }


@silnt_api_router.put("/api/v1/tango/ln-address")
async def api_tango_ln_address_set(
    data: TangoLnAddressData,
    network: str = Query(...),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Save it, having proved it can actually be paid.

    RESOLVED HERE AND NOT AT PAYOUT TIME. By payout the change output has left
    the user's wallet and become ours, so an address that turns out to be
    unreachable, or a provider whose minimum is above a typical change, is a
    problem we cannot hand back. Both are cheap to find out now, while the
    person is looking at the field.
    """
    await _require_payout_network(network)
    cfg = await get_backend_config(network)
    try:
        endpoint = await resolve_ln_address(data.address)
    except LnAddressError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))

    # The smallest payout this instance would ever send, against the smallest
    # this provider will accept. A provider with a 1,000-sat minimum cannot
    # take a 546-sat change, and saying so now beats a failed payout later.
    floor = min_change_to_route(
        cfg.tango_change_fee_pct, cfg.tango_change_fee_floor_sats
    )
    if floor is not None:
        smallest = payout_plan(
            floor,
            fee_pct=cfg.tango_change_fee_pct,
            fee_floor_sats=cfg.tango_change_fee_floor_sats,
        )
        if smallest.routed and not endpoint.accepts_sats(smallest.net_sats):
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=(
                    f"That address accepts at least "
                    f"{endpoint.min_sendable_msat // 1000} sats, and the "
                    f"smallest change payout is {smallest.net_sats}. Use an "
                    f"address that accepts small payments."
                ),
            )

    await set_tango_ln_address(
        key_info.wallet.user,
        network,
        data.address.strip().lower(),
        endpoint.min_sendable_msat,
        endpoint.max_sendable_msat,
    )
    return {"ok": True, **endpoint.dict()}


@silnt_api_router.put("/api/v1/tango/ln-address/enabled")
async def api_tango_ln_address_enabled(
    data: TangoLnAddressEnabledData,
    network: str = Query(...),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Stop or resume routing, keeping the address.

    NOT A DELETE, which is what this used to be. Switching the setting off
    deleted the row, so the only way back on was to remember the address and
    type it again — and an empty field does not say whether anything was ever
    saved. Here the address outlives the decision and the switch is the thing
    a round reads.

    No resolution on the way back on: the address was proved payable when it
    was saved, and re-proving it would make turning it on fail for a provider
    that happens to be down right now. A payout that cannot be delivered is
    the retry loop's problem, and it reports it.
    """
    if data.enabled:
        await _require_payout_network(network)
    found = await set_tango_ln_address_enabled(
        key_info.wallet.user, network, data.enabled
    )
    if not found:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND,
            detail="No Lightning address is saved for this network.",
        )
    return {"ok": True, "enabled": bool(data.enabled)}


@silnt_api_router.delete("/api/v1/tango/ln-address")
async def api_tango_ln_address_delete(
    network: str = Query(...),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Forget the address. Rounds stop routing, as with the switch, and this
    server stops holding it — which is the separate half of the decision."""
    await delete_tango_ln_address(key_info.wallet.user, network)
    return {"ok": True}



# ── Tango change payouts: collect, then deliver ─────────────────────────────


async def _tango_tx_depth(network: str, txid: str) -> int:
    """Confirmations for a broadcast round's transaction, 0 if not yet mined.

    Two reads rather than one, because an explorer's tx status gives the block
    it is in and not how deep that is. A failure anywhere returns 0, which
    delays a payout rather than paying one early — the safe direction when the
    alternative is paying out against a transaction a reorg removes.
    """
    from .helpers.tangopayoutrun import confirmations

    cfg = await get_backend_config(network)
    base = (cfg.mempool_url or "").rstrip("/")
    if not base:
        return 0
    try:
        async with httpx.AsyncClient(timeout=15) as c:
            st = await c.get(f"{base}/api/tx/{txid}/status")
            if st.status_code != 200:
                return 0
            block_height = (st.json() or {}).get("block_height")
            if not block_height:
                return 0
            tip = await c.get(f"{base}/api/blocks/tip/height")
            if tip.status_code != 200:
                return 0
            tip_height = int(tip.text.strip())
    except (httpx.HTTPError, ValueError) as e:
        logger.warning(f"tango payout: depth check for {txid}: {_exc_text(e)}")
        return 0
    return confirmations(tip_height, block_height)


async def enqueue_tango_payouts() -> int:
    """Turn confirmed routed change outputs into payout obligations.

    Idempotent by the payouts table's primary key (txid, vout): a rescan, a
    restart or two sweeps overlapping cannot create a second obligation for
    one output.

    The FEE IS COMPUTED HERE, once, and stored. Recomputing it at payment time
    would price the same payout differently if the operator changed the
    percentage in between, and the figure in the ledger has to be the figure
    that was charged.
    """
    from .helpers.tangopayout import payout_plan

    made = 0
    rounds = await list_broadcast_tango_rounds_with_payouts()
    for rnd in rounds:
        cfg = await get_backend_config(rnd.network)
        if not cfg.tango_payout_ready(rnd.network):
            continue
        values, vouts = _tango_outputs(rnd)
        if not values:
            continue
        # _tango_tx_depth already returns a COUNT, so compare it directly
        # rather than handing it to is_confirmed_enough, which takes two
        # heights.
        depth = await _tango_tx_depth(rnd.network, rnd.txid)
        if depth < max(1, int(cfg.tango_change_min_confirmations or 1)):
            continue
        for role, routed, spk, change, user_id in (
            ("a", rnd.a_payout, rnd.a_change_spk, rnd.a_change_sats, rnd.a_user_id),
            ("b", rnd.b_payout, rnd.b_change_spk, rnd.b_change_sats, rnd.b_user_id),
        ):
            if not routed or not spk or not change or not user_id:
                continue
            vout = vouts.get(spk.lower())
            if vout is None:
                logger.warning(
                    f"tango payout: {rnd.id} routed {role}'s change but that "
                    f"script is not in the broadcast transaction"
                )
                continue
            if await get_tango_payout(rnd.txid, vout):
                continue
            saved = await get_tango_ln_address(user_id, rnd.network)
            # DELIBERATELY IGNORES `enabled`. By here the round has already
            # routed: the change output paid this instance and the value is
            # owed. Someone who turned the setting off afterwards is still
            # owed it, and the address they saved is still where it goes.
            # Reading the switch here would strand the money instead.
            address = (saved or {}).get("address") or ""
            if not address:
                # They cleared the setting between the round and now. The
                # money is still owed, so the row is created anyway — with no
                # address it is unpayable, which is visible in the console
                # rather than silently skipped forever.
                logger.warning(
                    f"tango payout: {rnd.id}/{role} has no Lightning address"
                )
            plan = payout_plan(
                int(change),
                fee_pct=cfg.tango_change_fee_pct,
                fee_floor_sats=cfg.tango_change_fee_floor_sats,
            )
            if not plan.routed:
                # The change was routed by a round planned under a different
                # fee, and under today's it would not be. The user is owed the
                # whole thing rather than nothing.
                logger.warning(
                    f"tango payout: {rnd.id}/{role} change {change} does not "
                    f"clear today's fee ({plan.reason}); paying it in full"
                )
                gross, fee, net = int(change), 0, int(change)
            else:
                gross, fee, net = plan.gross_sats, plan.fee_sats, plan.net_sats
            if await create_tango_payout(
                txid=rnd.txid, vout=vout, round_id=rnd.id, user_id=user_id,
                network=rnd.network, role=role, ln_address=address,
                gross_sats=gross, fee_sats=fee, net_sats=net,
            ):
                made += 1
    return made


async def _attempt_tango_payout(
    row: dict, balance_sats: Optional[int] = None
) -> str:
    """One delivery attempt. Returns the new status, or 'deferred'.

    Resolve, ask for an invoice, pay it. Each step can fail two ways and the
    difference decides everything downstream — see tangopayoutrun.status_after.

    `balance_sats` is the payout wallet's balance as read once at the top of
    the pass, not per row: see tangopayoutrun.should_defer for why a payout the
    wallet cannot cover is held back rather than attempted, and why an unknown
    balance attempts anyway.
    """
    from .helpers.lnaddress import (
        LnAddressError,
        LnAddressTemporaryError,
        request_invoice,
        resolve as resolve_ln_address_now,
    )
    from .helpers.tangopayoutrun import (
        failure_body,
        next_attempt_at,
        next_deferral_at,
        operator_alert,
        owed_age_seconds,
        should_defer,
        status_after,
        DEFER_REASON,
        PAYOUT_FAILED_TITLE,
        PAYOUT_STOPPED_TITLE,
    )

    txid, vout = row["txid"], int(row["vout"])
    attempts = int(row["attempts"] or 0) + 1
    permanent = False
    error = ""
    bolt11 = ""

    cfg = await get_backend_config(row["network"])
    wallet_id = (cfg.tango_change_payout_wallet_id or "").strip()
    address = (row.get("ln_address") or "").strip()

    # Before anything is spent. A wallet that cannot cover this payout is not a
    # Lightning failure and must not eat one of the six attempts — the user
    # would be told "could not be sent" over an operator's empty wallet. Note
    # `attempts` is NOT written here, and the age cap inside should_defer is
    # what stops a payout being deferred in silence forever.
    # `address` first: a payout with nowhere to go is unpayable whatever the
    # wallet holds, and deferring it would delay by up to a day the one message
    # the user can act on.
    if address and should_defer(
        balance_sats,
        int(row.get("net_sats") or 0),
        owed_for_seconds=owed_age_seconds(row.get("created_at"), int(time.time())),
    ):
        await update_tango_payout(
            txid, vout,
            next_attempt_at=next_deferral_at(int(time.time())),
            last_error=DEFER_REASON,
        )
        logger.warning(
            f"tango payout {txid}:{vout} deferred: payout wallet holds "
            f"{balance_sats} sats against {row.get('net_sats')} owed here"
        )
        return "deferred"

    if not address:
        permanent, error = True, "No Lightning address on record for this payout."
    elif not wallet_id:
        # Ours, and not retryable by waiting — but not the user's fault either,
        # so it is not 'unpayable'. An operator has to fix it.
        error = "No payout wallet is configured on this server."
    else:
        try:
            endpoint = await resolve_ln_address_now(address)
            bolt11 = await request_invoice(endpoint, int(row["net_sats"]))
            # THE LAST THING BEFORE THE MONEY MOVES. A payout should never
            # reach here on anything but mainnet — PAYOUT_NETWORKS refuses the
            # setting off it, so no address is saved and no round routes — and
            # this fires anyway, on the invoice itself. It is what makes "a
            # test chain's change never leaves as real sats" a property of the
            # code rather than of one constant nobody re-reads before widening
            # it. See helpers/bolt11net.py.
            mismatch = invoice_network_mismatch(bolt11, row["network"])
            if mismatch:
                bolt11 = ""
                raise LnAddressError(mismatch)
        except LnAddressTemporaryError as e:
            error = str(e)
        except LnAddressError as e:
            permanent, error = True, str(e)
        except Exception as e:
            error = _exc_text(e)

    if bolt11 and not error:
        try:
            from lnbits.core.services import pay_invoice

            payment = await pay_invoice(
                wallet_id=wallet_id,
                payment_request=bolt11,
                description=f"Tango change payout {txid[:12]}…:{vout}",
                extra={"tag": "silnt_tango_change", "round": row["round_id"]},
            )
            payment_hash = getattr(payment, "payment_hash", None) or getattr(
                payment, "checking_id", None
            )
            await update_tango_payout(
                txid, vout,
                status="paid",
                attempts=attempts,
                bolt11=bolt11,
                payment_hash=payment_hash,
                paid_at=int(time.time()),
                last_error=None,
            )
            logger.info(
                f"tango payout {txid}:{vout} paid {row['net_sats']} sats "
                f"(fee {row['fee_sats']})"
            )
            return "paid"
        except Exception as e:
            # No route, no liquidity, an invoice that expired while we held it.
            # Ours to fix, and worth retrying.
            error = _exc_text(e)

    status = status_after(attempts, permanent)
    fields = {
        "status": status,
        "attempts": attempts,
        "last_error": (error or "unknown")[:500],
    }
    if status == "pending":
        fields["next_attempt_at"] = next_attempt_at(int(time.time()), attempts)
    await update_tango_payout(txid, vout, **fields)
    logger.warning(
        f"tango payout {txid}:{vout} attempt {attempts} -> {status}: {error}"
    )

    # Tell them once, when it stops being retried. NO AMOUNT — this goes
    # through Google in plaintext.
    if status != "pending" and not row.get("notified"):
        # The operator first: theirs is the actionable half, and until this
        # existed a payout stopping produced nothing but a log line. It is a
        # plain ntfy rather than notify_service_health_change on purpose —
        # that dedups on a service's up/down state, so an operator already
        # told the wallet was low would hear nothing about the payouts
        # stopping underneath it.
        await send_ntfy_notification(
            PAYOUT_STOPPED_TITLE,
            operator_alert(
                status, txid, vout, attempts, int(row.get("net_sats") or 0), error
            ),
            tags=["money_with_wings", "warning"],
            priority="high" if status == "failed" else "default",
        )
        await _notify_tango(
            row["user_id"], PAYOUT_FAILED_TITLE, failure_body(status)
        )
        await update_tango_payout(txid, vout, notified=True)
    return status


async def run_tango_payouts() -> dict:
    """One pass: check we can pay, create what is due, deliver what is owed."""
    out = {"enqueued": 0, "paid": 0, "retrying": 0, "stopped": 0, "deferred": 0}
    # First, because it is the thing an operator needs to hear about and it
    # must not be skipped by an enqueue that throws. Fires an ntfy only on a
    # crossing, in either direction, and revives stopped payouts on the way up.
    #
    # It also hands back the balance it read, which is what the deferral below
    # runs on — one wallet read per pass rather than one per payout.
    liq = {}
    try:
        liq = await check_tango_payout_liquidity() or {}
    except Exception as e:
        logger.error(f"[silnt] tango payout liquidity check: {_exc_text(e)}")
    balances = {
        net: state.get("balance_sats") for net, state in liq.items()
    }
    try:
        out["enqueued"] = await enqueue_tango_payouts()
    except Exception as e:
        logger.error(f"[silnt] tango payout enqueue: {_exc_text(e)}")

    try:
        due = await list_due_tango_payouts()
    except Exception as e:
        logger.error(f"[silnt] tango payout queue: {_exc_text(e)}")
        return out

    for row in due:
        network = row.get("network")
        balance = balances.get(network)
        try:
            status = await _attempt_tango_payout(row, balance_sats=balance)
        except Exception as e:
            # One stuck payout must not stop the others.
            logger.error(
                f"[silnt] tango payout {row.get('txid')}: {_exc_text(e)}"
            )
            continue
        if status == "paid":
            out["paid"] += 1
            # Spend it from the figure the rest of this pass is judged
            # against. The balance was read once, and five payouts of 1,000
            # against a wallet holding 2,000 would otherwise all look fundable
            # and three of them would burn an attempt finding out.
            if balance is not None:
                balances[network] = max(
                    0, balance - int(row.get("net_sats") or 0)
                )
        elif status == "pending":
            out["retrying"] += 1
        elif status == "deferred":
            out["deferred"] += 1
        else:
            out["stopped"] += 1
    return out


async def tango_payout_liquidity(network: str) -> dict:
    """Can the payout wallet cover a new obligation, and by how much?

    Read live rather than cached: a balance that was fine a minute ago is not
    an answer to "may this round route", and the alternative is taking
    somebody's change against a number that has since gone.

    A balance this cannot read reports ok=False. The safe direction: not
    offering the feature for a few minutes costs a user a privacy improvement,
    and offering it against an unknown balance costs them a coin.
    """
    from .helpers.tangopayoutrun import (
        available_sats,
        can_route,
        liquidity_reason,
    )

    cfg = await get_backend_config(network)
    threshold = max(0, int(cfg.tango_change_min_wallet_balance_sats or 0))
    wallet_id = (cfg.tango_change_payout_wallet_id or "").strip()
    out = {
        "wallet_id": wallet_id,
        "threshold_sats": threshold,
        "balance_sats": None,
        "owed_sats": 0,
        "available_sats": 0,
        "ok": False,
        "reason": None,
    }
    if not wallet_id:
        out["reason"] = "No payout wallet is configured."
        return out

    try:
        from lnbits.core.crud import get_wallet

        wallet = await get_wallet(wallet_id)
    except Exception as e:
        logger.warning(f"tango payout liquidity: wallet lookup: {_exc_text(e)}")
        wallet = None
    if not wallet:
        out["reason"] = "The configured payout wallet could not be read."
        return out

    msat = getattr(wallet, "balance_msat", None)
    if msat is None:
        msat = getattr(wallet, "balance", 0) or 0
    balance = int(msat) // 1000

    totals = await tango_payout_totals(network)
    owed = int(totals.get("owed_sats") or 0)
    available = available_sats(balance, owed)

    out.update({
        "balance_sats": balance,
        "owed_sats": owed,
        "available_sats": available,
        "ok": can_route(available, threshold),
        "reason": liquidity_reason(available, threshold),
    })
    return out


async def check_tango_payout_liquidity() -> dict:
    """Fire an ntfy when the payout wallet crosses the operator's floor, and
    revive stopped payouts when it crosses back up.

    notify_service_health_change dedups per service and fires on BOTH
    transitions, so a top-up is announced too — otherwise an operator who
    refilled the wallet would have to guess whether it took.

    THE RECOVERY DOES WORK, not just a notification. A payout that stopped
    because the wallet was empty stays 'failed' forever otherwise: the due
    queue selects 'pending' only, so topping the wallet up moved nothing until
    somebody pressed retry on each row by hand. The state has to be read BEFORE
    notify_service_health_change writes it, which is the whole reason
    service_health_state exists.
    """
    from .helpers.tangopayoutrun import (
        requeue_on_recovery,
        LIQUIDITY_SERVICE,
        REQUEUE_STATUS,
    )

    seen = {}
    # One network today, and LIQUIDITY_SERVICE is a single state row rather
    # than one per network — a second entry here would need the service name
    # to carry the network, or the second iteration would read the state the
    # first just wrote.
    for network in ("mainnet",):
        cfg = await get_backend_config(network)
        if not cfg.tango_change_payout_enabled:
            continue
        state = await tango_payout_liquidity(network)
        seen[network] = state
        detail = state.get("reason") or (
            f"{state.get('available_sats')} sats available against a "
            f"{state.get('threshold_sats')} sat floor."
        )
        was_ok = await service_health_state(LIQUIDITY_SERVICE)
        await notify_service_health_change(
            LIQUIDITY_SERVICE, bool(state.get("ok")), detail
        )
        if not requeue_on_recovery(was_ok, bool(state.get("ok"))):
            continue
        try:
            revived = await requeue_failed_tango_payouts(network)
        except Exception as e:
            logger.error(f"[silnt] tango payout requeue: {_exc_text(e)}")
            continue
        if not revived:
            continue
        logger.info(
            f"[silnt] tango payouts: payout wallet recovered, requeued "
            f"{revived} {REQUEUE_STATUS} payout(s) on {network}"
        )
        await send_ntfy_notification(
            "Tango payouts requeued",
            f"The payout wallet is back above its floor. {revived} stopped "
            f"payout(s) on {network} are being retried.",
            tags=["money_with_wings"],
        )
    return seen


async def tango_address_pin(network: str) -> dict:
    """Is the stored change address the one pinned in the environment?

    Read here rather than in the policy helper so the comparison itself stays
    pure and testable without an environment; see
    helpers/tangopayout.payout_address_pin for what the three states mean and
    why an unset pin is not a failure.
    """
    from .helpers.appenv import silnt_env
    from .helpers.tangopayout import PAYOUT_ADDRESS_PIN_ENV, payout_address_pin

    cfg = await get_backend_config(network)
    state, reason = payout_address_pin(
        cfg.tango_change_sp_address or "", silnt_env(PAYOUT_ADDRESS_PIN_ENV)
    )
    return {"state": state, "reason": reason, "env": PAYOUT_ADDRESS_PIN_ENV}


async def tango_routing_status(network: str) -> dict:
    """Why rounds are or are not routing their change right now.

    AN EMPTY PAYOUT LEDGER HAS FIVE CAUSES and the admin page showed none of
    them. Routing is deliberately silent to users — a setting that is not
    offered, rather than an error telling them how low the Lightning balance
    is — so when nothing happens there is nothing anywhere that says which of
    these it was:

      * the payout wallet is not on this chain (and so would be buying
        faucet coins with real sats, or cannot be asked which chain it is on)
      * the instance is not configured (address, scan key, payout wallet)
      * the payout wallet cannot cover a new obligation
      * rounds routed but the transaction is not deep enough yet
      * rounds were broadcast and NONE of them routed

    Each one needs a different thing done about it, and working that out meant
    reading five tables. This answers it in one place.
    """
    from .helpers.tangopayoutrun import DEFAULT_MIN_CONFIRMATIONS

    cfg = await get_backend_config(network)
    liq = await tango_payout_liquidity(network)
    pin = await tango_address_pin(network)
    wallet_id = (cfg.tango_change_payout_wallet_id or "").strip()
    offered = cfg.payout_offered(network)
    gates = [
        {
            "name": "network",
            "ok": offered,
            # Two things, and an operator reading a 'no' needs to know which:
            # the chain is refused outright off mainnet, and a payout wallet
            # is something they can go and set.
            "detail": f"{network} change can be paid out, from the payout "
                      f"wallet below"
            if offered
            else f"{network} change is never routed — it stays on chain in "
                 f"the user's own wallet. A Lightning address is a mainnet "
                 f"endpoint and {network} coins are not worth real sats."
            if network.strip().lower() != "mainnet"
            else "mainnet change can be routed, but there is no payout wallet "
                 "set to send it from",
        },
        {
            "name": "enabled",
            "ok": bool(cfg.tango_change_payout_enabled),
            "detail": "the setting is switched on for this instance"
            if cfg.tango_change_payout_enabled
            else "turned off in the backend configuration",
        },
        {
            "name": "sp_address",
            "ok": bool((cfg.tango_change_sp_address or "").strip()),
            "detail": "the change output has somewhere to pay",
        },
        {
            "name": "scan_key",
            "ok": bool((cfg.tango_change_scan_secret or "").strip()),
            "detail": "without it the instance cannot derive the output it is "
                      "paid at, so configured means both or neither",
        },
        {
            "name": "payout_wallet",
            "ok": bool(wallet_id),
            "detail": "somewhere to pay the value on from",
        },
        {
            # NOT a configuration question: this one asks whether the stored
            # configuration is still the one the operator put there.
            "name": "address_pin",
            "ok": pin["state"] != "mismatch",
            "detail": pin["reason"] or "the stored address matches the "
                                       "environment it is pinned to",
        },
        {
            "name": "liquidity",
            "ok": bool(liq.get("ok")),
            "detail": liq.get("reason")
            or f"{liq.get('available_sats')} sats available against a "
               f"{liq.get('threshold_sats')} sat floor",
        },
    ]
    counts = await tango_routing_counts(network)
    return {
        "offering": all(g["ok"] for g in gates),
        "gates": gates,
        # Said separately from the gates, because "not pinned" does not stop
        # anything — it only means nothing is checking.
        "address_pin": pin,
        # What actually happened, which is the half a configuration check
        # cannot answer: a correctly configured instance whose users have not
        # saved a Lightning address routes nothing, for ever, with every gate
        # green.
        "min_confirmations": max(
            1, int(cfg.tango_change_min_confirmations or DEFAULT_MIN_CONFIRMATIONS)
        ),
        **counts,
    }


@silnt_api_router.get("/api/v1/admin/tango/payouts")
async def api_admin_tango_payouts(
    network: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Every payout and where it got to, plus the totals.

    Includes the Lightning address each one was sent to, which is the whole
    reason it is stored: "I never received it" is answered by what the row
    says, not by what the user's setting says today.
    """
    require_admin(key_info)
    rows = await list_tango_payouts(
        network=network, status=status, limit=limit, offset=offset
    )
    return {
        "payouts": rows,
        "totals": await tango_payout_totals(network),
        # Why the list is the length it is. An empty one is the common case to
        # explain, and it has five causes that need five different things.
        "routing": await tango_routing_status(
            network or DEFAULT_CONFIG_NETWORK
        ),
        # The balance, what is already owed against it, and whether the floor
        # is still clear. An operator looking at a stuck payout is usually
        # looking at this.
        "liquidity": await tango_payout_liquidity(
            network or DEFAULT_CONFIG_NETWORK
        ),
    }


@silnt_api_router.post("/api/v1/admin/tango/payouts/{txid}/{vout}/retry")
async def api_admin_tango_payout_retry(
    txid: str,
    vout: int,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Put a stopped payout back in the queue.

    The two ways one stops both have fixes an operator or a user can apply —
    a corrected address, a rebalanced channel — and neither of them un-stops
    the row on its own. Attempts reset, so the backoff starts over rather than
    waiting an hour on the first try.
    """
    require_admin(key_info)
    row = await get_tango_payout(txid, vout)
    if not row:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="No such payout.")
    if row["status"] == "paid":
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="That payout has already been paid.",
        )
    # Re-read the address: the usual reason a payout is being retried is that
    # the user fixed it, and retrying the old one would fail the same way.
    # `enabled` is not consulted — this is a debt from a round that already
    # routed, and switching the setting off does not cancel it.
    saved = await get_tango_ln_address(row["user_id"], row["network"])
    address = (saved or {}).get("address") or row["ln_address"]
    await requeue_tango_payout(txid, vout, address)
    return {"ok": True, "status": "pending"}


@silnt_api_router.get("/api/v1/tango/payouts")
async def api_my_tango_payouts(
    network: str = Query(...),
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """A user's own payouts, so "where is my change?" has an answer in the app
    rather than only in the admin console.

    `last_error` is replaced rather than passed through. It is written for an
    operator — a raw provider exception, or the deferral reason, which says the
    payout wallet is short — and a user who knows their own payout amount and
    is told the wallet cannot cover it has a lower bound on the instance's
    balance. See tangopayoutrun.user_facing_error for what they get instead.
    """
    from .helpers.tangopayoutrun import user_facing_error

    rows = await list_tango_payouts_for_user(key_info.wallet.user, network)
    for row in rows:
        row["last_error"] = user_facing_error(row.get("status") or "")
    return {"payouts": rows}

# ── Admin: delete a user account ──────────────────────────────────────────────
async def _resolve_account(identifier: str):
    """Resolve a username-or-email to (user_id, username). (None, None) if not found."""
    ident = (identifier or "").strip()
    if not ident:
        return (None, None)
    try:
        acct = await get_account_by_username(ident)
        if acct:
            return (acct.id, getattr(acct, "username", None) or ident)
    except Exception:
        pass
    if "@" in ident:
        uid, uname = await get_account_id_by_email(ident)
        if uid:
            return (uid, uname or ident)
    return (None, None)


@silnt_api_router.get(
    "/api/v1/admin/account/lookup",
    dependencies=[Depends(require_trusted_device_admin)],
)
async def api_admin_account_lookup(
    identifier: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    require_admin(key_info)
    user_id, username = await _resolve_account(identifier)
    if not user_id:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="No such account.")
    wallets = await get_silnt_wallets(user_id)
    hr_addresses = await get_user_hr_addresses(user_id)
    return {
        "user_id": user_id,
        "username": username,
        "wallet_count": len(wallets),
        "bitmail_addresses": hr_addresses,
        "is_self": user_id == key_info.wallet.user,
    }


@silnt_api_router.post(
    "/api/v1/admin/account/delete",
    dependencies=[Depends(require_trusted_device_admin)],
)
async def api_admin_account_delete(
    data: AdminDeleteAccountData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    require_admin(key_info)
    user_id, username = await _resolve_account(data.identifier)
    if not user_id:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="No such account.")
    if (data.confirm_username or "").strip() != (username or ""):
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="Confirmation does not match the account username.")
    if user_id == key_info.wallet.user:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="You can't delete your own admin account from here.")
    try:
        if user_id == getattr(lnbits_settings, "super_user", None):
            raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                                detail="The superuser account can't be deleted.")
    except HTTPException:
        raise
    except Exception:
        pass
    if data.delete_bitmail:
        try:
            cf = await get_cloudflare_config()
            if cf and getattr(cf, "api_token", "") and getattr(cf, "zone_id", ""):
                for hr in await get_user_hr_addresses(user_id):
                    if "@" in hr:
                        try:
                            await delete_bip353_record(cf.api_token, cf.zone_id, cf.domain, hr.split("@", 1)[0])
                        except Exception as e:
                            logger.warning(f"admin delete: BitMail DNS cleanup failed for {hr}: {e}")
        except Exception as e:
            logger.warning(f"admin delete: BitMail cleanup skipped: {e}")
    try:
        stats = await delete_all_silnt_data_for_user(user_id)
    except Exception as e:
        logger.error(f"admin delete: siLNt data removal failed for {user_id}: {e}")
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                            detail="Could not remove the user's wallet data. Account not deleted.")
    try:
        await delete_account(user_id)
    except Exception as e:
        logger.error(f"admin delete: LNbits account removal failed for {user_id}: {e}")
        raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                            detail="Wallet data removed, but the account could not be fully deleted.")
    logger.info(f"admin {key_info.wallet.user} deleted account {user_id} ({username}): {stats}")
    return {"deleted": True, "username": username, "wallet_ids": stats.get("wallet_ids", [])}

# ── Admin: delete a user account ──────────────────────────────────────────────
@silnt_api_router.get(
    "/api/v1/admin/accounts",
    dependencies=[Depends(require_trusted_device_admin)],
)
async def api_admin_accounts_list(
    network: str = Query("signet"),
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    require_admin(key_info)
    out = []
    for uid in await list_silnt_user_ids_for_network(network):
        acct = await get_account(uid)
        # Skip orphaned references: siLNt rows whose LNbits account no longer
        # exists (deleted user leaving stale device/descriptor rows).
        if not acct:
            continue
        # get_account may return an object or a mapping depending on LNbits
        # version — read defensively so an odd shape can't 500 the page.
        uname = getattr(acct, "username", None)
        email = getattr(acct, "email", None)
        if uname is None and isinstance(acct, dict):
            uname = acct.get("username")
            email = acct.get("email")
        wallets = await get_silnt_wallets(uid, network)
        out.append({
            "user_id": uid,
            "username": uname or uid,
            "email": email or "",
            "wallet_count": len(wallets),
            "bitmail_addresses": await get_user_hr_addresses(uid),
            "is_self": uid == key_info.wallet.user,
        })
    out.sort(key=lambda a: (a["username"] or "").lower())
    return {"accounts": out}

# ── Ntfy notifications config (admin only) ───────────────────────────────────
@silnt_api_router.get("/api/v1/ntfy/config")
async def api_get_ntfy_config(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> NtfyConfig:
    require_admin(key_info)
    return await get_ntfy_config()


@silnt_api_router.put("/api/v1/ntfy/config")
async def api_update_ntfy_config(
    data: NtfyConfig,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> NtfyConfig:
    require_admin(key_info)
    # Normalize: trim server URL, clean the topic list, validate priority.
    data.server_url = (data.server_url or "https://ntfy.bitaurus.net").strip().rstrip("/")
    data.topics = [t.strip() for t in (data.topics or []) if t and t.strip()]
    if data.priority not in ("min", "low", "default", "high", "urgent"):
        data.priority = "default"
    if data.enabled and (not data.server_url or not data.topics):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="A server URL and at least one topic are required to enable ntfy.",
        )
    return await update_ntfy_config(data)


@silnt_api_router.post("/api/v1/ntfy/test")
async def api_test_ntfy(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    require_admin(key_info)
    cfg = await get_ntfy_config()
    if not cfg.enabled:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Ntfy is disabled.")
    result = await send_ntfy_notification(
        title="siLNt test notification",
        message="If you can read this, ntfy notifications are working.",
        tags=["white_check_mark"],
    )
    if not result.get("sent"):
        raise HTTPException(
            status_code=HTTPStatus.BAD_GATEWAY,
            detail=f"No notifications delivered. {result.get('errors') or result.get('skipped') or ''}",
        )
    return result

# ── whispa-matcher (out-of-process BIP-352 matching) ─────────────────────────
#
# Configured and watched from the admin page, next to BlindBit and Fulcrum. The
# token is write-only: it is the service's bearer credential, so GET says
# `token_set` and nothing more. See helpers/rust_matcher.py for what the modes
# mean and why the service can only ever add an answer source, never remove one.

def _matcher_view(cfg: Optional[RustMatcherConfig]) -> dict:
    from .helpers import rust_matcher

    base = cfg or RustMatcherConfig()
    return {
        "configured": cfg is not None,
        "source": rust_matcher.settings_source(),
        "enabled": base.enabled,
        "networks": base.networks,
        "url": base.url,
        "token_set": bool(base.token),
        "mode": base.mode,
        "timeout": base.timeout,
    }


@silnt_api_router.get("/api/v1/admin/matcher/config")
async def api_get_matcher_config(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> dict:
    require_admin(key_info)
    from .crud import get_rust_matcher_config

    return _matcher_view(await get_rust_matcher_config())


@silnt_api_router.put("/api/v1/admin/matcher/config")
async def api_update_matcher_config(
    data: RustMatcherConfig,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> dict:
    require_admin(key_info)
    from .crud import get_rust_matcher_config, update_rust_matcher_config
    from .helpers import rust_matcher

    data.url = (data.url or "").strip().rstrip("/")
    data.mode = (data.mode or "").strip().lower()
    if data.mode not in (rust_matcher.MODE_SHADOW, rust_matcher.MODE_ACTIVE):
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="Mode must be shadow or active.")
    nets = [n.strip().lower() for n in (data.networks or "").split(",") if n.strip()]
    if data.enabled and not nets:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST,
                            detail="Name at least one network (for example signet), or all.")
    data.networks = ",".join(nets)
    try:
        data.timeout = max(1.0, min(600.0, float(data.timeout)))
    except (TypeError, ValueError):
        data.timeout = 120.0

    # Refuse at SAVE what a scan would silently ignore: a form that says
    # "enabled" over a configuration nothing uses is the failure to avoid.
    if data.enabled:
        problem = rust_matcher.url_problem(data.url)
        if problem:
            raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=problem)
        stored = await get_rust_matcher_config()
        incoming = (data.token or "").strip()
        will_have = (stored.token if stored else "") if not incoming else ("" if incoming == "-" else incoming)
        if len(will_have) < 16:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail="Enter the service's token (at least 16 characters) before enabling it.",
            )
    saved = await update_rust_matcher_config(data)
    await rust_matcher.refresh_from_db(force=True)
    return _matcher_view(saved)


@silnt_api_router.delete("/api/v1/admin/matcher/config")
async def api_forget_matcher_config(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> dict:
    """Forget what was saved and hand the decision back to the environment."""
    require_admin(key_info)
    from .crud import forget_rust_matcher_config
    from .helpers import rust_matcher

    await forget_rust_matcher_config()
    await rust_matcher.refresh_from_db(force=True)
    return _matcher_view(None)


@silnt_api_router.get("/api/v1/admin/matcher/health")
async def api_matcher_health(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> dict:
    """Is the service up, does it take our token, and what has it been doing.

    Probes on the page's own schedule; the state-change ntfy lives in the
    background loop (`probe_matcher_health`) so a page left open and a page
    closed behave alike. A matcher that is switched off is `enabled: false`, not
    an outage.
    """
    require_admin(key_info)
    from .helpers import rust_matcher

    await rust_matcher.refresh_from_db(force=True)
    nets = rust_matcher.active_networks()
    out: dict = {
        "enabled": bool(nets),
        "networks": sorted(nets),
        "mode": None,
        "source": rust_matcher.settings_source(),
        "stats": rust_matcher.stats(),
        "ok": False, "reachable": False, "token_ok": None,
        "version": None, "latency_ms": None, "error": "",
    }
    if not nets:
        return out
    cfg = rust_matcher.any_config()
    if cfg is None:
        out["error"] = "Enabled, but the URL or token is not usable; matching stays in-process."
        return out
    out["mode"] = cfg.mode
    out.update(await rust_matcher.probe(cfg))
    return out


# ── Turnstile (the registration form's bot check) ────────────────────────────

@silnt_api_router.get("/api/v1/auth/signup-config")
async def api_signup_config() -> dict:
    """What the signup form needs to know before it can render. PUBLIC.

    Public because the caller has no account yet — the same reason
    register-start and register-verify are. Nothing here is a secret: the site
    key is embedded in every page that renders the widget, and the terms
    version is a number.

    THE SITE KEY IS PUBLISHED ONLY WHEN A SECRET IS SET, and that pairing is
    the point. A site key alone renders a widget whose answer nothing verifies
    — the form would look guarded and would not be. Withholding it instead
    makes the client fall back to the maths question, which is weak and
    honest, rather than strong-looking and fake.

    Served from the backend rather than baked into the web build so a key can
    be rotated without a redeploy. A rotation that needs a rebuild is a
    rotation that does not happen.
    """
    from .crud import get_turnstile_config
    from .helpers.terms import TERMS_EFFECTIVE, TERMS_VERSION
    from .helpers.turnstile import turnstile_enabled

    cfg = await get_turnstile_config()
    enabled = turnstile_enabled(cfg.secret_key)
    return {
        "turnstile_site_key": cfg.site_key if enabled else "",
        "terms_version": TERMS_VERSION,
        "terms_effective": TERMS_EFFECTIVE,
    }


@silnt_api_router.get("/api/v1/turnstile/config")
async def api_get_turnstile_config(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> dict:
    """The admin view of the keys. The secret is never returned.

    `secret_set` instead of the value, because the admin page only needs to
    answer "is this configured" and a credential echoed into a page is a
    credential in a screenshot, a browser cache and a support ticket.
    """
    require_admin(key_info)
    from .crud import get_turnstile_config
    from .helpers.turnstile import turnstile_enabled

    cfg = await get_turnstile_config()
    return {
        "site_key": cfg.site_key,
        "secret_set": turnstile_enabled(cfg.secret_key),
        "enforce": cfg.enforce,
    }


@silnt_api_router.put("/api/v1/turnstile/config")
async def api_update_turnstile_config(
    data: TurnstileConfig,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
) -> dict:
    require_admin(key_info)
    from .crud import get_turnstile_config, update_turnstile_config
    from .helpers.turnstile import turnstile_enabled

    data.site_key = (data.site_key or "").strip()
    if data.enforce not in ("browser", "always"):
        data.enforce = "browser"
    # An empty secret keeps the stored one; "-" clears it. update_turnstile_config
    # carries the reasoning.
    saved = await update_turnstile_config(data)

    # Saving a site key with no secret anywhere is the one combination that
    # produces a form that LOOKS protected, so it is refused at the door
    # rather than quietly ignored by signup-config.
    cfg = await get_turnstile_config()
    if saved.site_key and not turnstile_enabled(cfg.secret_key):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                "A site key without a secret key renders a widget nothing "
                "verifies. Save both, or clear the site key."
            ),
        )
    return {
        "site_key": cfg.site_key,
        "secret_set": turnstile_enabled(cfg.secret_key),
        "enforce": cfg.enforce,
    }


# ── Admin alerts (e.g. BitMail tampering) ────────────────────────────────────
@silnt_api_router.get("/api/v1/admin/alerts")
async def api_admin_alerts_list(
    include_acknowledged: bool = False,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    require_admin(key_info)
    alerts = await list_admin_alerts(include_acknowledged=include_acknowledged)
    return {
        "alerts": [a.dict() for a in alerts],
        "open_count": await count_open_admin_alerts(),
    }


@silnt_api_router.post("/api/v1/admin/alerts/{alert_id}/ack")
async def api_admin_alert_ack(
    alert_id: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    require_admin(key_info)
    ok = await acknowledge_admin_alert(alert_id)
    if not ok:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Alert not found.")
    return {"acknowledged": True, "id": alert_id}

_tamper_sweep_lock = asyncio.Lock()


async def _notify_and_mark_tamper(bitmail: str, detail: str) -> None:
    """Send the tamper ntfy once and, on success, mark the open alert notified so
    subsequent sweeps stay quiet. Kept separate so ntfy count tracks alert rows."""
    try:
        _ntfy_res = await send_ntfy_notification(
            title="BitMail tampering detected",
            message=detail,
            tags=["rotating_light"],
            priority="urgent",
        )
        logger.warning(f"tamper sweep: ntfy result for {bitmail}: {_ntfy_res}")
        if _ntfy_res and _ntfy_res.get("sent"):
            await mark_tamper_notified("bitmail_tamper", bitmail)
    except Exception as e:
        logger.warning(f"tamper sweep: ntfy failed for {bitmail}: {e}")

async def run_bitmail_tamper_sweep() -> dict:
    """
    Check EVERY BitMail siLNt issued: resolve its DNS TXT and compare to the SP
    address we recorded. Any mismatch → an admin alert (once, until acknowledged)
    + an urgent ntfy. This detects tampering with any user's BitMail proactively,
    independent of whether anyone is sending to it. Best-effort — never raises.
    Returns a small summary.
    """
    # Prevent overlapping sweeps (scheduled loop + manual endpoint, or a slow
    # run) from racing the check-then-create dedup and producing duplicate
    # alerts/ntfys for the same bitmail. If one is already running, skip — it
    # covers the same BitMails.
    if _tamper_sweep_lock.locked():
        return {"checked": 0, "mismatches": 0, "skipped": "already_running"}
    async with _tamper_sweep_lock:
        return await _run_bitmail_tamper_sweep_inner()

async def _run_bitmail_tamper_sweep_inner() -> dict:
    try:
        cf = await get_cloudflare_config()
        our_domain = (getattr(cf, "domain", "") or "").strip().lower()
    except Exception:
        our_domain = ""
    if not our_domain:
        return {"checked": 0, "mismatches": 0, "skipped": "no_domain"}

    try:
        issued = await list_approved_bitmails()
    except Exception as e:
        logger.error(f"tamper sweep: could not list issued BitMails: {e}")
        return {"checked": 0, "mismatches": 0, "error": str(e)[:120]}

    checked = 0
    mismatches = 0
    for row in issued:
        uname = (row.get("final_username") or "").strip()
        expected = (row.get("sp_address") or "").strip()
        if not uname or not expected:
            continue
        # If the owning wallet has been deleted, this is a stale record left over
        # from a wallet removal. Purge it (request row + any alerts) and skip — a
        # dead wallet must not keep generating tamper checks/alerts. This also
        # self-heals orphans created before delete-time cleanup existed.
        wid = (row.get("wallet_id") or "").strip()
        owner = await get_silnt_wallet(wid) if wid else None
        if wid and not owner:
            try:
                await delete_bip353_requests_for_wallet(wid)
                await delete_admin_alerts_for_wallet(wid)
                logger.info(f"tamper sweep: purged stale BitMail records for deleted wallet {wid}")
            except Exception as e:
                logger.warning(f"tamper sweep: could not purge stale records for {wid}: {e}")
            continue
        bitmail = f"{uname}@{our_domain}"
        # A BitMail the owner has REMOVED is not one to watch. Removing it deletes
        # the DNS record on purpose but leaves the approved request row (it keeps
        # the wallet's lifetime BitMail cap and reserves the username), so without
        # this the sweep resolved every removed name on every pass, found nothing
        # published, and logged it each time. Live = the wallet (or the labeled
        # address the request was for) still carries this exact BitMail.
        if owner is not None:
            aid = (row.get("address_id") or "").strip()
            try:
                if aid:
                    addr = await get_wallet_address(aid)
                    carried = (getattr(addr, "hr_address", "") or "") if addr else ""
                else:
                    carried = getattr(owner, "hr_address", "") or ""
            except Exception:
                carried = bitmail          # cannot tell: keep checking, never skip on doubt
            if carried.strip().lower() != bitmail.lower():
                continue
        checked += 1
        try:
            resolved = bip353_resolve(bitmail)
            raw = (resolved.get("result", "") or "").strip()
            # An instruction that carries no Silent Payments address is NOT "nothing
            # to compare": a record repointed to something else is the tamper this
            # sweep exists to catch, so the raw text stands in and fails the
            # comparison below.
            result = sp_from_uri(raw) or raw
        except Exception:
            # A resolution failure is not proof of tampering (DNS hiccup, record
            # removed by the owner, etc.) — don't alert on it here.
            continue
        if not result:
            continue
        if result.lower() == expected.lower():
            # Resolves correctly — clear any stale open tamper alert for this
            # bitmail (e.g. the DNS record was corrected after a prior alert).
            try:
                cleared = await resolve_open_alerts_for("bitmail_tamper", bitmail)
                if cleared:
                    logger.warning(f"tamper sweep: cleared {cleared} stale alert(s) for {bitmail} (now matches)")
            except Exception as e:
                logger.warning(f"tamper sweep: could not clear stale alert for {bitmail}: {e}")
            continue
        if result.lower() != expected.lower():
            mismatches += 1
            detail = (
                f"{bitmail} resolves to {result} but siLNt issued it for {expected}. "
                f"The DNS record may have been tampered with to redirect funds."
            )
            # De-dupe on the tamper SIGNATURE (bitmail  rogue address), including
            # acknowledged rows, so dismissing an ongoing tamper doesn't resurrect it.
            if await tamper_signature_alerted(bitmail, result):
                continue
            # No alert yet — create exactly one row, then notify for it.
            try:
                await create_admin_alert(
                    kind="bitmail_tamper",
                    severity="critical",
                    title=f"BitMail tampering: {bitmail}",
                    detail=detail,
                    meta=json.dumps({
                        "bitmail": bitmail,
                        "resolved_sp": result,
                        "expected_sp": expected,
                        "user_id": row.get("user_id"),
                        "wallet_id": row.get("wallet_id"),
                    }),
                )
            except Exception as e:
                logger.error(f"tamper sweep: could not record alert for {bitmail}: {e}")
            await _notify_and_mark_tamper(bitmail, detail)
    return {"checked": checked, "mismatches": mismatches}

async def probe_blindbit_health() -> None:
    """Reachability probe for the BlindBit Oracle, callable from a background
    loop (no auth). Fires the down/up ntfy via notify_service_health_change on a
    state change. Best-effort — never raises."""
    try:
        blindbit = await get_backend_config(DEFAULT_CONFIG_NETWORK)
        bb_url = (blindbit.blindbit_url or "").rstrip("/")
        if not bb_url:
            await notify_service_health_change("BlindBit Oracle", False, "URL not configured.")
            return
        try:
            async with httpx.AsyncClient(timeout=8.0, verify=False) as c:
                r = await c.get(f"{bb_url}/info")
            if r.status_code != 200:
                await notify_service_health_change("BlindBit Oracle", False, f"HTTP {r.status_code}")
                return
            int(r.json().get("height"))          # ensure it's a sane response
            await notify_service_health_change("BlindBit Oracle", True)
        except Exception as exc:
            await notify_service_health_change("BlindBit Oracle", False, str(exc)[:120])
    except Exception as e:
        logger.warning(f"probe_blindbit_health error: {e}")


async def probe_fulcrum_health() -> None:
    """Reachability probe for Fulcrum, callable from a background loop (no auth).
    Fires the down/up ntfy on a state change. Best-effort — never raises."""
    try:
        cfg = await get_backend_config(DEFAULT_CONFIG_NETWORK)
        host = getattr(cfg, "fulcrum_host", "") or ""
        port = int(getattr(cfg, "fulcrum_port", 50001) or 50001)
        tls = bool(getattr(cfg, "fulcrum_tls", False))
        if not host:
            await notify_service_health_change("Fulcrum", False, "Fulcrum host not configured.")
            return
        try:
            c = ElectrumClient(host, port, use_tls=tls)
            c.connect()
            c.server_version()
            fh = c.server_height()
            c.close()
        except Exception as exc:
            await notify_service_health_change("Fulcrum", False, str(exc)[:120])
            return
        try:
            fh_int = int(fh)
        except (TypeError, ValueError):
            fh_int = 0
        if not fh_int or fh_int <= 0:
            await notify_service_health_change("Fulcrum", False, "No block height returned.")
            return
        await notify_service_health_change("Fulcrum", True)
    except Exception as e:
        logger.warning(f"probe_fulcrum_health error: {e}")


async def probe_matcher_health() -> None:
    """Reachability probe for whispa-matcher, from the background loop. Only
    runs when matching on the service is switched on — a service nobody asked
    for being down is not an outage. Best-effort; never raises."""
    try:
        from .helpers import rust_matcher

        await rust_matcher.refresh_from_db()
        if not rust_matcher.active_networks():
            return
        cfg = rust_matcher.any_config()
        if cfg is None:
            await notify_service_health_change(
                "Rust matcher", False, "URL or token not usable.")
            return
        res = await rust_matcher.probe(cfg)
        await notify_service_health_change(
            "Rust matcher", bool(res["ok"]), res["error"] or "")
    except Exception as e:
        logger.warning(f"probe_matcher_health error: {e}")


async def run_health_probes() -> None:
    """Run the service probes once (for the background monitor loop)."""
    await probe_blindbit_health()
    await probe_fulcrum_health()
    await probe_matcher_health()


# ── Silent Payments transaction helpers ──────────────────────────────────────
#
# Shared by Tango below, and written for the Silent Payments PayJoin that used
# to live here. That feature is gone — Tango replaced it in both clients — but
# these four are about coins and transactions rather than about who is paying
# whom, so they outlived it. helpers/payjoin_sp.py, which holds the
# cryptography, stays for the same reason.
#
# NO REQUEST BELOW CARRIES A KEY, and nothing below uses one:
#
#   b_spend  the spend key. Never on this server, for any feature. Without it
#            nothing here can produce a signature, which is the guarantee that
#            matters — the witnesses arrive already made.
#   b_scan   the scan key. Held only for wallets that opted into background
#            scanning, and not read here: each party derives its own outputs at
#            home, so this works for a wallet that never uploaded one.
#   tweak    silnt.utxos.priv_key_tweak IS stored, and has been since the
#            wallet's first migration — it is the per-output half of a key
#            whose other half is b_spend, and it cannot sign alone. Nothing
#            here needs or reads it: _pj_payjoin_inputs deliberately leaves
#            PayjoinInput.priv_key_tweak unset, so the coordinator's copy of an
#            input could not sign for it even by accident.


def _pj_inputs(raw: Optional[str]) -> list:
    """The stored JSON input list, or an empty one."""
    if not raw:
        return []
    try:
        return json.loads(raw)
    except ValueError:
        return []


def _pj_payjoin_inputs(rows: list):
    """Wire rows -> helpers.payjoin_sp.PayjoinInput, public fields only.

    No priv_key_tweak is set, and that is the point: the coordinator's copy of
    an input cannot sign for it even by accident.
    """
    from .helpers.payjoin_sp import PayjoinInput

    return [
        PayjoinInput(
            txid=str(i["txid"]).lower(),
            vout=int(i["vout"]),
            pub_key=bytes.fromhex(str(i["pub_key"])),
            amount=int(i["amount"]),
        )
        for i in rows
    ]


async def _pj_own_wallet(wallet_id: str, user_id: str):
    wallet = await get_silnt_wallet(wallet_id)
    if not wallet:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="Wallet does not exist."
        )
    if wallet.user != user_id:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail="Access denied.")
    return wallet


async def _pj_validate_inputs(wallet_id: str, rows: list) -> None:
    """Every contributed input must be a spendable taproot UTXO of that wallet,
    with the x-only key the wallet's own records give it.

    Taking the key on trust from the request would let a caller name a real
    outpoint with someone else's key: the derived output would then be one
    nobody can find, and the money would be gone with nothing to appeal to.
    """
    stored = await validate_spendable_utxos(
        wallet_id,
        [{"txid": str(i["txid"]), "vout": int(i["vout"])} for i in rows],
        bool(get_scan_progress(wallet_id).get("active")),
    )
    by_outpoint = {
        (str(u["txid"]).lower(), int(u["vout"])): u
        for u in (dict(r) for r in stored)
    }
    for i in rows:
        key = (str(i["txid"]).lower(), int(i["vout"]))
        u = by_outpoint.get(key)
        if not u:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=f"{i['txid']}:{i['vout']} is not a spendable coin of this wallet.",
            )
        if int(u.get("amount") or 0) != int(i["amount"]):
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=(
                    f"{i['txid']}:{i['vout']} is {u.get('amount')} sats, not "
                    f"{i['amount']}."
                ),
            )
        want = str(u.get("pub_key") or "").lower()
        if want and want != str(i["pub_key"]).lower():
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=(
                    f"The key given for {i['txid']}:{i['vout']} is not the one "
                    f"this coin was found with."
                ),
            )


async def _pj_broadcast(network: str, tx_hex: str) -> str:
    """Send a finished Tango to the network.

    Deliberately separate from the body of /tx/broadcast rather than a shared
    helper: that endpoint also marks outpoints and records contacts for a
    single-wallet send, and refactoring the path every ordinary send goes
    through, for the benefit of a new feature, is a risk with nothing to gain.
    The two agree on what matters — the mempool URL comes from the same
    per-network backend config.
    """
    cfg = await get_backend_config(network)
    base = (cfg.mempool_url or "https://mempool.space").rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                f"{base}/api/tx",
                content=tx_hex,
                headers={"Content-Type": "text/plain"},
            )
    except httpx.HTTPError as e:
        raise HTTPException(
            status_code=HTTPStatus.BAD_GATEWAY,
            detail=f"Could not reach {base} to broadcast: {e}",
        )
    if resp.status_code != 200:
        raise HTTPException(
            status_code=HTTPStatus.BAD_GATEWAY,
            detail=f"Broadcast failed: {resp.text}",
        )
    return resp.text.strip()
# ── Tango ────────────────────────────────────────────────────────────────────
#
# A two-party equal-output mix. Nobody pays anybody: both sides put in the same
# amount and take the same amount back, so the two outputs are identical and an
# observer cannot say which belongs to which input.
#
# The parties are `a` and `b`, not payer and payee. A proposed the round, B was
# invited; that decides turn order and who owes the odd satoshi of fee, and
# nothing else.
#
# SAME KEY RULES AS THE PAYJOIN. No request here carries a scan key, a spend
# key or a tweak, and nothing here reads one. Each side derives its own two
# outputs on its own device and signs its own inputs there. helpers/tango.py
# imports the cryptography from payjoin_sp rather than restating it.
#
# THE ORDER IS FORCED, as it is for an advertised PayJoin. Every SP output
# comes from the whole input set, so A cannot derive when it proposes — half
# the set does not exist yet:
#
#   /rounds          A names a denomination and picks coins
#   /accept          B matches it, adds coins AND derives both its scripts —
#                    the first moment the complete set exists
#   /sign  (A)       A derives its two scripts and signs its own inputs
#   /sign  (B)       B signs; the two witness sets are combined and broadcast

TANGO_EXPIRY_SECONDS = 86400


def _tango_role(rnd, uid: str) -> Optional[str]:
    if rnd.a_user_id == uid:
        return "a"
    if rnd.b_user_id == uid:
        return "b"
    return None


def _tango_amounts(rnd) -> dict:
    """The stored plan, in the shape helpers/tango.py returns.

    EVERY KEY plan() returns, and tests/test_tango.py holds the two to the same
    set. `pieces` and `share` were missing when pieces arrived, and the row is
    the only place the transaction is rebuilt from: outputs_for read the
    fallbacks and saw a round of one, which refused an honest two-piece round
    at the approve step. Had the count happened to match it would instead have
    valued every output at the whole denomination rather than a piece of it —
    the same omission, paying double.
    """
    pieces = max(1, int(rnd.pieces or 1))
    return {
        "denom": rnd.denom_sats,
        "pieces": pieces,
        "share": rnd.denom_sats // pieces,
        "a_in": rnd.a_in_sats,
        "b_in": rnd.b_in_sats,
        "a_change": rnd.a_change_sats or 0,
        "b_change": rnd.b_change_sats or 0,
        "a_fee": rnd.a_fee_sats,
        "b_fee": rnd.b_fee_sats,
        "fee": rnd.fee_sats,
        "vsize": rnd.vsize,
        "clean": bool(rnd.clean),
    }


def _tango_assemble(rnd):
    """Rebuild the transaction from the row, every time.

    Never stored and reloaded: what both sides sign has to be a function of the
    frozen input set and the four scripts, and rebuilding is what makes that
    true by construction rather than by hoping nothing wrote to the column.
    """
    from .helpers.tango import assemble, spk_list

    inputs = _pj_payjoin_inputs(_pj_inputs(rnd.a_inputs) + _pj_inputs(rnd.b_inputs))
    return assemble(
        inputs,
        _tango_amounts(rnd),
        [bytes.fromhex(h) for h in spk_list(rnd.a_mix_spks or rnd.a_mix_spk)],
        [bytes.fromhex(h) for h in spk_list(rnd.b_mix_spks or rnd.b_mix_spk)],
        bytes.fromhex(rnd.a_change_spk) if rnd.a_change_spk else None,
        bytes.fromhex(rnd.b_change_spk) if rnd.b_change_spk else None,
    )


async def _tango_label_change(rnd) -> None:  # noqa: C901
    """Name both of each side's coins once the scanner has found them.

    The share as well as the change, and the share is the one that makes this
    worth doing. A Tango change coin is attributable by construction: its value
    plus a share equals an input total. A share is the coin that history was
    cut off from. Spending the two together repairs the cut, so the clients
    refuse that pairing — and they decide it from these labels, which is why a
    label that names the wrong coin is worse than no label at all. It would
    have the send guard refuse the safe combination and allow the dangerous
    one, while reading plausibly the whole time.

    So WHICH COIN IS WHICH IS READ OFF THE TRANSACTION, not off a_mix_spk and
    a_change_spk. Both shares are worth the denomination — the whole privacy
    claim, checked on both devices before either signs — so an output worth
    exactly denom is a share and anything else is change. The columns only say
    which scripts belong to which side; the chain says what they received.

    Each coin is named after the OTHER party and dated, so two rounds with one
    person do not produce two coins whose labels read identically.

    Best-effort and idempotent. Called after broadcast — when the coins almost
    certainly do not exist yet — again whenever the round is fetched, and by
    the sweeper, which is what actually catches them: a finished round is the
    one thing nobody reopens. The `change_labelled` column stops it retrying
    once every coin is named; it predates the share being labelled too, and the
    name stayed rather than spend a migration on it.
    """
    from .helpers.tango import CHANGE_LABEL, MIX_LABEL, coin_labels, spk_list

    # Labels this code wrote before, which it may replace. A coin already
    # carrying an older wording of ours should end up with the current one, and
    # a label the USER typed must survive untouched.
    our_labels = (MIX_LABEL, CHANGE_LABEL)

    if rnd.status != "BROADCAST" or rnd.change_labelled:
        return

    # The day the coins came into existence, which is the broadcast rather than
    # the proposal — updated_at is when the round reached BROADCAST.
    day = rnd.updated_at or rnd.created_at

    values, vouts = _tango_outputs(rnd)
    if not values:
        # No transaction to read, so there is nothing to be sure about. Left
        # unlabelled rather than guessed at; the sweeper tries again.
        logger.warning(f"tango {rnd.id}: no broadcast tx to read outputs from")
        return

    done = True
    for wallet_id, mix_spks, change_spk, other in (
        (rnd.a_wallet_id, rnd.a_mix_spks or rnd.a_mix_spk,
         None if rnd.a_payout else rnd.a_change_spk, rnd.b_username),
        (rnd.b_wallet_id, rnd.b_mix_spks or rnd.b_mix_spk,
         None if rnd.b_payout else rnd.b_change_spk, rnd.a_username),
    ):
        if not wallet_id:
            continue
        # A ROUTED change is not this side's coin — it pays the instance — so
        # it is not in their wallet to label and must not be counted as
        # missing. Without the None, every routed round would log "a script
        # this side derived is not in the transaction it signed" and retry
        # forever, about an output that was never theirs.
        wanted = [*spk_list(mix_spks), *([change_spk] if change_spk else [])]
        share = rnd.denom_sats // max(1, rnd.pieces or 1)
        labels = coin_labels(values, share, wanted, other, day)
        if len(labels) != len(wanted):
            # A script this side derived is not in the transaction it signed.
            # That is a real disagreement, not a slow scanner, and a label
            # written past it would be a guess.
            logger.warning(
                f"tango {rnd.id}: {len(wanted) - len(labels)} of this side's "
                f"scripts are not outputs of {rnd.txid}"
            )
            done = False
            continue
        for spk, label in labels.items():
            try:
                # By outpoint, not by key. A Tango pays two outputs to the same
                # wallet in one transaction, and (txid, vout, wallet_id) is what
                # this table promises is unique — pub_key is not.
                # False means the row is not there yet, which is the only
                # reason to come back. A coin the user has renamed counts as
                # settled — otherwise this round would be revisited every five
                # minutes for as long as it exists.
                settled = await label_utxo_at_outpoint(
                    wallet_id, rnd.txid, vouts[spk], label, replaces=our_labels
                )
                if not settled:
                    done = False
            except Exception as e:
                logger.warning(f"tango {rnd.id}: could not label coins: {e}")
                done = False
    if done:
        await update_tango_round(rnd.id, change_labelled=True)


def _tango_outputs(rnd) -> tuple:
    """({scriptPubKey hex: value}, {scriptPubKey hex: vout}) from the broadcast
    transaction, or two empty dicts.

    The value says which of a side's two coins is its share; the vout says
    which row to label. Both come from the transaction, which is the only thing
    that cannot be wrong about either.
    """
    raw = rnd.tx_hex or rnd.unsigned_tx
    if not raw:
        return {}, {}
    try:
        from embit.transaction import Transaction

        tx = Transaction.parse(bytes.fromhex(raw))
    except Exception as e:
        logger.warning(f"tango {rnd.id}: could not parse its transaction: {e}")
        return {}, {}
    values, vouts = {}, {}
    for n, o in enumerate(tx.vout):
        spk = bytes(o.script_pubkey.data).hex().lower()
        values[spk] = int(o.value)
        vouts[spk] = n
    return values, vouts


async def _notify_tango(user_id: str, title: str, body: str) -> None:
    """No amount, the same rule as every other push here."""
    try:
        from .crud import list_fcm_tokens_for_user
        from .helpers.fcm import send_fcm

        tokens = await list_fcm_tokens_for_user(user_id)
        if tokens:
            await send_fcm(tokens, title, body, {"type": "tango"})
    except Exception as e:
        logger.warning(f"tango push failed for {user_id}: {e}")


def _tango_mix_spks(spks, pieces: int, field: str = "mix_spks") -> str:
    """Validate a side's derived scripts and return them as the stored JSON.

    The COUNT is checked here rather than on the model: models.py explains why
    no length constraint may be written as a Field kwarg, and in any case the
    only number it could be checked against is the round's own `pieces`.
    """
    from .helpers.payjoin_sp import validate_spk

    got = list(spks or [])
    if len(got) != int(pieces or 1):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=(
                f"This Tango gives each side {pieces} coin(s) back, so it "
                f"needs {pieces} derived script(s); {len(got)} arrived."
            ),
        )
    for n, spk in enumerate(got):
        try:
            validate_spk(spk, f"{field}[{n}]")
        except ValueError as e:
            raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))
    lowered = [s.lower() for s in got]
    if len(set(lowered)) != len(lowered):
        # Two identical scripts would be two outputs to one key: the pieces
        # would merge on chain and the readings they buy would not exist.
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Two of this side's coins would go to the same address.",
        )
    return json.dumps(lowered)


async def _refuse_spent_tango_inputs(rnd) -> None:
    """Refuse a round whose coins no longer exist to spend, and say which.

    /accept checked both sides' coins; nothing checked them again, and a round
    lives for up to a day. In that window a coin can go: spent from another
    device, frozen, or — until the send paths learned about reservations —
    spent by an ordinary send from this very wallet.

    Until now the first anyone heard of it was the node refusing the finished
    transaction with "bad-txns-inputs-missingorspent", as a 502, after both
    people had signed. It names no coin and says nothing to do, and it reaches
    whichever side happened to sign second — who is quite likely not the one
    whose coin went.

    THE CHAIN IS ASKED, NOT ONLY THE DATABASE, and that is the part that
    matters. This wallet learns a coin was spent by SCANNING the block that
    spent it, so until the scanner reaches that height its own record still
    says unspent — which is precisely the case where the node disagrees. A
    check against our own columns would pass, cheerfully, every time.

    And when the chain says spent while our record says otherwise, the record
    is corrected here. Otherwise the coin stays in the wallet's coin list,
    gets picked for the next round, and fails exactly the same way — which is
    the loop this was found in.

    An outpoint the explorer cannot answer for is left alone. Not knowing is
    not evidence, and a round refused on a failed HTTP call would be a worse
    bug than the one this fixes.
    """
    import asyncio

    from .crud import (
        get_eligible_utxos,
        mark_utxos_confirmed_spent_by_tx,
        mark_utxos_spent_by_outpoints,
    )
    from .helpers.scan import get_outspend_status
    from .helpers.tango import spent_input_refusal

    cfg = await get_backend_config(rnd.network)
    mempool = cfg.mempool_url or "https://mempool.space"

    gone = []
    for wallet_id, raw in ((rnd.a_wallet_id, rnd.a_inputs),
                           (rnd.b_wallet_id, rnd.b_inputs)):
        if not wallet_id or not raw:
            continue
        pairs = [(str(i["txid"]), int(i["vout"])) for i in _pj_inputs(raw)]
        if not pairs:
            continue

        # Our own columns first: frozen, or a spend we already knew about.
        eligible = {
            (str(r["txid"]).lower(), int(r["vout"]))
            for r in await get_eligible_utxos(wallet_id, pairs)
        }
        mine = [f"{t}:{v}" for t, v in pairs if (t.lower(), int(v)) not in eligible]

        # Then the chain, for the ones we still believe in.
        believed = [p for p in pairs if (p[0].lower(), int(p[1])) in eligible]
        if believed:
            results = await asyncio.gather(
                *(get_outspend_status(mempool, t, v) for t, v in believed),
                return_exceptions=True,
            )
            repair = []
            for (t, v), res in zip(believed, results):
                if not isinstance(res, dict) or not res.get("spent"):
                    continue
                mine.append(f"{t}:{v}")
                # Only with a real spender. An invented txid would be worse
                # than no record: reconcile_unconfirmed_spent asks the explorer
                # about whatever is in spent_in_txid, gets "unknown" for a
                # placeholder, reads that as a spend that never happened, and
                # restores a genuinely spent coin to spendable.
                if res.get("spent_by"):
                    repair.append((
                        (t, v), res["spent_by"], bool(res.get("confirmed")),
                        res.get("block_time"),
                    ))
            for (t, v), spender, confirmed, when in repair:
                try:
                    # `when` is the block time, not now. This is a spend being
                    # DISCOVERED, often long after it happened, and spent_at is
                    # what dates the row in the transaction list — stamping the
                    # clock reported a three-week-old payment as an hour ago.
                    await mark_utxos_spent_by_outpoints(
                        wallet_id=wallet_id,
                        outpoints=[(t, v)],
                        spending_txid=spender,
                        spent_at=when,
                    )
                    # A spend already in a block is 'spent', not provisional.
                    # Left at 'unconfirmed_spent' it waits for a reconciler
                    # that only runs inside a scan, and until then the coin is
                    # neither spendable nor restorable.
                    if confirmed:
                        await mark_utxos_confirmed_spent_by_tx(wallet_id, spender)
                except Exception as e:
                    # The refusal below is the part that protects the round.
                    logger.warning(f"tango {rnd.id}: could not mark {t}:{v} spent: {e}")

        gone += mine

    if gone:
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT, detail=spent_input_refusal(gone)
        )


async def _refuse_tango_reserved(user_id: str, rows: list) -> None:
    """Refuse coins a live Tango is already holding.

    CALLED BY THE SEND PATHS TOO, and that is the point. This used to guard
    only /rounds and /accept, so a second Tango could not take a committed
    coin but an ordinary send could — and did. The round then went all the way
    to the last step, both people signed it, and the network refused it with
    "bad-txns-inputs-missingorspent", which says nothing to either of them
    about what happened or which coin it was.

    A round holds its coins for a day at most (TANGO_EXPIRY_SECONDS) and either
    side can cancel it at any point before the broadcast, so the coins are
    never stuck: the refusal says where to go and get them back.
    """
    from .helpers.tango import clashing_outpoints, reserved_refusal

    reserved = await get_reserved_tango_outpoints(user_id)
    clash = clashing_outpoints(rows, reserved)
    if clash:
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT, detail=reserved_refusal(clash)
        )


@silnt_api_router.post("/api/v1/tango/rounds")
async def api_tango_propose(
    data: ProposeTangoData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """A invites B to mix at a chosen denomination."""
    from .helpers.payjoin_sp import validate_wire_inputs
    from .helpers.tango import plan, proposal_shortfall

    uid = key_info.wallet.user
    wallet = await _pj_own_wallet(data.wallet_id, uid)

    partner = await get_account_by_username(data.partner_username)
    if not partner:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="That username does not exist."
        )
    if partner.id == uid:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Mixing with yourself changes nothing: both outputs would "
                   "be yours, so there is nothing for anyone to be unsure "
                   "about.",
        )
    # On THIS network. A connection is per-network since m037, so a signet
    # connection no longer authorises a mainnet round.
    connected = partner.id in set(
        await list_accepted_contact_user_ids(uid, wallet.network)
    )
    offer = None
    if data.offer_id:
        # Paused for abandoning matched rounds (see `_strike_board_taker`).
        pause = await _taker_pause(uid, wallet.network, int(time.time()))
        if pause:
            raise HTTPException(
                status_code=HTTPStatus.TOO_MANY_REQUESTS,
                detail=_banned_line(pause),
            )
        # A proposal that answers a board offer. The ONE hole in the connection
        # rule, and only for a round that matches a live offer exactly: without
        # that, "anyone" would mean anyone can push a proposal at anyone.
        offer = await _tango_check_board_proposal(
            uid, partner.id, connected, wallet, data
        )
    elif not connected:
        raise HTTPException(
            status_code=HTTPStatus.FORBIDDEN,
            detail=f"You can only Tango with someone you are connected to on "
                   f"{wallet.network}. Send a connection request first.",
        )

    rows = [i.dict() for i in data.inputs]
    try:
        validate_wire_inputs(rows, "inputs")
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))
    await _pj_validate_inputs(data.wallet_id, rows)
    await _refuse_tango_reserved(uid, rows)

    # Priced against A's own coins standing in for B's, so an impossible
    # denomination is refused now rather than by the person invited.
    # Provisional: the real fee depends on how many coins B brings.
    mine = _pj_payjoin_inputs(rows)
    try:
        plan(mine, mine, data.denom_sats, data.fee_rate, data.pieces)
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))
    # Room for a matcher who brings several coins: the fee grows with every
    # input and both sides pay half, so a proposal with no headroom could only
    # ever be matched by someone bringing a single coin.
    short = proposal_shortfall(mine, data.denom_sats, data.fee_rate, data.pieces)
    if short:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=short)

    # Does A want its change routed? Snapshotted now, at the moment the offer
    # is made, so the output set cannot move under a signature later.
    a_payout, payout_addr = await _tango_routes_change(uid, wallet.network)

    acct = await get_account(uid)
    rnd = await create_tango_round(
        network=wallet.network,
        a_user_id=uid,
        a_username=(acct.username if acct else None) or uid,
        a_wallet_id=data.wallet_id,
        b_user_id=partner.id,
        b_username=data.partner_username,
        denom_sats=data.denom_sats,
        fee_rate=data.fee_rate,
        a_inputs=rows,
        pieces=data.pieces,
        # A board proposal has to be answered quickly: the proposer's coins are
        # locked from this moment and the maker's are not. Accepting gives the
        # round its full day back.
        expiry_seconds=(
            ANSWER_WINDOW_SECONDS if offer else TANGO_EXPIRY_SECONDS
        ),
        a_payout=a_payout,
        payout_sp_address=payout_addr or None,
        offer_id=offer["id"] if offer else None,
        offer_public=(offer["visibility"] == "anyone") if offer else None,
    )
    await _notify_tango(
        partner.id, "Tango proposal", "Someone has sent you a Tango proposal. Open WhiSPa to look."
    )
    # Told to the proposer, who would otherwise find their own proposal gone: the
    # coins they just put in a round are what it could no longer be funded from.
    out = rnd.dict()
    out["withdrawn_proposals"] = await _take_down_unfundable_offers(uid, wallet.network)
    return out


# ── Tango change routed to the instance ─────────────────────────────────────


async def _tango_routes_change(user_id: str, network: str) -> tuple[bool, str]:
    """(routes, instance_sp_address) for one side, at the moment it joins.

    SNAPSHOTTED BY THE CALLER, never re-read. A side's setting could change
    between A signing and B signing, and the output set is what both
    signatures commit to: re-reading it would leave the two holding valid
    signatures for different transactions and the round unbroadcastable.

    Needs the whole configuration present — address, scan key and a payout
    wallet — because routing a change with any of them missing takes the coin
    and has no way to send the value on. tango_payout_ready is that
    conjunction, and it includes the mainnet-only rule.
    """
    cfg = await get_backend_config(network)
    if not cfg.tango_payout_ready(network):
        return False, ""
    # THE STORED ADDRESS HAS TO BE THE PINNED ONE.
    #
    # tango_change_sp_address is plain JSON in silnt.backend_config, so anyone
    # who can write that row redirects every future routed change to
    # themselves — and the clients cannot tell, because they verify the output
    # against the address the same round handed them. Pinning it in the
    # environment puts one copy somewhere a database write cannot reach.
    #
    # Refusing leaves the change in its owner's wallet, which is what every
    # round did before this feature existed. Taking the coin against an
    # address nothing vouches for is the only outcome worse than not routing.
    pin = await tango_address_pin(network)
    if pin["state"] == "mismatch":
        logger.error(
            f"tango payout REFUSED on {network}: {pin['reason']}"
        )
        await notify_service_health_change(
            TANGO_ADDRESS_PIN_SERVICE, False, pin["reason"] or ""
        )
        return False, ""
    if pin["state"] == "ok":
        # Dedup'd, and it fires on recovery too, so an operator who fixed a
        # stale environment variable is told it took.
        await notify_service_health_change(TANGO_ADDRESS_PIN_SERVICE, True, "")
    saved = await get_tango_ln_address(user_id, network)
    if not saved or not (saved.get("address") or "").strip():
        return False, ""
    # THE SWITCH, not just the presence of an address. A user who turned the
    # setting off keeps their address — that is what makes turning it back on
    # possible — so "has an address" stopped meaning "wants this".
    if not saved.get("enabled"):
        return False, ""
    # AND THE WALLET HAS TO BE ABLE TO PAY. Routing a change the payout wallet
    # cannot cover is taking somebody's coin on a promise — exactly the
    # failure the threshold exists to prevent — so this is checked before the
    # round routes, not after it has. The change amount is not known yet at
    # propose, so the floor alone is what is checked here; see
    # tangopayoutrun.can_route.
    liq = await tango_payout_liquidity(network)
    if not liq.get("ok"):
        logger.warning(
            f"tango payout not offered on {network}: {liq.get('reason')}"
        )
        return False, ""
    return True, cfg.tango_change_sp_address.strip()


async def _tango_payout_change_spk(rnd, role: str, inputs: list) -> dict:
    """{change_spk, tweak} for a routed side, derived here because only the
    payee can — see helpers/tangochange.py.

    The address comes off the ROUND, not the live config: an operator who
    changes the configured address must not retroactively move the output of a
    round already in flight, which both sides may already have checked.
    """
    from .helpers.tangochange import derive_payout_output

    cfg = await get_backend_config(rnd.network)
    address = (rnd.payout_sp_address or cfg.tango_change_sp_address or "").strip()
    secret = (cfg.tango_change_scan_secret or "").strip()
    if not address or not secret:
        raise HTTPException(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            detail="This server cannot route Tango change right now.",
        )
    try:
        spk, tweak = derive_payout_output(
            address, bytes.fromhex(secret), inputs, role
        )
    except Exception as e:
        logger.error(f"tango payout derivation failed for {rnd.id}/{role}: {_exc_text(e)}")
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
            detail="Could not work out where this round's change should go.",
        )
    return {"spk": spk.hex(), "tweak": tweak.hex()}


@silnt_api_router.get("/api/v1/tango/rounds")
async def api_tango_list(
    network: Optional[str] = None,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """Every round this user is in, either side, ON ONE NETWORK.

    Scoped because everything reads this list: the Rounds and Past tabs, the
    tab badge and the watcher's toasts. Unscoped it put signet rounds in the
    mainnet app under Past, and would have badged it for a signet turn.

    Without `network`, every network the caller has a wallet on — for an older
    client, which is what it already got.
    """
    uid = key_info.wallet.user
    asked = (network or "").strip().lower() or None
    if asked:
        rounds = await list_tango_rounds_for_user(uid, asked)
    else:
        rounds = []
        for net in sorted(
            {w.network for w in await get_silnt_wallets(uid) if w.network}
        ):
            rounds.extend(await list_tango_rounds_for_user(uid, net))
    # DID MY ROUND FINISH — asked of this user's own wallets, not of the
    # labeller. `change_labelled` only goes true once every coin on BOTH sides
    # has been named, so it waits on the partner opening their app; a round
    # that confirmed hours ago reads as in-flight until they do. One query for
    # the whole list rather than one per round.
    seen = await tango_txids_seen_by_user(
        uid, [r.txid for r in rounds if r.txid]
    )
    out = []
    for r in rounds:
        row = r.dict()
        row["role"] = _tango_role(r, uid)
        row["settled"] = bool(r.txid and r.txid in seen)
        out.append(row)
    return {"rounds": out}


@silnt_api_router.get("/api/v1/tango/rounds/{rid}")
async def api_tango_get(
    rid: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """One round, with which input positions are the caller's to sign.

    Also the opportunistic moment to label a change coin: by the time someone
    opens a finished round, the scanner has usually found it.
    """
    from .helpers.payjoin_sp import owner_indices

    uid = key_info.wallet.user
    rnd = await get_tango_round(rid)
    role = _tango_role(rnd, uid) if rnd else None
    if not rnd or not role:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not found.")

    await _tango_label_change(rnd)
    rnd = await get_tango_round(rid)

    out = rnd.dict()
    out["role"] = role
    a_rows = _pj_inputs(rnd.a_inputs)
    b_rows = _pj_inputs(rnd.b_inputs)
    if a_rows and b_rows:
        all_inputs = _pj_payjoin_inputs(a_rows + b_rows)
        mine = a_rows if role == "a" else b_rows
        out["my_inputs"] = sorted(
            owner_indices(all_inputs, _pj_payjoin_inputs(mine))
        )
    else:
        out["my_inputs"] = []
    return out


@silnt_api_router.post("/api/v1/tango/rounds/{rid}/accept")
async def api_tango_accept(
    rid: str,
    data: AcceptTangoData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """B matches the denomination and derives both of its outputs.

    Both scripts arrive already derived because only B can compute them, and
    this is the first moment it could: the input set is complete as of this
    request and must not change afterwards.
    """
    from .helpers.payjoin_sp import validate_spk, validate_wire_inputs
    from .helpers.tango import (
        is_expired, matcher_limit_line, max_matcher_coins, plan, require_turn,
    )

    uid = key_info.wallet.user
    rnd = await get_tango_round(rid)
    if not rnd or rnd.b_user_id != uid:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not found.")
    try:
        require_turn(rnd.status, "b")
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=str(e))
    if is_expired(rnd.status, rnd.expires_at, int(time.time())):
        raise HTTPException(
            status_code=HTTPStatus.GONE, detail="This Tango has expired."
        )

    wallet = await _pj_own_wallet(data.wallet_id, uid)
    if wallet.network != rnd.network:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"This Tango is on {rnd.network}; that wallet is not.",
        )

    rows = [i.dict() for i in data.inputs]
    try:
        validate_wire_inputs(rows, "inputs")
        if data.change_spk:
            validate_spk(data.change_spk, "change_spk")
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))
    b_mix_spks = _tango_mix_spks(data.mix_spks, rnd.pieces or 1)
    await _pj_validate_inputs(data.wallet_id, rows)
    await _refuse_tango_reserved(uid, rows)

    a_rows = _pj_inputs(rnd.a_inputs)
    overlap = {(str(i["txid"]).lower(), int(i["vout"])) for i in rows} & {
        (str(i["txid"]).lower(), int(i["vout"])) for i in a_rows
    }
    if overlap:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="A coin cannot be contributed by both sides.",
        )

    try:
        amounts = plan(
            _pj_payjoin_inputs(a_rows),
            _pj_payjoin_inputs(rows),
            rnd.denom_sats,
            rnd.fee_rate,
            rnd.pieces or 1,
        )
    except ValueError as e:
        # A matcher with plenty of coins is refused because of HOW MANY it
        # brought, not how much: say that instead of a shortfall nobody has.
        limit = max_matcher_coins(
            _pj_payjoin_inputs(a_rows), rnd.denom_sats, rnd.fee_rate, rnd.pieces or 1
        )
        if len(rows) > limit:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST, detail=matcher_limit_line(limit)
            )
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))

    # Does B want its change routed? Snapshotted here, as A's was at propose.
    b_payout, b_payout_addr = await _tango_routes_change(uid, rnd.network)

    # A routed change is derived HERE, not supplied: it pays the instance, and
    # only the payee can derive a BIP-352 output. A client that sent one would
    # be sending a script nobody checked, so the field is refused rather than
    # ignored — ignoring it would let a client believe it had chosen.
    if b_payout:
        if data.change_spk:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST,
                detail=ROUTED_CHANGE_IS_OURS_TO_DERIVE,
            )
    elif amounts["b_change"] and not data.change_spk:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"Your coins leave {amounts['b_change']} sats of change, so "
                   f"this needs a change script.",
        )

    b_change_spk = data.change_spk.lower() if data.change_spk else None
    b_payout_tweak = None
    # The whole frozen set: a BIP-352 output is derived from every input, both
    # sides' included, which is what makes either side's derivable only now.
    frozen = _pj_payjoin_inputs(a_rows) + _pj_payjoin_inputs(rows)
    if (b_payout and amounts["b_change"]) or (rnd.a_payout and amounts["a_change"]):
        if b_payout_addr and not rnd.payout_sp_address:
            # A did not route, so the round has no address on it yet.
            await update_tango_round(rid, payout_sp_address=b_payout_addr)
            rnd = await get_tango_round(rid)
    if b_payout and amounts["b_change"]:
        derived = await _tango_payout_change_spk(rnd, "b", frozen)
        b_change_spk, b_payout_tweak = derived["spk"], derived["tweak"]

    # AND A'S, HERE, NOT WHEN A SIGNS.
    #
    # A's output was derived inside A's own /sign call, which is too late for
    # the only party that has to check it. A fetches the round, verifies, and
    # assembles the transaction BEFORE it signs: at that moment a_payout_tweak
    # was still null, so the client saw an unrouted round, read it against its
    # own record saying it had asked to route, and refused — "This Tango keeps
    # your change in your wallet, but you asked for it to be sent over
    # Lightning." Every press said the same thing, because nothing could change
    # it until A signed, which it could not do. Reported 2026-10-03 on a 691
    # sat change with both sides routing.
    #
    # Everything the derivation needs exists here. The input set is frozen the
    # moment B accepts — it is the same `frozen` B's own output comes from —
    # and a_payout was snapshotted at propose. So both sides' outputs are on
    # the round from ACCEPTED onwards, which is what A reads to verify.
    a_change_spk = rnd.a_change_spk
    a_payout_tweak = rnd.a_payout_tweak
    if rnd.a_payout and amounts["a_change"]:
        derived = await _tango_payout_change_spk(rnd, "a", frozen)
        a_change_spk, a_payout_tweak = derived["spk"], derived["tweak"]

    updated = await update_tango_round(
        rid,
        status="ACCEPTED",
        a_change_spk=a_change_spk,
        a_payout_tweak=a_payout_tweak,
        b_wallet_id=data.wallet_id,
        b_inputs=json.dumps(rows),
        b_in_sats=amounts["b_in"],
        a_change_sats=amounts["a_change"],
        b_change_sats=amounts["b_change"],
        a_fee_sats=amounts["a_fee"],
        b_fee_sats=amounts["b_fee"],
        fee_sats=amounts["fee"],
        vsize=amounts["vsize"],
        clean=amounts["clean"],
        b_mix_spks=b_mix_spks,
        b_change_spk=b_change_spk,
        b_payout=b_payout,
        b_payout_tweak=b_payout_tweak,
        # A board proposal was made on the short answer window, and the maker's
        # coins lock from here, so the taker's approval gets a short window of
        # its own rather than the round's day (2026-11-29). An ordinary round
        # keeps the day.
        **(
            {"expires_at": int(time.time()) + STEP_WINDOW_SECONDS}
            if rnd.offer_id else {}
        ),
    )
    await _notify_tango(
        rnd.a_user_id, "Tango matched",
        "The other side matched your Tango proposal. Open WhiSPa to approve it.",
    )
    if rnd.offer_id:
        await _close_tango_offer(rnd.offer_id, keep_round=rid, reason=OFFER_TAKEN)
    await _cancel_unfundable_proposals(uid, rnd.network, keep_round=rid)
    out = updated.dict()
    out["withdrawn_proposals"] = await _take_down_unfundable_offers(uid, rnd.network)
    return out


@silnt_api_router.post("/api/v1/tango/rounds/{rid}/sign")
async def api_tango_sign(
    rid: str,
    data: SignTangoData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Witnesses for the caller's own inputs. A goes first, with its scripts."""
    from .helpers.payjoin_sp import (
        explain_mismatch,
        finalize,
        owner_indices,
        validate_spk,
        verify_witnesses,
    )
    from .helpers.tango import is_expired, require_turn

    uid = key_info.wallet.user
    rnd = await get_tango_round(rid)
    role = _tango_role(rnd, uid) if rnd else None
    if not rnd or not role:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not found.")
    try:
        require_turn(rnd.status, role)
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=str(e))
    # /accept checked this; signing did not, so a round could be signed and
    # broadcast after the sweeper had already given its coins back — and the
    # other side could by then have committed them to a second Tango. Two
    # transactions spending one coin, and the loser finds out from the network.
    if is_expired(rnd.status, rnd.expires_at, int(time.time())):
        raise HTTPException(
            status_code=HTTPStatus.GONE, detail="This Tango has expired."
        )
    # And the coins still have to exist. See _refuse_spent_tango_inputs: the
    # alternative is the node saying so, in hex, to whoever signed second.
    await _refuse_spent_tango_inputs(rnd)

    if role == "a":
        # a_payout was snapshotted at propose. Read off the round rather than
        # from A's setting, which may have changed since — the output set is
        # what both signatures commit to.
        a_change_spk = data.change_spk.lower() if data.change_spk else None
        a_payout_tweak = None
        if rnd.a_payout:
            if data.change_spk:
                raise HTTPException(
                    status_code=HTTPStatus.BAD_REQUEST,
                    detail=ROUTED_CHANGE_IS_OURS_TO_DERIVE,
                )
            # KEPT, not re-derived. /accept wrote both of these the moment the
            # input set froze, and they are what A has already verified and
            # assembled against. Deriving again here would at best reproduce
            # them and at worst — a changed instance address, a different
            # tweak — replace an output A's signature was computed over.
            a_change_spk = rnd.a_change_spk
            a_payout_tweak = rnd.a_payout_tweak
        else:
            try:
                if rnd.a_change_sats:
                    validate_spk(data.change_spk or "", "change_spk")
            except ValueError as e:
                raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))
        a_mix_spks = _tango_mix_spks(data.mix_spks, rnd.pieces or 1)
        rnd = await update_tango_round(
            rid,
            a_mix_spks=a_mix_spks,
            a_change_spk=a_change_spk,
            a_payout_tweak=a_payout_tweak,
        )

    try:
        tx = _tango_assemble(rnd)
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))

    difference = explain_mismatch(tx, data.unsigned_tx or "")
    if difference:
        logger.warning(
            f"tango {rid}: {role} signed a different transaction. "
            f"server={tx.serialize().hex()} client={data.unsigned_tx}"
        )
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"This device and the server disagree about the "
                   f"transaction. {difference}",
        )

    a_rows = _pj_inputs(rnd.a_inputs)
    b_rows = _pj_inputs(rnd.b_inputs)
    all_inputs = _pj_payjoin_inputs(a_rows + b_rows)
    mine = a_rows if role == "a" else b_rows
    allowed = owner_indices(all_inputs, _pj_payjoin_inputs(mine))
    try:
        checked = verify_witnesses(tx, all_inputs, data.witnesses, allowed)
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))

    witness_hex = {str(n): sig.hex() for n, sig in checked.items()}

    if role == "a":
        updated = await update_tango_round(
            rid,
            status="A_SIGNED",
            a_witnesses=json.dumps(witness_hex),
            unsigned_tx=tx.serialize().hex(),
            # The maker's completion gets its own window on a board round, from
            # now: what is left of the taker's must not be all the maker has.
            **(
                {"expires_at": int(time.time()) + STEP_WINDOW_SECONDS}
                if rnd.offer_id else {}
            ),
        )
        await _notify_tango(
            rnd.b_user_id, "Tango ready",
            "Your partner approved the Tango. Open WhiSPa to complete it.",
        )
        return updated.dict()

    other = {
        int(k): bytes.fromhex(v)
        for k, v in json.loads(rnd.a_witnesses or "{}").items()
    }
    try:
        tx_hex = finalize(tx, {**other, **checked})
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))

    txid = await _pj_broadcast(rnd.network, tx_hex)
    await update_tango_round(
        rid, status="BROADCAST", b_witnesses=json.dumps(witness_hex),
        tx_hex=tx_hex, txid=txid,
    )

    for wallet_id, rows in ((rnd.a_wallet_id, a_rows), (rnd.b_wallet_id, b_rows)):
        if not wallet_id:
            continue
        try:
            await mark_utxos_spent_by_tx(
                wallet_id=wallet_id,
                input_outpoints=[(str(i["txid"]), int(i["vout"])) for i in rows],
                spending_txid=txid,
            )
        except Exception as e:
            logger.warning(f"tango {rid}: could not mark inputs spent: {e}")

    final = await get_tango_round(rid)
    await _tango_label_change(final)
    await _notify_tango(
        rnd.a_user_id, "Tango done", "Your Tango round has completed."
    )
    return (await get_tango_round(rid)).dict()


@silnt_api_router.post("/api/v1/tango/rounds/{rid}/cancel")
async def api_tango_cancel(
    rid: str,
    data: Optional[CancelTangoData] = Body(None),
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Either side, until it is broadcast, with an optional line to say why.

    THE NOTE IS NEVER WORTH FAILING THE CANCELLATION FOR. Cancelling is what
    gives both sides' coins back — get_reserved_tango_outpoints holds them
    against a live round, so a round nobody closes keeps them out of the next
    Tango. So the status goes in on its own and the note follows in a second
    statement: a note too long for the column, or an instance whose m039 is the
    other branch's (see migrations.py), loses the sentence and still frees the
    coins.

    The body is optional so a client that predates it, and one whose user left
    the field empty, both POST nothing at all.
    """
    from .helpers.tango import can_cancel, cancelled_by, clean_cancel_note

    uid = key_info.wallet.user
    rnd = await get_tango_round(rid)
    role = _tango_role(rnd, uid) if rnd else None
    if not rnd or not role:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not found.")
    if not can_cancel(rnd.status):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail=f"This Tango is already {rnd.status.lower()}.",
        )
    # A taker backing out AFTER the maker matched, in their own turn, is the
    # abandonment the board's taker strikes exist for. Read before the status
    # changes. Before the match it is free, and after the taker has approved it
    # is the way out of a maker who has stopped answering.
    abandoned = _board_strikes(rnd) and rnd.status == "ACCEPTED" and role == "a"
    updated = await update_tango_round(
        rid, status="CANCELLED", reject_reason=cancelled_by(role)
    )
    if abandoned:
        await _strike_board_taker(rnd.a_user_id, rnd.network, int(time.time()))
    note = clean_cancel_note(data.note if data else None)
    # Whether the note actually landed, SAID TO THE CALLER and not only to the
    # log. Somebody who types a reason and is told the round was cancelled has
    # every reason to believe the reason went with it; when the column is
    # missing (see m044) it did not, and nothing on either phone could say so.
    note_saved = True
    if note:
        try:
            updated = await update_tango_round(rid, cancel_note=note)
        except Exception as e:
            # Said out loud rather than swallowed: this repo has a documented
            # case of a best-effort write failing silently on Postgres for
            # weeks (sp_contacts.last_used_at). The cancellation stands.
            note_saved = False
            logger.warning(f"tango {rid}: could not store the cancel note: {e}")
    other = rnd.b_user_id if role == "a" else rnd.a_user_id
    if other:
        # GENERIC, and the note is deliberately NOT in it. A push passes its
        # title and body through Google in plaintext — which is why no amount
        # goes in one — and somebody else's sentence about a mix is no more
        # ours to send that way than an amount is. It is read in the app.
        await _notify_tango(other, "Tango cancelled", "The other side cancelled a Tango.")
    return {**updated.dict(), "note_saved": note_saved}


# ── the Tango board ──────────────────────────────────────────────────────────
#
# An offer is an advert with no coins (helpers/tangooffers.py). The three
# endpoints here post, list and withdraw them; answering one is the ordinary
# /rounds propose with an `offer_id`, checked by _tango_check_board_proposal.

from .helpers.tangooffers import (  # noqa: E402
    ANSWER_WINDOW_SECONDS,
    OFFER_TAKEN,
    OFFER_WITHDRAWN,
    STEP_WINDOW_SECONDS,
    RateLimiter as _BoardRateLimiter,
)

# Generous for a person, tight for a script. Per user, in memory.
_board_list_limit = _BoardRateLimiter(limit=60, window_seconds=60)
_board_post_limit = _BoardRateLimiter(limit=10, window_seconds=3600)

_OFFER_GONE = "That proposal is gone."


def _hours_minutes(seconds: int) -> str:
    h, m = divmod(max(0, int(seconds)) // 60, 60)
    return f"{h}h {m:02d}m" if h else f"{m}m"


def _banned_line(seconds: int) -> str:
    """The one sentence for a user the board has banned, for posting and taking."""
    d, rest = divmod(max(0, int(seconds)), 24 * 60 * 60)
    span = f"{d}d {_hours_minutes(rest)}" if d else _hours_minutes(rest)
    return f"You are banned from the board for holding up Tango steps. You can come back in {span}."


def _offer_view(
    o: dict, now: int, *, mine: bool, waiting: int = 0, proposed_by_me: bool = False
) -> dict:
    """What a client is shown. The maker's user id is NOT in it: a username is
    the identity the board publishes, and the id is the one thing a taker has no
    use for.

    STATE, because an offer is not simply "there" or "gone". It stays up until
    its maker ACCEPTS a proposal, so for a while it can have somebody's proposal
    waiting on it, and a screen that only says "available" and "Withdraw" is
    wrong about what is happening. The maker is told how many are waiting; a
    proposer is told it is theirs; everybody else is told only that it is busy,
    never how many — a count of who is asking the maker is not for strangers.
    """
    from .helpers.tangooffers import MAX_PROPOSALS_PER_OFFER

    state = (
        {"waiting": int(waiting)}
        if mine
        else {
            "busy": int(waiting) >= MAX_PROPOSALS_PER_OFFER,
            "proposed_by_me": bool(proposed_by_me),
        }
    )
    return {
        **state,
        "id": o["id"],
        "username": o["username"],
        "network": o["network"],
        "denom_sats": int(o["denom_sats"]),
        "pieces": int(o["pieces"] or 1),
        "visibility": o["visibility"],
        "posted_at": int(o["posted_at"]),
        "expires_at": int(o["expires_at"]),
        # The server's clock, so a countdown is measured against it and not
        # against a phone whose clock is wrong.
        "seconds_left": max(0, int(o["expires_at"]) - int(now)),
        "mine": mine,
    }


async def _tango_maker_can_fund(user_id: str, network: str, denom_sats: int) -> bool:
    from .crud import get_spendable_coin_rows
    from .helpers.tangooffers import can_fund, sats_spendable

    rows = await get_spendable_coin_rows(user_id, network)
    reserved = await get_reserved_tango_outpoints(user_id)
    return can_fund(sats_spendable(rows, reserved), denom_sats)


async def _tango_maker_can_fund_all(user_id: str, network: str, denoms: list) -> bool:
    from .crud import get_spendable_coin_rows
    from .helpers.tangooffers import can_fund_all, sats_spendable

    rows = await get_spendable_coin_rows(user_id, network)
    reserved = await get_reserved_tango_outpoints(user_id)
    return can_fund_all(sats_spendable(rows, reserved), denoms)


async def _tango_check_board_proposal(
    uid: str, maker_id: str, connected: bool, wallet, data
) -> dict:
    """Refuse a proposal that does not match a live offer; return the offer.

    Every refusal that could tell a stranger something about the maker reads
    the same ("That offer is gone."): an offer that exists but is not for you
    must not be distinguishable from one that does not exist.
    """
    from .crud import (
        count_board_proposals_by_taker,
        get_tango_offer,
        list_proposed_rounds_for_offer,
    )
    from .helpers.tangooffers import (
        MAX_BOARD_PROPOSALS_PER_TAKER,
        MAX_PROPOSALS_PER_OFFER,
        fee_cap,
        is_open,
        visible_to,
    )

    gone = HTTPException(status_code=HTTPStatus.NOT_FOUND, detail=_OFFER_GONE)
    now = int(time.time())
    # The operator's switch: with the board off, no offer can be answered.
    if not (await get_backend_config(wallet.network)).tango_board_enabled:
        raise gone
    offer = await get_tango_offer(data.offer_id)
    if (
        not offer
        or not is_open(offer["expires_at"], now)
        or offer["network"] != wallet.network
        or offer["user_id"] != maker_id
        or maker_id == uid
        or not visible_to(offer["visibility"], connected)
    ):
        raise gone
    if (
        int(offer["denom_sats"]) != int(data.denom_sats)
        or int(offer["pieces"] or 1) != int(data.pieces or 1)
    ):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="That is not what the proposal says: the amount and the coin "
                   "split have to match it.",
        )
    waiting_here = await list_proposed_rounds_for_offer(offer["id"])
    # One proposal each: a second from the same person would only take two of the
    # offer's three places, and the first is still waiting.
    if any(r.a_user_id == uid for r in waiting_here):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="You already responded to this proposal. It is under Rounds "
                   "until they answer.",
        )
    if len(waiting_here) >= MAX_PROPOSALS_PER_OFFER:
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="That proposal already has responses waiting. Try again later.",
        )
    if await count_board_proposals_by_taker(uid) >= MAX_BOARD_PROPOSALS_PER_TAKER:
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="You have several board proposals waiting already. Cancel "
                   "one, or wait for an answer, before sending another.",
        )
    # The proposer sets the fee rate and the maker pays half of it. A partner
    # you had connected to was trusted with that; a stranger is bounded.
    cap = fee_cap(await get_recommended_fees(wallet.network))
    if float(data.fee_rate) > cap:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"That fee rate is too high for a board proposal. The most "
                   f"allowed now is {cap:g} sat/vB.",
        )
    if not await _tango_maker_can_fund(maker_id, offer["network"], int(offer["denom_sats"])):
        raise gone
    return offer


async def _tango_can_still_match(uid: str, network: str, rnd) -> bool:
    """Could this user still match this round with the coins that are free?

    Tries their free coins largest first, a growing handful at a time, against
    plan() with the round's real first side, so the answer includes the fee that
    the extra inputs themselves cost. Cancelling only when NO handful works
    keeps it from cancelling anything the user could still answer.
    """
    from .crud import get_spendable_coin_rows
    from .helpers.payjoin_sp import PayjoinInput
    from .helpers.tango import outpoint_key, plan

    reserved = await get_reserved_tango_outpoints(uid)
    free = [
        r for r in await get_spendable_coin_rows(uid, network)
        if outpoint_key(r["txid"], r["vout"]) not in reserved
    ]
    free.sort(key=lambda r: int(r["amount"]), reverse=True)
    a_rows = _pj_payjoin_inputs(_pj_inputs(rnd.a_inputs))
    for k in range(1, min(len(free), 200) + 1):
        mine = [
            PayjoinInput(
                txid=str(r["txid"]).lower(), vout=int(r["vout"]),
                amount=int(r["amount"]), pub_key=bytes(32),
            )
            for r in free[:k]
        ]
        try:
            plan(a_rows, mine, int(rnd.denom_sats), rnd.fee_rate, rnd.pieces or 1)
            return True
        except ValueError:
            continue
    return False


async def _cancel_unfundable_proposals(uid: str, network: str, *, keep_round: str) -> int:
    """After this user matched a round, cancel the other proposals waiting on
    THEM that the coins left cannot fund.

    Matching puts coins into a round, so a second proposal to the same person may
    now be unanswerable. Left alone it holds its proposer's coins for the rest of
    its window (a day, or two hours from the board) while nobody can match it.
    The test is the round's own plan(), not the board's rough margin: "enough for
    the amount" is not "enough for the amount plus this round's half of the fee",
    and a proposal that passed the first and failed the second is exactly the one
    reported as not cancelled (2026-11-28). Never raises: the accept it follows
    has already succeeded.
    """
    from .crud import list_tango_rounds_for_user
    from .helpers.tangooffers import OUT_OF_COINS

    cancelled = 0
    try:
        for other in await list_tango_rounds_for_user(uid, network):
            if other.id == keep_round or other.status != "PROPOSED":
                continue
            if other.b_user_id != uid:
                continue
            if await _tango_can_still_match(uid, network, other):
                continue
            await update_tango_round(other.id, status="CANCELLED", reject_reason=OUT_OF_COINS)
            cancelled += 1
            await _notify_tango(
                other.a_user_id, "Tango cancelled",
                "A Tango you proposed is no longer available. Your coins are free again.",
            )
    except Exception as e:
        logger.warning(f"tango: could not cancel unfundable proposals for {uid}: {e}")
    return cancelled


async def _close_tango_offer(offer_id: str, *, keep_round: Optional[str], reason: str) -> int:
    """Take an offer off the board and cancel what is still waiting on it.

    keep_round is the proposal the maker just accepted, which is now a round
    like any other. Everything else PROPOSED against the offer is cancelled with
    `reason`, because each of those holds its proposer's coins against a maker
    who has just answered somebody else. Returns how many were cancelled.
    """
    from .crud import delete_tango_offer, list_proposed_rounds_for_offer

    cancelled = 0
    for other in await list_proposed_rounds_for_offer(offer_id):
        if other.id == keep_round:
            continue
        try:
            await update_tango_round(other.id, status="CANCELLED", reject_reason=reason)
            cancelled += 1
            await _notify_tango(
                other.a_user_id, "Tango cancelled",
                "A Tango proposal you answered is no longer available. Your coins are free again.",
            )
        except Exception as e:
            logger.warning(f"tango board: could not cancel {other.id}: {e}")
    await delete_tango_offer(offer_id)
    return cancelled


async def _take_down_unfundable_offers(user_id: str, network: str) -> int:
    """Take down this user's offers their free coins can no longer fund.

    Coins go into a round when the user matches one (accept) or proposes one,
    and an advert posted earlier may then promise what its maker no longer has:
    it stays on the board, nobody can be answered, and whoever takes it waits for
    nothing (reported 2026-11-29). Proposals still waiting on it are cancelled
    with `out of coins`, as `_close_tango_offer` does for any offer that goes.
    Never raises: the accept or propose it follows has already succeeded.
    """
    from .crud import get_spendable_coin_rows, list_user_tango_offers
    from .helpers.tangooffers import OUT_OF_COINS, sats_spendable, unfundable_offers

    taken_down = 0
    try:
        rows = await get_spendable_coin_rows(user_id, network)
        spendable = sats_spendable(rows, await get_reserved_tango_outpoints(user_id))
        mine = await list_user_tango_offers(user_id, network, int(time.time()))
        for o in unfundable_offers(spendable, mine):
            await _close_tango_offer(o["id"], keep_round=None, reason=OUT_OF_COINS)
            taken_down += 1
    except Exception as e:
        logger.warning(f"tango board: could not take down unfundable offers for {user_id}: {e}")
    return taken_down


@silnt_api_router.post("/api/v1/tango/proposals-at-risk")
async def api_tango_proposals_at_risk(
    data: ProposalsAtRiskData,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """How many of the caller's own board proposals would come down if these
    coins went into a round: the question the confirm in front of Send and Match
    asks. The same `can_fund` over the same free coins as
    `_take_down_unfundable_offers`, which is what actually does it afterwards, so
    the warning and the act cannot disagree about which proposals are meant.
    Reads only; nothing is reserved."""
    from .crud import get_spendable_coin_rows, list_user_tango_offers
    from .helpers.tango import outpoint_key
    from .helpers.tangooffers import sats_spendable, unfundable_offers

    uid = key_info.wallet.user
    if not _board_list_limit.allow(uid):
        raise HTTPException(
            status_code=HTTPStatus.TOO_MANY_REQUESTS, detail="Slow down a little."
        )
    wallet = await _pj_own_wallet(data.wallet_id, uid)
    going = set()
    for i in data.inputs[:200]:
        try:
            going.add(outpoint_key(str(i["txid"]).lower(), int(i["vout"])))
        except Exception:
            continue
    now = int(time.time())
    rows = [
        r for r in await get_spendable_coin_rows(uid, wallet.network)
        if outpoint_key(r["txid"], r["vout"]) not in going
    ]
    spendable = sats_spendable(rows, await get_reserved_tango_outpoints(uid))
    mine = await list_user_tango_offers(uid, wallet.network, now)
    return {"withdrawn_proposals": len(unfundable_offers(spendable, mine))}


@silnt_api_router.get("/api/v1/tango/offers")
async def api_tango_offers(
    network: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device),
):
    """The board for one network, and the lists the clients render from.

    The denominations, coin splits and lifetime come from HERE rather than being
    written into a client: a number copied into an app is one the server can
    change underneath it.

    Somebody else's offer is listed only if the caller may take it — "anyone",
    or "connections" and the caller is one. Never the caller's own in the
    others' list: those come back under `mine`.
    """
    from .crud import list_open_tango_offers, list_user_tango_offers
    from .helpers import tangooffers as board

    uid = key_info.wallet.user
    if not _board_list_limit.allow(uid):
        raise HTTPException(
            status_code=HTTPStatus.TOO_MANY_REQUESTS,
            detail="Slow down a little.",
        )
    net = (network or "").strip().lower()
    if net not in {w.network for w in await get_silnt_wallets(uid) if w.network}:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail=f"You have no wallet on {net or 'that network'}.",
        )
    now = int(time.time())
    connected = set(await list_accepted_contact_user_ids(uid, net))
    from .crud import list_waiting_board_proposals

    waiting_rows = await list_waiting_board_proposals()
    waiting: dict = {}
    proposed_by_me: set = set()
    for w in waiting_rows:
        waiting[w["offer_id"]] = waiting.get(w["offer_id"], 0) + 1
        if w["a_user_id"] == uid:
            proposed_by_me.add(w["offer_id"])
    # What this user could actually put in, once, so every offer and every
    # denomination below is answered from the same figure. The clients draw a
    # disabled Take or Post from these booleans and do the sum nowhere
    # themselves (2026-11-28: a user with 12K sats could press Take on 60K).
    from .crud import get_spendable_coin_rows
    from .helpers.tangooffers import can_fund, sats_spendable

    spendable = sats_spendable(
        await get_spendable_coin_rows(uid, net),
        await get_reserved_tango_outpoints(uid),
    )
    others = []
    for o in await list_open_tango_offers(net, now):
        if o["user_id"] == uid:
            continue
        if board.visible_to(o["visibility"], o["user_id"] in connected):
            view = _offer_view(
                o, now, mine=False,
                waiting=waiting.get(o["id"], 0),
                proposed_by_me=o["id"] in proposed_by_me,
            )
            view["affordable"] = can_fund(spendable, int(o["denom_sats"]))
            others.append(view)
    my_open = await list_user_tango_offers(uid, net, now)
    mine = [
        _offer_view(o, now, mine=True, waiting=waiting.get(o["id"], 0))
        for o in my_open
    ]
    # What is left to propose with once the proposals already up are counted: the
    # same coins cannot stand behind 60k and 120k when there is 120k (2026-12-01).
    committed = sum(int(o["denom_sats"]) for o in my_open)
    enabled = bool((await get_backend_config(net)).tango_board_enabled)
    refusal = await _board_refusal(uid, net, now)
    suspended = (
        int(refusal.split(":")[1]) if refusal and refusal.startswith("suspended:") else 0
    )
    return {
        "enabled": enabled,
        # Seconds until this user may post again, 0 if they may. A ban or the
        # switch reads as `can_post: false` with nothing to count down.
        "suspended_for": suspended,
        # Seconds until this user may TAKE an offer again, 0 if they may. Counted
        # by the server's clock like `suspended_for`.
        "take_suspended_for": await _taker_pause(uid, net, now),
        # A strike ban is not "cannot post": a proposal to partners is still
        # allowed, so the client words the ban itself from `suspended_for`.
        "can_post": refusal is None or refusal.startswith("suspended:"),
        "answer_seconds": board.ANSWER_WINDOW_SECONDS,
        "step_seconds": board.STEP_WINDOW_SECONDS,
        # What a held-up step costs, for the warning the clients show. Numbers
        # here and never written into an app: the server is what enforces them.
        "strike_limit": board.STRIKE_LIMIT,
        "ban_seconds": board.BAN_SECONDS,
        "offers": others if enabled else [],
        "mine": mine,
        "denominations": list(board.DENOMINATIONS),
        # The ones this user could post, from the same sum as `affordable`.
        "affordable_denominations": [
            d for d in board.DENOMINATIONS if can_fund(spendable - committed, int(d))
        ],
        "pieces": list(board.PIECES),
        "visibilities": list(board.VISIBILITIES),
        "default_visibility": board.DEFAULT_VISIBILITY,
        "ttl_seconds": board.OFFER_TTL_SECONDS,
        "max_open": board.MAX_OPEN_OFFERS,
        "now": now,
    }


@silnt_api_router.post("/api/v1/tango/offers")
async def api_tango_offer_post(
    data: PostTangoOfferData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Post an advert for a mix. It holds no coins."""
    from .crud import create_tango_offer, list_user_tango_offers
    from .helpers import tangooffers as board

    uid = key_info.wallet.user
    wallet = await _pj_own_wallet(data.wallet_id, uid)
    if not _board_post_limit.allow(uid):
        raise HTTPException(
            status_code=HTTPStatus.TOO_MANY_REQUESTS,
            detail="You have made a lot of proposals. Try again later.",
        )
    try:
        board.validate_offer(data.denom_sats, data.pieces, data.visibility)
    except ValueError as e:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=str(e))

    # A proposal to partners needs a partner to see it (2026-12-09). Asked on this
    # network, where a connection is scoped, and before anything that counts.
    if data.visibility == board.VISIBILITY_CONNECTIONS and not (
        await list_accepted_contact_user_ids(uid, wallet.network)
    ):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Add Partners first.",
        )

    now = int(time.time())
    refusal = await _board_refusal(uid, wallet.network, now)
    # A strike ban does not reach a proposal made only to the user's partners:
    # it is the board's strangers the ban is from. The operator's switch and
    # ban still do (2026-12-02).
    if (
        refusal and refusal.startswith("suspended:")
        and data.visibility == board.VISIBILITY_CONNECTIONS
    ):
        refusal = None
    if refusal and refusal.startswith("suspended:"):
        raise HTTPException(
            status_code=HTTPStatus.TOO_MANY_REQUESTS,
            detail=_banned_line(int(refusal.split(":")[1])),
        )
    if refusal:
        raise HTTPException(status_code=HTTPStatus.FORBIDDEN, detail=refusal)
    mine = await list_user_tango_offers(uid, wallet.network, now)
    if len(mine) >= board.MAX_OPEN_OFFERS:
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail=f"You can have {board.MAX_OPEN_OFFERS} proposals up at a time. "
                   f"Withdraw one first.",
        )
    # Asked BEFORE the duplicate check: an offer the maker can no longer fund is
    # taken down, so a refusal that said "you already have that offer" was
    # answering the wrong question (2026-11-29).
    if not await _tango_maker_can_fund(uid, wallet.network, data.denom_sats):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="No available coins for new proposal.",
        )
    if any(
        int(o["denom_sats"]) == data.denom_sats and int(o["pieces"] or 1) == data.pieces
        for o in mine
    ):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="You already have that proposal up.",
        )
    # ...and the coins must stand behind this one AND the ones already up, together
    # (2026-12-01: a user with 120k sats posted 60k and 120k).
    if mine and not await _tango_maker_can_fund_all(
        uid, wallet.network, [int(o["denom_sats"]) for o in mine] + [int(data.denom_sats)]
    ):
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST,
            detail="Not enough coins for another proposal.",
        )
    # Counted on the wallet's address across ALL accounts: the same seed in
    # several accounts passes the funding check in each.
    from .crud import count_open_tango_offers_for_address

    if (
        await count_open_tango_offers_for_address(
            wallet.network, wallet.sp_address, now
        )
        >= board.MAX_OPEN_PER_ADDRESS
    ):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="That wallet already has as many proposals up as it can.",
        )
    acct = await get_account(uid)
    offer = await create_tango_offer(
        user_id=uid,
        username=(acct.username if acct else None) or uid,
        network=wallet.network,
        denom_sats=data.denom_sats,
        pieces=data.pieces,
        visibility=data.visibility,
        posted_at=now,
        expires_at=board.expires_at_for(now),
        sp_address=wallet.sp_address,
    )
    return _offer_view(offer, now, mine=True)


@silnt_api_router.delete("/api/v1/tango/offers/{oid}")
async def api_tango_offer_withdraw(
    oid: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Take your own offer down. Proposals still waiting on it are cancelled,
    which frees their proposers' coins: they were asked for by an advert that
    no longer exists."""
    from .crud import get_tango_offer, list_proposed_rounds_for_offer

    uid = key_info.wallet.user
    offer = await get_tango_offer(oid)
    # Not yours reads as not there, like a round that is not yours.
    if not offer or offer["user_id"] != uid:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail=_OFFER_GONE)
    # Once somebody has answered it the proposal is no longer the maker's to
    # take back (2026-12-19: "we should remove the option of tango maker to
    # withdraw once it's taken"). The taker's coins are locked against it, and
    # a maker who could pull the offer would free them at will; the way out is
    # to answer, and Decline on the round is free. A proposal nobody has
    # answered still comes down.
    if await list_proposed_rounds_for_offer(oid):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="Somebody has responded to this proposal. Answer it first.",
        )
    cancelled = await _close_tango_offer(oid, keep_round=None, reason=OFFER_WITHDRAWN)
    return {"withdrawn": True, "proposals_cancelled": cancelled}


def _board_strikes(rnd) -> bool:
    """Whether a held-up step on this round is a strike at all.

    Only a round that answers a PUBLIC board proposal: strikes are for strangers,
    and a proposal made to the maker's partners has none in it (2026-12-02). A
    round from before `offer_public` was recorded reads as not public.
    """
    return bool(rnd.offer_id) and rnd.offer_public is True


async def _strike_board_maker(user_id: str, network: str, now: int) -> None:
    """A proposal against this user's offer ran out unanswered.

    Enough of these in a day and what they have up comes down and they cannot
    post until the oldest has aged out. Declining is an answer and never lands
    here: only the clock does.
    """
    from .crud import record_board_strike

    await record_board_strike(user_id, network, now)
    await _after_strike(user_id, network, now)


async def _strike_board_taker(user_id: str, network: str, now: int) -> None:
    """A taker abandoned a board round the maker had matched.

    Never raises: it follows a cancel or an expiry that has already happened and
    must not undo either. The cost is on taking, not posting: enough of these in
    a day and they cannot take an offer until the oldest has aged out.
    """
    from .crud import record_taker_strike

    try:
        await record_taker_strike(user_id, network, now)
    except Exception as e:
        logger.warning(f"tango board: could not record a taker strike for {user_id}: {e}")
        return
    await _after_strike(user_id, network, now)


async def _board_ban(user_id: str, network: str, now: int) -> int:
    """Seconds this user is banned from the board for, 0 if they are not.

    One ledger for both seats: a maker's unanswered proposals and a taker's
    abandoned rounds are separate rows and the same strikes.
    """
    from .crud import list_board_strikes, list_taker_strikes
    from .helpers.tangooffers import STRIKE_WINDOW_SECONDS, suspended_for

    since = now - STRIKE_WINDOW_SECONDS
    return suspended_for(
        list(await list_board_strikes(user_id, network, since))
        + list(await list_taker_strikes(user_id, network, since)),
        now,
    )


async def _taker_pause(user_id: str, network: str, now: int) -> int:
    """Seconds until this user may take an offer again, 0 if they may now."""
    return await _board_ban(user_id, network, now)


async def _after_strike(user_id: str, network: str, now: int) -> None:
    """Say what a strike cost, and act on the one that reaches the limit.

    Never raises: it follows a strike that has already been written.
    """
    from .crud import delete_public_tango_offers_for_user_network
    try:
        if await _board_ban(user_id, network, now):
            # Public proposals come down; ones made to partners stay (the ban is
            # from strangers, and taking an offer is what it still refuses).
            await delete_public_tango_offers_for_user_network(user_id, network)
            await _notify_tango(
                user_id, "Banned from the Tango board",
                "A Tango step ran out of time, so you are banned from new Tango. "
                "Open WhiSPa to see for how long.",
            )
        else:
            await _notify_tango(
                user_id, "Tango strike",
                "A Tango step ran out of time. Open WhiSPa to see where you stand.",
            )
    except Exception as e:
        logger.warning(f"tango board: could not act on a strike for {user_id}: {e}")


async def _board_refusal(user_id: str, network: str, now: int) -> Optional[str]:
    """Why this user may not post right now, or None."""
    from .crud import is_banned_from_board, list_board_strikes
    from .helpers.tangooffers import STRIKE_WINDOW_SECONDS, suspended_for

    cfg = await get_backend_config(network)
    if not cfg.tango_board_enabled:
        return "The board is switched off right now."
    if await is_banned_from_board(user_id):
        return "Proposing is switched off for this account."
    wait = await _board_ban(user_id, network, now)
    if wait:
        return f"suspended:{wait}"
    return None


@silnt_api_router.get("/api/v1/admin/tango/offers")
async def api_admin_tango_offers(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Every open offer on every network, and who is off the board.

    For the operator: the board is public to everybody who may see an offer, and
    the one person who can take one down for somebody else is the person running
    the instance.
    """
    from .crud import list_all_open_tango_offers, list_board_bans, list_proposed_rounds_for_offer

    require_admin(key_info)
    now = int(time.time())
    offers = []
    for o in await list_all_open_tango_offers(now):
        view = _offer_view(o, now, mine=False)
        view["waiting"] = len(await list_proposed_rounds_for_offer(o["id"]))
        offers.append(view)
    bans = [
        {"username": b["username"], "banned_at": int(b["banned_at"])}
        for b in await list_board_bans()
    ]
    return {"offers": offers, "bans": bans, "now": now}


@silnt_api_router.delete("/api/v1/admin/tango/offers/{oid}")
async def api_admin_tango_offer_remove(
    oid: str,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Take any offer down. What was waiting on it is cancelled, as on a
    withdrawal, so nobody's coins stay held against an advert that is gone."""
    from .crud import get_tango_offer, list_proposed_rounds_for_offer

    require_admin(key_info)
    if not await get_tango_offer(oid):
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail=_OFFER_GONE)
    cancelled = await _close_tango_offer(oid, keep_round=None, reason=OFFER_WITHDRAWN)
    return {"removed": True, "proposals_cancelled": cancelled}


@silnt_api_router.post("/api/v1/admin/tango/board/ban")
async def api_admin_tango_board_ban(
    data: BoardBanData,
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Keep somebody off the board, or let them back on.

    Banning also takes down what they have up, on every network. It does not
    touch a round already accepted: those are two people's and are theirs to
    finish or cancel.
    """
    from .crud import (
        ban_from_board,
        list_user_tango_offers,
        unban_from_board,
    )

    require_admin(key_info)
    acct = await get_account_by_username((data.username or "").strip())
    if not acct:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail="That username does not exist."
        )
    if not data.banned:
        await unban_from_board(acct.id)
        return {"banned": False, "offers_removed": 0}
    await ban_from_board(acct.id, acct.username or acct.id, int(time.time()))
    removed = 0
    now = int(time.time())
    for net in {w.network for w in await get_silnt_wallets(acct.id) if w.network}:
        for o in await list_user_tango_offers(acct.id, net, now):
            await _close_tango_offer(o["id"], keep_round=None, reason=OFFER_WITHDRAWN)
            removed += 1
    return {"banned": True, "offers_removed": removed}


# ── the Tango sweeper ────────────────────────────────────────────────────────
#
# Two jobs, both of them things that cannot happen on a request.
#
# EXPIRY GIVES THE COINS BACK. A round that is not terminal has a claim on both
# sides' coins — get_reserved_tango_outpoints lists them and /propose and
# /accept refuse anything already claimed. So a round the other side walked
# away from does not merely sit in a list: it holds your coins out of the next
# Tango. Nothing on a request path will ever close it, because the side who
# would close it is the side that stopped. Until this existed, expires_at was a
# number the clients displayed and nobody enforced.
#
# THE CHANGE LABEL LANDS LATE. A round's change coin does not exist when the
# round finishes — the scanner finds it minutes to hours after the broadcast.
# _tango_label_change was called on the single-round fetch, which meant the
# label arrived only if someone reopened a finished round, which is the one
# thing nobody does. That is why change was showing up unnamed.
#
# Both passes are best-effort and idempotent: one bad row must not stop the
# rest, and running twice must change nothing the first pass already did.

TANGO_SWEEP_LIMIT = 200


async def run_tango_sweep() -> dict:
    """Close what has expired, name what has landed. Returns a small summary
    for the log — the loop only prints it when something happened."""
    from .crud import (
        list_expired_tango_rounds,
        list_tango_rounds_awaiting_change_label,
    )
    from .helpers.tango import EXPIRED

    now = int(time.time())
    expired = 0
    labelled = 0

    for rnd in await list_expired_tango_rounds(now, TANGO_SWEEP_LIMIT):
        try:
            # A board proposal that ran out still PROPOSED was never answered.
            # Read before the status changes below.
            unanswered = _board_strikes(rnd) and rnd.status == "PROPOSED"
            # And one that ran out in ACCEPTED was never approved by its taker,
            # with the maker's coins locked meanwhile.
            ghosted = _board_strikes(rnd) and rnd.status == "ACCEPTED"
            # And one that ran out in A_SIGNED was never completed by the maker,
            # with the taker's coins locked meanwhile (2026-12-01).
            stalled = _board_strikes(rnd) and rnd.status == "A_SIGNED"
            await update_tango_round(
                rnd.id, status="CANCELLED", reject_reason=EXPIRED
            )
            expired += 1
            if unanswered and rnd.b_user_id:
                await _strike_board_maker(rnd.b_user_id, rnd.network, now)
            if ghosted and rnd.a_user_id:
                await _strike_board_taker(rnd.a_user_id, rnd.network, now)
            if stalled and rnd.b_user_id:
                await _strike_board_maker(rnd.b_user_id, rnd.network, now)
            # Both sides are told, not just one: each had coins held against
            # this round and each can now use them again. No amount, the same
            # rule as every other push here.
            for uid in (rnd.a_user_id, rnd.b_user_id):
                if uid:
                    await _notify_tango(
                        uid,
                        "Tango expired",
                        "A Tango ran out of time. Your coins are free again.",
                    )
        except Exception as e:
            logger.warning(f"tango sweep: could not expire {rnd.id}: {e}")

    # Offers that ran out. Deleted, not marked (see the board section in crud).
    # What was already proposed against one keeps its own clock.
    offers_expired = 0
    try:
        from .crud import (
            delete_expired_tango_offers,
            delete_old_board_strikes,
            delete_old_taker_strikes,
        )
        from .helpers.tangooffers import STRIKE_WINDOW_SECONDS

        offers_expired = await delete_expired_tango_offers(now)
        # Strikes older than the window no longer count for anything.
        await delete_old_board_strikes(now - STRIKE_WINDOW_SECONDS)
        await delete_old_taker_strikes(now - STRIKE_WINDOW_SECONDS)
    except Exception as e:
        logger.warning(f"tango sweep: could not expire offers: {e}")

    labelled = await run_tango_labelling()
    return {"expired": expired, "labelled": labelled, "offers_expired": offers_expired}


async def run_tango_labelling() -> int:
    """Name the coins of finished rounds the scanner has since found.

    SEPARATE FROM THE SWEEP SO IT CAN RUN WHEN THE COINS APPEAR. A round's
    coins do not exist when it broadcasts — the scanner finds them when their
    block is scanned — so the labelling has to happen later, and until now
    "later" meant the five-minute sweep or somebody reopening the round.

    That is not only slow to look at. The send guard reads LABELS: an
    unlabelled mix coin is not recognised as one, so during that window
    services/tango.ts::undoesARound stays silent about the selection it exists
    to refuse. Taking a share in several pieces made that matter more, because
    the pieces of one round must not be spent together and nothing else says
    so.

    Called after every scan now, which is the moment the coins turn up, with
    the sweep kept as the backstop for a round whose coins arrive by some path
    that does not scan.

    Best-effort and idempotent throughout: one bad row must not stop the rest,
    and running twice must change nothing the first pass already did.
    """
    from .crud import list_tango_rounds_awaiting_change_label

    labelled = 0
    for rnd in await list_tango_rounds_awaiting_change_label(TANGO_SWEEP_LIMIT):
        try:
            before = rnd.change_labelled
            await _tango_label_change(rnd)
            fresh = await get_tango_round(rnd.id)
            if fresh and fresh.change_labelled and not before:
                labelled += 1
        except Exception as e:
            logger.warning(f"tango labelling: could not label {rnd.id}: {e}")
    return labelled


# ── The API, described from the API ────────────────────────────────────────


def _route_dependency_names(route) -> list:
    """Every dependency name attached to a route, outermost first.

    Two places to look and both matter: `dependencies=[Depends(...)]` on the
    decorator, and `Depends(...)` as a parameter default in the signature.
    This extension uses both — often on the same endpoint, where the decorator
    guards and the parameter also wants the resulting key_info — so reading
    one would under-report who is allowed to call what.
    """
    import inspect

    names = []

    def _name(dep):
        fn = getattr(dep, "dependency", None) or dep
        return getattr(fn, "__name__", None)

    for dep in getattr(route, "dependencies", None) or []:
        n = _name(dep)
        if n:
            names.append(n)
    endpoint = getattr(route, "endpoint", None)
    if endpoint is not None:
        try:
            sig = inspect.signature(endpoint)
        except (TypeError, ValueError):
            sig = None
        for param in (sig.parameters.values() if sig else []):
            default = param.default
            if default is inspect.Parameter.empty:
                continue
            if getattr(default, "dependency", None) is None:
                continue
            n = _name(default)
            if n:
                names.append(n)
    return names


def _api_doc_rows() -> list:
    """One dict per (route, method) off the live router.

    Per METHOD, not per route: a path registered for both GET and DELETE is
    two different things to whoever is reading, and collapsing them would hide
    one of the two behind the other's docstring.

    HEAD and OPTIONS are left out — FastAPI adds them and nobody is looking
    them up.
    """
    from .helpers.apidocs import auth_badges, summarise

    rows = []
    deps_cache: dict = {}
    for route in getattr(silnt_api_router, "routes", []) or []:
        path = getattr(route, "path", "") or ""
        if not path:
            continue
        endpoint = getattr(route, "endpoint", None)
        key = id(route)
        if key not in deps_cache:
            deps_cache[key] = _route_dependency_names(route)
        summary, detail = summarise(getattr(endpoint, "__doc__", "") or "")
        for method in sorted(getattr(route, "methods", None) or []):
            if method in ("HEAD", "OPTIONS"):
                continue
            rows.append({
                "method": method,
                "path": path,
                "name": getattr(endpoint, "__name__", "") or "",
                "summary": summary,
                "detail": detail,
                "auth": auth_badges(deps_cache[key]),
            })
    return rows


@silnt_api_router.get("/api/v1/admin/api-docs")
async def api_admin_api_docs(
    key_info: WalletTypeInfo = Depends(require_trusted_device_admin),
):
    """Every endpoint this server serves, grouped, with what each one is for.

    Read off the router that is answering this request, so the only way for it
    to be out of date is for the server to be. See helpers/apidocs.py for why
    it is generated rather than written, and for what it deliberately leaves
    to FastAPI's own OpenAPI schema.

    Admin-only. Not because any of it is secret — the paths are discoverable
    by anyone with the app — but because the summaries are internal reasoning
    written for whoever maintains this, and a reference is a map of where to
    push.
    """
    require_admin(key_info)
    from .helpers.apidocs import build

    out = build(_api_doc_rows())
    out["generated_at"] = int(time.time())
    return out
