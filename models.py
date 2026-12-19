from typing import Optional, List
from fastapi import Query
from pydantic import BaseModel, Field, field_validator, model_validator
from datetime import datetime
import re

USERNAME_PATTERN = re.compile(r"^[a-z0-9_\-]{3,20}$")
RESERVED_USERNAMES = {
    "admin", "administrator", "root", "support", "help", "info", "abuse",
    "postmaster", "webmaster", "system", "anthropic", "claude", "bot",
    "moderator", "mod", "service", "noreply", "no-reply", "test", "demo",
}
REQUEST_COOLDOWN_SECONDS = 24 * 3600
RECENT_REJECT_COOLDOWN   = 24 * 3600

class CreateWallet(BaseModel):
    title:       str
    network:     str = "mainnet"
    hr_address:  Optional[str] = None    
    last_height: Optional[int] = None

class BackendConfig(BaseModel):
    blindbit_url: str = ""
    # API endpoint: fee tiers, broadcast, tx status, outspend and dust checks.
    # Point this at your own instance — it is the backend asking about your
    # users' transactions, and on a public explorer that traffic identifies
    # which txids each of them cares about.
    mempool_url: str = "https://mempool.space"
    # Where a *user's browser* is sent when they tap "open in explorer". Split
    # from mempool_url because the two have opposite requirements: the API
    # endpoint wants to be private and is often LAN-only, while a link has to
    # resolve on a phone that is nowhere near the node. A link also leaks far
    # less — one txid the user chose to look up, rather than every txid the
    # wallet touches. Empty falls back to mempool_url, so an install that never
    # sets it behaves exactly as before.
    explorer_url: str = "https://mempool.space"
    min_scan_height:  int = 0   # 0 = no minimum; e.g. 840000 = no scans before block 840000
    max_wallets_per_user: int = 1   # 0 = unlimited
    dust_threshold_sats:    int = 5000
    boltz_url: str = ""
    fulcrum_host: str = ""
    fulcrum_port: int = 50001
    fulcrum_tls: bool = False
    login_scan_enabled: bool = True            # auto catch-up scan on wallet open
    # The Tango board (helpers/tangooffers.py): the operator's off switch, per
    # network. On by default; off hides every offer and refuses new ones, and
    # leaves rounds already proposed or running exactly as they were.
    tango_board_enabled: bool = True
    login_scan_auto_threshold: int = 432       # gap < this => scan silently; >= => prompt

    # ── Tango change paid out over Lightning ─────────────────────────────────
    # A user who supplies a Lightning address has their round's change output
    # paid to tango_change_sp_address instead of their own wallet, and the
    # value sent to that address minus a fee. Optional per user; see
    # TANGO_CHANGE_CREDIT.md and helpers/tangopayout.py.
    #
    # Off by default, and off regardless without an address configured: the
    # feature takes a coin out of someone's wallet, so it does not start
    # working because a version was deployed.
    tango_change_payout_enabled: bool = False
    # The INSTANCE's Silent Payments address for this network. An SP address
    # and not a fixed on-chain one: a reused address tags every Tango publicly
    # the instant two of them pay it, and retroactively identifies the protocol
    # on every round this instance has ever coordinated.
    tango_change_sp_address: str = ""
    # The SCAN key for that address — a VIEW key, not a spending key. It is
    # needed to derive each round's change output (the instance is the payee,
    # and only the payee can), and it is what lets the instance find those
    # coins afterwards. Spending them needs the SPEND key, which belongs
    # offline in whatever wallet holds the seed and must never be here.
    #
    # A leaked scan key tells an attacker which outputs are the service's; it
    # does not let them take any. That is a different kind of secret from the
    # user spending keys CLAUDE.md says are never stored.
    tango_change_scan_secret: str = ""
    # The LNbits wallet the payout is sent FROM. Stored as an id, not a key:
    # the extension looks the wallet up server-side when it pays, so no
    # spending key goes into this blob. It needs real outbound Lightning
    # liquidity — an internal ledger entry was the old design, and paying
    # somebody else's node is not.
    tango_change_payout_wallet_id: str = ""
    tango_change_fee_pct: float = 0.005        # 0.5% of the change
    tango_change_fee_floor_sats: int = 100     # cost recovery; see tangopayout
    # A one-confirmation payout can be reversed by a reorg, and a Lightning
    # payment cannot be clawed back.
    tango_change_min_confirmations: int = 3
    # Below this much SPENDABLE headroom — the payout wallet's balance minus
    # what is already owed on undelivered payouts — the feature stops being
    # offered and an ntfy fires. A raw balance is the wrong measure: a wallet
    # holding 100,000 with 90,000 already owed can cover one more payout of
    # 10,000 and not of 20,000.
    tango_change_min_wallet_balance_sats: int = 10_000

    def payout_offered(self, network: str) -> bool:
        """Whether this chain could pay out, given what is configured to pay.

        Not the same question as tango_payout_ready: this one is what the
        clients are told, and it answers "is the setting worth showing at
        all". See helpers/tangopayout.payout_offered.
        """
        from .helpers.tangopayout import payout_offered

        return bool(
            (self.tango_change_payout_wallet_id or "").strip()
            and payout_offered(network)
        )

    def tango_payout_ready(self, network: str) -> bool:
        """Is the change payout usable on this network right now?

        The chain is not one an operator can override, and is no longer one
        they have to: helpers/bolt11net.py refuses an invoice that is not for
        this chain, which is where paying signet change in real sats was
        always actually going to happen.
        """
        return bool(
            self.tango_change_payout_enabled
            and (self.tango_change_sp_address or "").strip()
            # Without the scan key the instance cannot derive the output it
            # would be paid at, so "configured" means both or neither.
            and (self.tango_change_scan_secret or "").strip()
            # And somewhere to pay from. Routing a change with no payout
            # wallet would take the coin and have no way to send the value on.
            and (self.tango_change_payout_wallet_id or "").strip()
            and self.payout_offered(network)
        )

    def explorer_base(self) -> str:
        """Base URL for links handed to a user's browser, no trailing slash.

        Falls back to mempool_url so the field can be left blank, and to the
        public explorer so a link is never built against an empty string.
        """
        return (
            self.explorer_url or self.mempool_url or "https://mempool.space"
        ).rstrip("/")

class CreateWallet(BaseModel):
    title: str = None
    network: str = "mainnet"
    hr_address: Optional[str] = None
    last_height: Optional[str] = None
    balance: Optional[int] = None
    # The Silent Payments address the client derived on its own device. Required
    # to create a wallet: the server stores it as given and never holds the seed
    # or any key. There is no seed phrase or passphrase field, and one sent is
    # refused (below) rather than quietly dropped, so a secret cannot cross the
    # wire unnoticed. The server-side derive-and-return path was removed
    # 2026-11-21.
    sp_address: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def _refuse_key_material(cls, data):
        """A seed phrase or passphrase in the body is a client that has not
        moved on-device. Silently ignoring one would still have carried it here;
        refusing says so, and the person using that build sees why."""
        if isinstance(data, dict):
            sent = [k for k in ("mnemonic", "passphrase") if data.get(k) not in (None, "")]
            if sent:
                raise ValueError(
                    "This server does not accept a seed phrase or passphrase. "
                    "Update the app: wallet keys are derived on your device."
                )
        return data

    @field_validator("last_height", mode="before")
    @classmethod
    def _birth_height_as_text(cls, v):
        """Accept a block height as a number or as digits.

        Both clients send a JSON number; the field is text because it was once the
        key for an encrypted mnemonic. Pydantic v1 coerced int to str silently and v2 refuses, which turned
        every wallet import and restore into "Input should be valid string".
        A bool is an int in Python and is not a height; anything that is not
        plain digits is refused here rather than as a ValueError later.
        """
        if v is None or v == "":
            return None
        if isinstance(v, bool):
            raise ValueError("last_height must be a block height")
        if isinstance(v, int):
            v = str(v)
        if isinstance(v, str) and v.strip().isascii() and v.strip().isdigit():
            return str(int(v.strip()))
        raise ValueError("last_height must be a non-negative whole number")


class WalletAccount(BaseModel):
    id: str
    user: str
    title: str
    balance: int
    network: str = "mainnet"
    sp_address: str
    hr_address: str
    last_height: int
    # 0 = never scanned (matches the DB column default in migrations.py). Was 1,
    # which made a freshly-created wallet report "scanned to block 1".
    last_scan_height: int = 0
    # Sats of this wallet's unspent coins a live Tango is holding. Never stored:
    # the list and retrieve routes fill it in (a stored figure would be a second
    # truth about which coins are held). `balance` stays the whole of what is on
    # the wallet; what is free to spend is balance - in_tango.
    in_tango: int = 0


class UTXORecord(BaseModel):
    txid: str
    vout: int
    amount: int
    priv_key_tweak: str
    pub_key: str
    utxo_state: str
    timestamp: int
    wallet_id: str
    label: Optional[str] = None # individual utxo user created label
    label_index: Optional[int] = None  # None = main wallet, int = subaccount
    frozen: bool = False
    freeze_reason: Optional[str]
    suspected_dust: bool = False


class ScanWalletRequest(BaseModel):
    from_height: Optional[int] = None
    to_height: Optional[int] = None
    scan_secret: str
    # Deprecated and ignored: scanning only needs the scan key + the spend PUBLIC
    # key, which the server derives from the wallet's own sp_address. The spend
    # secret is never required to scan, so clients no longer send it. Kept
    # Optional so older clients that still include it don't 422.
    spend_key: Optional[str] = None


class PrepareTxRequest(BaseModel):
    """What a send needs from the server: outpoints, never keys.

    The client signs locally (src/services/spSign.ts) and posts the finished
    tx_hex to /tx/broadcast, so the spend key stops crossing the network. The
    server keeps the two jobs that need its data rather than a secret: refusing
    coins that are frozen, spent or somebody else's, and resolving a BitMail
    through the tampering guard.

    `utxos` is outpoints only — {txid, vout}. Amounts and keys come back from
    the database, so a client cannot build against a stale amount it cached
    before a rescan.
    """

    wallet_id: str
    recipient: str
    amount: int
    fee_rate: float = 1
    utxos: list[dict]


class PreparePlainRequest(BaseModel):
    """
    The SegWit chain's spend request, by address: the server finds
    the coins, checks the destination and does every piece of the arithmetic,
    but it has nothing that can move them. The client derives the addresses from
    its own xprv, so it can match each returned coin back to the key that signs
    for it without the server ever seeing one.
    """
    wallet_id: str
    addresses: list[str]
    destination: str
    amount: Optional[int] = None
    change_address: Optional[str] = None
    fee_rate: float = 1


class BroadcastPlainRequest(BaseModel):
    wallet_id: str
    tx_hex: str
    # Set ONLY when this transaction pays the wallet's own Silent Payments
    # address, so the server can report it to the user's other devices while it
    # is in flight. Those coins are entering the wallet and will be published as
    # a receive once scanned, so recording them early reveals nothing new;
    # payments out of the plain chain are deliberately never recorded.
    incoming_amount: Optional[int] = None


class Config(BaseModel):
    sats_denominated: bool = True
    network: str = "mainnet"


class WalletAddress(BaseModel):
    id: str
    wallet_id: str
    sp_address: str
    label_index: int
    hr_address: Optional[str] = None
    created_at: int = 0


class PreviewAddressRequest(BaseModel):
    scan_secret: str
    # Deprecated and ignored, same as ScanRequest.spend_key above: a labelled
    # address needs the scan secret and the spend PUBLIC key, and the server
    # reads B_spend out of the wallet's own sp_address. Kept Optional so an
    # older client that still sends it doesn't 422.
    spend_key: Optional[str] = None
    label_index: Optional[int] = None   # auto-picked if None


class SaveAddressRequest(BaseModel):
    sp_address: str
    label: Optional[str] = None
    label_index: Optional[int] = None


class CloudflareConfig(BaseModel):
    api_token: str = ""
    zone_id: str = ""
    domain: str = ""


class NtfyConfig(BaseModel):
    enabled: bool = False
    server_url: str = "https://ntfy.bitaurus.net"   # base URL of the ntfy server
    topics: List[str] = []                # one or more topics to publish to
    access_token: str = ""                # optional bearer token for protected topics
    username: str = ""                    # HTTP Basic auth username (self-hosted servers)
    password: str = ""                    # HTTP Basic auth password
    priority: str = "default"             # ntfy priority: min|low|default|high|urgent


class RustMatcherConfig(BaseModel):
    """The whispa-matcher service, as the admin page configures it.

    Once this has been SAVED it is the authority and the SILNT_RUST_MATCHER_*
    environment variables are no longer read (`helpers/rust_matcher.py`): two
    places that can each switch matching on, with nothing to say which one won,
    is how a flag gets "turned off" and stays on. Until it is saved, the
    environment decides exactly as it always did.

    The TOKEN is write-only. It is the service's bearer credential, so it is
    stored encrypted and never returned; the admin page learns `token_set` and
    nothing else. Blank keeps the stored one, "-" clears it (the Turnstile
    secret's rule, for the same reason).
    """

    enabled: bool = False
    networks: str = "signet"   # comma list, or "all"
    url: str = "http://127.0.0.1:8787"
    token: str = ""
    mode: str = "shadow"       # shadow | active
    timeout: float = 120.0


class TurnstileConfig(BaseModel):
    """Cloudflare Turnstile keys for the registration form.

    The SECRET is what turns the check on (see helpers/turnstile.py): a site
    key on its own renders a widget nothing verifies, which looks like
    protection and is not. Both live here rather than in the environment
    because they are rotated from the admin page, and a key rotation that
    needs a redeploy is a key rotation that does not happen.

    The secret NEVER leaves the backend. `GET /api/v1/auth/signup-config` is
    public and publishes the site key alone.
    """

    site_key: str = ""
    secret_key: str = ""

    # WHICH CLIENTS MUST SOLVE IT, and this is the setting that keeps the
    # phone working.
    #
    # The mobile app registers through the SAME endpoint as the web form
    # (RegisterScreen.tsx → /api/v1/auth/register-start) and renders no
    # widget, because Turnstile is a browser control and there is no native
    # one. So "require a token from everybody" locks every phone out of
    # onboarding — which on mainnet is the ONLY way in.
    #
    #   "browser"  require a solve from requests that carry an Origin header,
    #              which browsers send and the app does not. The default.
    #   "always"   require one from every caller. Correct only for an instance
    #              whose onboarding is web-only; it breaks the app.
    #
    # BE CLEAR ABOUT WHAT "browser" BUYS. An Origin header is set by the
    # client, so anyone willing to omit it skips the check. That is not a hole
    # to plug here — a native app cannot prove it is one — it is the shape of
    # the control: Turnstile raises the cost of pointing a script at the
    # public signup FORM, and is not an authentication boundary. What bounds
    # abuse for every client is that no account exists until an emailed link
    # or code comes back.
    enforce: str = "browser"


class SetupBip353Request(BaseModel):
    username: str  # e.g. "alice" → alice@yourdomain.com
    ttl: int = 300  # DNS TTL in seconds

class ForgotPasswordRequest(BaseModel):
    email: str

class InviteRequest(BaseModel):
    email: str

class UpdateUtxoLabel(BaseModel):
    label: str = ''
    wallet_id: str
    vout: Optional[int] = None

class UpdateUtxoFrozenRequest(BaseModel):
    frozen: bool

class UpdateAddressLabelRequest(BaseModel):
    label: Optional[str] = None

class TrustedDevice(BaseModel):
    id:            str
    user_id:       str
    device_id:     str
    user_agent:    Optional[str] = None
    ip:            Optional[str] = None
    label:         Optional[str] = None
    confirmed_at:  int
    last_seen_at:  int

class DeviceVerifyCodeRequest(BaseModel):
    code: str

class DeviceCheckResponse(BaseModel):
    status:        str             # 'trusted' | 'pending'
    device_count:  int
    cap:           int


class DeviceConfirmResponse(BaseModel):
    confirmed:    bool
    device_count: int
    cap:          int
    device_id:    str | None = None

class DeviceListResponse(BaseModel):
    devices:        List[TrustedDevice]
    current_device: Optional[str] = None
    cap:            int

class WhoamiResponse(BaseModel):
    user_id:   str
    username:  Optional[str] = None
    email:     Optional[str] = None
    is_admin:  bool

class UserPrefs(BaseModel):
    user_id:             str
    dust_threshold_sats: Optional[int] = None
    updated_at:          int

class UpdateUserPrefsRequest(BaseModel):
    dust_threshold_sats: Optional[int] = None    # None = revert to admin default

class Bip353Request(BaseModel):
    id:                 str
    user_id:            str
    wallet_id:          str
    sp_address:         str
    requested_username: str
    address_id:     Optional[str] = None
    final_username:     Optional[str] = None
    message:            Optional[str] = None
    status:             str   # 'pending' | 'approved' | 'rejected' | 'cancelled'
    reject_reason:      Optional[str] = None
    created_at:         int
    processed_at:       Optional[int] = None
    processed_by:       Optional[str] = None


class CreateBip353Request(BaseModel):
    wallet_id:          str
    requested_username: str
    address_id:         Optional[str] = None   # NULL = wallet base SP address
    message:            Optional[str] = Field(default=None, max_length=500)

class ApproveBip353Request(BaseModel):
    final_username: Optional[str] = None    # admin may tweak the requested name

class RejectBip353Request(BaseModel):
    reason: str = Field(..., max_length=500)

class BroadcastOutpoint(BaseModel):
    txid: str
    vout: int

class BroadcastTxRequest(BaseModel):
    tx_hex:          str
    wallet_id:       str
    # full outpoints of the inputs this tx spends
    spent_outpoints: List[BroadcastOutpoint] = []
    # optional metadata for richer Activity display before rescan
    recipient:       Optional[str] = None
    amount:          Optional[int] = None
    fee:             Optional[int] = None
    # backward-compat: older clients may still send spent_txids
    spent_txids:     Optional[List[str]] = None

class RestoreUtxoRequest(BaseModel):
    wallet_id: str
    txid: str
    vout: int
    
# ── Models ────────────────────────────────────────────────────────────────────
class CreateSwapInRequest(BaseModel):
    wallet_id: str          # LNbits wallet to receive the Lightning payment
    amount: int             # sats to receive on Lightning
    refund_address: str                  # on-chain (non-SP) address to refund to on failure
    silnt_wallet_id: Optional[str] = None  # SP wallet funding the swap (for ownership/listing)
    network: str


class SwapInResponse(BaseModel):
    swap_id: str
    address: str            # on-chain lockup address to pay
    expected_amount: int    # exact sats to send on-chain (incl. Boltz fees)
    timeout_block_height: Optional[int] = None

class BoltzSwapRecord(BaseModel):
    id: str
    wallet_id: str                       # LNbits wallet (receives LN)
    silnt_wallet_id: Optional[str] = None
    network: Optional[str] = None
    status: str = "created"              # created|funded|failed|refunded|completed
    # refund material:
    refund_privkey: str                  # hex — SENSITIVE
    refund_public_key: str               # hex (what we sent to Boltz)
    claim_public_key: str                # hex (Boltz's key from create response)
    swap_tree: dict                      # the swapTree Boltz returned (JSON)
    timeout_block_height: Optional[int] = None
    # lockup output to refund (filled once the on-chain lockup is observed):
    lockup_txid: Optional[str] = None
    lockup_vout: Optional[int] = None
    lockup_value: Optional[int] = None
    # bookkeeping:
    address: Optional[str] = None        # Boltz lockup address
    expected_amount: Optional[int] = None
    invoice: Optional[str] = None
    payment_hash: Optional[str] = None
    refund_address: Optional[str] = None # where the refund should go (user's on-chain addr)

class RefundRequest(BaseModel):
    address: Optional[str] = None   # if omitted, use the address stored at create
    fee_sats: int = 300

class FundedRequest(BaseModel):
    lockup_txid: str         # the SP-send tx that paid the Boltz lockup address

class PayjoinDescriptor(BaseModel):
    id: str
    user_id: str
    label: Optional[str] = None
    descriptor: str            # raw output descriptor (encrypted at rest)
    xpub: str                  # parsed account xpub (encrypted at rest)
    xpub_sha256: Optional[str] = None   # non-reversible dedup tag
    master_fp: str             # 8 hex chars
    account_path: str          # e.g. "84h/1h/0h"
    script_type: str = "wpkh"
    network: str
    last_sync_at: Optional[datetime] = None
    created_at: Optional[datetime] = None


class PayjoinRequest(BaseModel):
    id: str
    status: str = "PROPOSED"
    sender_user_id: str
    sender_username: str
    receiver_user_id: Optional[str] = None
    receiver_username: str
    sender_descriptor_id: str
    receiver_descriptor_id: Optional[str] = None
    amount_sats: int
    fee_rate: float
    payment_address: str
    receiver_input_sats: Optional[int] = None
    fee_sats: Optional[int] = None
    psbt: Optional[str] = None
    unsigned_psbt: Optional[str] = None
    receiver_signed_psbt: Optional[str] = None
    sender_signed_psbt: Optional[str] = None
    memo: Optional[str] = None
    tx_hex: Optional[str] = None
    txid: Optional[str] = None
    sender_inputs: Optional[str] = None     # JSON string
    receiver_input: Optional[str] = None    # JSON string
    reject_reason: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    expires_at: Optional[int] = None


# ── request bodies (FastAPI) ──────────────────────────────────────────────────
class ImportDescriptorData(BaseModel):
    descriptor: str
    label: Optional[str] = None
    network: str = "signet"


class ProposePayjoinData(BaseModel):
    sender_descriptor_id: str
    receiver_username: str
    amount_sats: int
    fee_rate: float
    # sender's selected input outpoints to spend (from their synced UTXOs):
    sender_inputs: list[dict]   # [{txid, vout, value, chain, index}, ...]

class AcceptPayjoinData(BaseModel):
    receiver_descriptor_id: str
    # the receiver's chosen contributed input:
    receiver_input: dict 

class ContributePayjoinData(BaseModel):
    receiver_descriptor_id: str
    # the receiver's chosen contributed input:
    receiver_input: dict        # {txid, vout, value, chain, index}
    # receiver's signed copy of the final unsigned PSBT (base64):
    signed_psbt: str


class FinalizePayjoinData(BaseModel):
    # sender's signed copy of the final unsigned PSBT (base64):
    signed_psbt: str

# ── invoice model (payee-initiated, directed PayJoin) ─────────────────────────
class CreateInvoiceData(BaseModel):
    # A (payee) creates a directed invoice for a specific payer B.
    receiver_descriptor_id: str       # A's wallet that receives the payment
    receiver_input: dict              # A's ONE contributed input {txid,vout,value,chain,index}
    payer_username: str               # B, chosen from the dropdown
    amount_sats: int                  # what B owes A
    fee_rate: float
    memo: Optional[str] = None


class PayInvoiceData(BaseModel):
    # B (payer) pays an invoice: commits their wallet + inputs. siLNt then builds
    # the merged PSBT. No signature yet — both sign the returned unsigned PSBT.
    sender_descriptor_id: str         # B's wallet to spend from
    sender_inputs: list[dict]         # B's selected inputs


class SignPayjoinData(BaseModel):
    # either party submits their signed copy of the pristine unsigned PSBT;
    # siLNt combines + broadcasts once BOTH are present (order-independent).
    signed_psbt: str


# ── connections (consent-based curated payer/payee list) ──────────────────────
class PayjoinContact(BaseModel):
    id: str
    status: str
    requester_user_id: str
    target_user_id: str
    # Which network this connection is on. Added by m037: there used to be one
    # row per pair and nothing to say where it belonged, so a connection made
    # on signet was a connection on mainnet too, and severing it on either
    # severed it on both. Defaulted for rows read back before the migration.
    network: str = "signet"
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class CreateContactData(BaseModel):
    username: str
    # The network the caller is on. An LNbits account is global; a siLNt wallet
    # belongs to one network, and a connection to somebody who has no wallet on
    # yours can never produce a Tango. The endpoint checks this against the
    # caller's OWN wallets, so naming a network you are not on is refused
    # rather than believed. Optional: a client that does not send it falls back
    # to every network the caller has a wallet on, which is what the first
    # version of the check did.
    network: Optional[str] = None


class ContactLabelData(BaseModel):
    label: str = ""   # private label for a connection (blank clears it)


class SpContact(BaseModel):
    id: str
    user_id: str
    network: str = "mainnet"       # address book is per-network
    label: str
    kind: str                      # 'bitmail' | 'sp'
    value: str                     # recipient (bitmail name or sp address); decrypted on read
    value_sha256: Optional[str] = None
    created_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    # True when the stored recipient could not be decrypted: `value` is then
    # empty rather than ciphertext, and a client must not offer it for sending.
    unreadable: bool = False


class CreateSpContactData(BaseModel):
    label: str
    value: str                     # 'name@domain' or 'sp1...'/'tsp1...'


class TangoLnAddressData(BaseModel):
    # The Lightning address a round's change is sent to. No Field constraints
    # — see the note at the top of this file about pydantic v1/v2 — so the
    # shape is checked by helpers/lnaddress.py, which has to parse it into a
    # URL anyway and can say what is wrong with it in words.
    address: str


class TangoLnAddressEnabledData(BaseModel):
    # Switching a saved address on or off without forgetting it. Separate from
    # the PUT above because turning it off should not require resolving an
    # address over the network, and because the address survives it.
    enabled: bool


class UpdateSpContactData(BaseModel):
    # Both optional: a rename sends only the label, and repointing a contact at
    # a recipient's new address sends only the value. No Field constraints —
    # see the note at the top of this file about pydantic v1/v2.
    label: Optional[str] = None
    value: Optional[str] = None


class BackgroundScanData(BaseModel):
    # The wallet's scan PRIVATE key (hex). Uploaded to opt a wallet into
    # server-side background scanning. Detection-only — never the spend key.
    scan_secret: str


class FcmTokenData(BaseModel):
    token: str  # Firebase Cloud Messaging device token


class AdminDeleteAccountData(BaseModel):
    identifier: str            # username or email of the account to delete
    confirm_username: str      # must match the resolved username (typed confirmation)
    delete_bitmail: bool = True

class AdminAlert(BaseModel):
    id:           str
    kind:         str
    severity:     str = "warning"
    title:        str
    detail:       str = ""
    meta:         Optional[str] = None
    acknowledged: bool = False
    created_at:   int


# ── Shared transaction inputs ────────────────────────────────────────────────
# One class, used by the Tango bodies below. It was written for the Silent
# Payments PayJoin, which is gone; it stayed because a contributed UTXO on the
# wire looks the same whoever is contributing it.
#
# NO `pattern=` OR `min_length=` ON THE MODELS BELOW, and that is not laziness.
#
# This extension loads under whichever Pydantic LNbits brings, and the two
# major versions disagree about both spellings:
#
#   list length   v1 wants min_items. v2 wants min_length, and rejects regex.
#   string regex  v1 wants regex. v2 REMOVED regex and wants pattern.
#
# No spelling satisfies both. `min_length` on a list is the loud failure: under
# v1 it is a str-only constraint, so v1 warns "the following field constraints
# are set but not enforced", and that took LNbits down at import — the whole
# extension, not just this feature. `pattern=` under v1 is the quiet one, and
# worse for it: v1 has no such keyword, so it lands in the schema extras and
# validates NOTHING. The format checks would have looked present while being
# absent, on the endpoints that decide where money goes.
#
# So the shapes are checked by helpers/payjoin_sp.py::validate_wire_input and
# ::validate_spk, called from the endpoints. Those behave the same on either
# version and are unit-tested, which no Field kwarg here ever was.
#
# `gt`/`ge` stay: both versions accept and enforce them.
class PayjoinSpInput(BaseModel):
    """One contributed UTXO, as the wire sees it — public data only.

    `pub_key` is the 32-byte x-only key exactly as it sits on chain, which is
    all that taking part in the shared input set requires: the sum of the input
    PUBLIC keys is one of the two ways to reach BIP-352's shared secret, and it
    is the way that works when the inputs have two different owners.

    The hex shapes are checked by helpers/payjoin_sp.py::validate_wire_input,
    not by a Field constraint here — see the note above this class.
    """
    txid: str
    vout: int = Field(ge=0)
    pub_key: str
    amount: int = Field(gt=0)


# ── Tango ────────────────────────────────────────────────────────────────────
# A two-party equal-output mix. Same no-Field-constraints rule as PayjoinSpInput
# above: the shapes are checked by helpers/payjoin_sp.py's validate_wire_inputs
# and validate_spk, which behave the same under either Pydantic and are tested.
# gt/ge stay, because both versions enforce them.
class TangoRound(BaseModel):
    id: str
    status: str = "PROPOSED"
    network: str = "signet"
    a_user_id: str
    a_username: str
    a_wallet_id: str
    b_user_id: Optional[str] = None
    b_username: str
    b_wallet_id: Optional[str] = None
    denom_sats: int
    fee_rate: float
    # How many equal coins each side takes its denomination back as. One is
    # the shape every round before this used, and what NULL reads as.
    pieces: Optional[int] = 1
    a_in_sats: Optional[int] = None
    b_in_sats: Optional[int] = None
    a_change_sats: Optional[int] = None
    b_change_sats: Optional[int] = None
    a_fee_sats: Optional[int] = None
    b_fee_sats: Optional[int] = None
    fee_sats: Optional[int] = None
    vsize: Optional[int] = None
    clean: Optional[bool] = None
    a_inputs: Optional[str] = None
    b_inputs: Optional[str] = None
    # JSON arrays of hex scripts, one per piece. The singular columns below
    # them hold what rounds broadcast before pieces existed derived, and
    # helpers/tangolabels.py::spk_list reads either.
    a_mix_spks: Optional[str] = None
    b_mix_spks: Optional[str] = None
    a_mix_spk: Optional[str] = None
    a_change_spk: Optional[str] = None
    b_mix_spk: Optional[str] = None
    b_change_spk: Optional[str] = None

    # Did this side route its change to the instance instead of keeping it?
    # Snapshotted when the side joined the round, never read live: a flag that
    # changed between A signing and B signing would leave the two holding
    # valid signatures for different transactions.
    a_payout: Optional[bool] = None
    b_payout: Optional[bool] = None
    # t_k for each routed change, which is how a client checks a script it
    # cannot re-derive — helpers/tangochange.py explains why that is the only
    # check available.
    a_payout_tweak: Optional[str] = None
    b_payout_tweak: Optional[str] = None
    # The instance address as it was when this round was planned. The operator
    # can change the configured one, and a round in flight has to stay
    # checkable against the address its outputs came from.
    payout_sp_address: Optional[str] = None
    a_witnesses: Optional[str] = None
    b_witnesses: Optional[str] = None
    unsigned_tx: Optional[str] = None
    tx_hex: Optional[str] = None
    txid: Optional[str] = None
    change_labelled: Optional[bool] = False
    # Why it ended, machine-readable: "cancelled by a", "expired",
    # "connection removed". Parsed by helpers/tango.who_cancelled and by the
    # clients' tangoTurns.ts, so it is state and never free text.
    reject_reason: Optional[str] = None
    # And the words whoever cancelled chose to leave, if any. A person's
    # sentence, shown only in the app — never put in a push, which passes
    # through Google in plaintext.
    cancel_note: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    expires_at: Optional[int] = None
    # The board offer this round answers, or None for one made the ordinary way.
    offer_id: Optional[str] = None
    # Whether that offer was public. Only a public one can strike anybody; None
    # (a round from before this was recorded) reads as not public.
    offer_public: Optional[bool] = None


class CancelTangoData(BaseModel):
    # Optional, and the only thing a cancel takes. No Field constraints — see
    # the note at the top of this file about pydantic v1/v2 — so the length cap
    # is applied in helpers/tango.py, which is where the cap is defined.
    note: Optional[str] = None


class ProposalsAtRiskData(BaseModel):
    """What the confirm in front of Send and Match asks the server."""
    wallet_id: str
    # Outpoints the caller is about to put into a round.
    inputs: list[dict]


class ProposeTangoData(BaseModel):
    """A invites B to mix. A cannot derive anything yet: half the input set
    does not exist until B accepts."""
    wallet_id: str
    partner_username: str
    denom_sats: int = Field(gt=0)
    fee_rate: float = Field(gt=0)
    # Each extra piece a side is another pair of identical outputs, which is
    # where the extra readings of the round come from — and 86 more vbytes.
    # Capped because the gain is log2(C(2p, p)) and the cost is linear.
    pieces: int = Field(default=1, ge=1, le=4)
    inputs: List[PayjoinSpInput]
    network: str = "signet"
    # Set when this proposal answers a board offer (helpers/tangooffers.py). The
    # server then checks it against the offer instead of requiring a connection
    # that an "anyone" offer was never going to have.
    offer_id: Optional[str] = None


class AcceptTangoData(BaseModel):
    """B matches the denomination and, in the same call, derives both of its
    outputs -- this is the first moment the whole input set exists.

    change_spk is absent when B's coins covered the denomination and its fee
    share exactly, which is the strongest kind of round.
    """
    wallet_id: str
    inputs: List[PayjoinSpInput]
    # One script per piece, in any order -- BIP-69 decides where they land.
    # No length Field here: see the note above. The count is checked against
    # the round's own `pieces` in the endpoint, which is the only number it
    # could be checked against anyway.
    mix_spks: List[str]
    change_spk: Optional[str] = None


class SignTangoData(BaseModel):
    """Witnesses for the caller's own inputs.

    A sends its derived scripts with them -- one per piece -- for the same
    reason B sent its at accept time: A could not derive before the set was
    frozen. B sends only witnesses; its scripts are already on the row.
    """
    witnesses: dict
    mix_spks: Optional[List[str]] = None
    change_spk: Optional[str] = None
    # What this device assembled and signed, so the server can name a
    # disagreement instead of reporting that a signature failed. See
    # payjoin_sp.explain_mismatch.
    unsigned_tx: Optional[str] = None


class PostTangoOfferData(BaseModel):
    """An advert for a mix. It names no coins: see helpers/tangooffers.py.

    No Field constraints, like the models around it: the values are checked
    against the lists in helpers/tangooffers.py, which are the authority.
    """
    wallet_id: str
    denom_sats: int
    pieces: int = 1
    visibility: str = "connections"


class BoardBanData(BaseModel):
    """An operator putting somebody on, or taking them off, the Tango board."""
    username: str
    banned: bool = True

