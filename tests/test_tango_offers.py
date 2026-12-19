"""The Tango board: adverts that hold no coins.

Three kinds of test, because the failures are of three kinds. The pure rules
(helpers/tangooffers.py) are run. The board's SQL is run against a real SQLite,
because "an offer that ended is gone" and "only what is open is listed" are
round trips. And the endpoint wiring is read from source, because the importing
module needs LNbits: what it pins is each place a refusal or a cleanup could be
quietly dropped while the app kept working.
"""

from __future__ import annotations

import asyncio
import importlib.util
import pathlib
import re
import sqlite3
import sys
import time
import types
from typing import Optional

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG = ROOT.name


def _load(module: str):
    name = f"{PKG}.helpers._{module}_for_offer_tests"
    if name in sys.modules:
        return sys.modules[name]
    for m in ("lnbits", "lnbits.utils", "lnbits.utils.crypto"):
        sys.modules.setdefault(m, types.ModuleType(m))
    if not hasattr(sys.modules["lnbits.utils.crypto"], "AESCipher"):
        sys.modules["lnbits.utils.crypto"].AESCipher = object
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "helpers" / f"{module}.py"
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# tangooffers imports `.tango` lazily for outpoint_key; give it the same name
# the package gives it so that import resolves.
wallet = _load("wallet")
sys.modules[f"{PKG}.helpers.wallet"] = wallet
pjsp = _load("payjoin_sp")
sys.modules[f"{PKG}.helpers.payjoin_sp"] = pjsp
tango = _load("tango")
sys.modules[f"{PKG}.helpers.tango"] = tango
board = _load("tangooffers")

VIEWS = (ROOT / "views_api.py").read_text()
CRUD = (ROOT / "crud.py").read_text()
MIG = (ROOT / "migrations.py").read_text()
MODELS = (ROOT / "models.py").read_text()


def _fn(src: str, name: str) -> str:
    at = src.index(f"def {name}(")
    ends = [i for i in (src.find("\nasync def ", at + 10), src.find("\ndef ", at + 10),
                        src.find("\n@silnt_api_router", at + 10)) if i != -1]
    return src[at:min(ends)] if ends else src[at:]


# ── the pure rules ───────────────────────────────────────────────────────────


def test_an_offer_lives_twenty_one_hours():
    """The user's number. A proposal made in the last minute still has most of a
    day: the round's own clock is 24 hours."""
    assert board.OFFER_TTL_SECONDS == 21 * 3600
    assert board.expires_at_for(1_000) == 1_000 + 21 * 3600
    assert board.OFFER_TTL_SECONDS < 86400


def test_denominations_are_a_fixed_ascending_list_of_positive_sats():
    d = list(board.DENOMINATIONS)
    assert d == sorted(set(d)) and d and all(x > 0 for x in d)


def test_the_coin_split_is_one_to_three_and_inside_what_the_protocol_allows():
    assert board.PIECES == (1, 2, 3)
    # ProposeTangoData allows 1-4; an offer must never name a split a proposal
    # for it would be refused.
    assert max(board.PIECES) <= 4


def test_every_denomination_can_be_planned_at_every_split():
    """An offer the protocol cannot build is a dead advert. Priced the way
    propose does: each side's own coins standing in for the other's."""
    def coin(seed, amount):
        txid = f"{seed:02x}" + "11" * 30 + f"{(seed ^ 0xFF):02x}"
        import coincurve
        pub = coincurve.PrivateKey(bytes([seed]) * 32).public_key.format()[1:]
        return pjsp.PayjoinInput(txid=txid, vout=0, amount=amount, pub_key=pub)

    for denom in board.DENOMINATIONS:
        for pieces in board.PIECES:
            mine = [coin(0xA1, denom + board.FUNDING_MARGIN_SATS)]
            other = [coin(0xB2, denom + board.FUNDING_MARGIN_SATS)]
            tango.plan(mine, other, denom, 5.0, pieces)


def test_every_denomination_divides_by_every_split():
    """Why the list is multiples of 6: an output of a Tango is the same size on
    both sides and in every piece, so an amount that does not divide by the
    split cannot be offered at that split."""
    from math import lcm
    step = lcm(*board.PIECES)
    assert all(d % step == 0 for d in board.DENOMINATIONS)


def test_validate_offer_accepts_listed_values_and_refuses_the_rest():
    board.validate_offer(120_000, 2, "connections")
    for bad in [
        (123_456, 1, "connections"),
        (120_000, 4, "connections"),
        (120_000, 0, "connections"),
        (120_000, 1, "public"),
        (120_000, 1, ""),
    ]:
        try:
            board.validate_offer(*bad)
        except ValueError as e:
            assert str(e)
        else:
            raise AssertionError(f"{bad} was accepted")


def test_connections_only_is_the_default_and_anyone_is_a_choice():
    assert board.DEFAULT_VISIBILITY == board.VISIBILITY_CONNECTIONS
    assert board.visible_to("connections", True) is True
    assert board.visible_to("connections", False) is False
    assert board.visible_to("anyone", False) is True
    # Nothing unknown is visible by accident.
    assert board.visible_to("whatever", False) is False


def test_open_means_strictly_before_expiry_and_a_missing_expiry_is_not_open():
    assert board.is_open(101, 100) is True
    assert board.is_open(100, 100) is False
    assert board.is_open(None, 100) is False
    assert board.is_open(0, 100) is False


def test_fee_cap_is_twice_the_fastest_tier_with_a_floor():
    assert board.fee_cap({"fastestFee": 20}) == 40
    assert board.fee_cap({"fastestFee": 1}) == board.FEE_CAP_FLOOR
    # A lookup that failed or sent nonsense must not lift the cap.
    assert board.fee_cap(None) == board.FEE_CAP_FLOOR
    assert board.fee_cap({"fastestFee": "x"}) == board.FEE_CAP_FLOOR


def test_spendable_leaves_out_reserved_coins_and_funding_has_a_margin():
    rows = [
        {"txid": "AA" * 32, "vout": 0, "amount": 60_000},
        {"txid": "bb" * 32, "vout": 1, "amount": 70_000},
    ]
    reserved = {tango.outpoint_key("aa" * 32, 0)}  # case differs on purpose
    assert board.sats_spendable(rows, reserved) == 70_000
    assert board.sats_spendable(rows, set()) == 130_000
    assert board.can_fund(120_000 + board.FUNDING_MARGIN_SATS, 120_000)
    assert not board.can_fund(120_000, 120_000)


def test_the_rate_limiter_blocks_after_the_limit_and_frees_after_the_window():
    now = [1000.0]
    lim = board.RateLimiter(2, 60, clock=lambda: now[0])
    assert lim.allow("u") and lim.allow("u") and not lim.allow("u")
    assert lim.allow("other")          # keyed per user
    now[0] += 61
    assert lim.allow("u")


# ── the board's SQL, against a real SQLite ───────────────────────────────────


class _Db:
    def __init__(self):
        self.c = sqlite3.connect(":memory:")
        self.c.row_factory = sqlite3.Row
        self.c.execute("ATTACH DATABASE ':memory:' AS silnt")
        self.c.execute(
            """CREATE TABLE silnt.tango_offers (
                 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, username TEXT NOT NULL,
                 network TEXT NOT NULL, denom_sats BIGINT NOT NULL,
                 pieces INTEGER NOT NULL DEFAULT 1,
                 visibility TEXT NOT NULL DEFAULT 'connections',
                 posted_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
                 sp_address TEXT)"""
        )
        self.c.execute(
            """CREATE TABLE silnt.tango_board_strikes (
                 user_id TEXT NOT NULL, network TEXT NOT NULL,
                 struck_at BIGINT NOT NULL)"""
        )
        self.c.execute(
            """CREATE TABLE silnt.tango_taker_strikes (
                 user_id TEXT NOT NULL, network TEXT NOT NULL,
                 struck_at BIGINT NOT NULL)"""
        )
        self.c.execute(
            """CREATE TABLE silnt.tango_board_bans (
                 user_id TEXT PRIMARY KEY, username TEXT NOT NULL,
                 banned_at BIGINT NOT NULL)"""
        )
        self.c.execute(
            """CREATE TABLE silnt.tango_rounds (
                 id TEXT PRIMARY KEY, status TEXT, a_user_id TEXT, offer_id TEXT)"""
        )
        self.c.execute(
            """CREATE TABLE silnt.utxos (
                 wallet_id TEXT, txid TEXT, vout INTEGER, amount BIGINT,
                 utxo_state TEXT, frozen BOOLEAN)"""
        )

    async def execute(self, sql, params=None):
        return self.c.execute(sql, params or {})

    async def fetchone(self, sql, params=None):
        r = self.c.execute(sql, params or {}).fetchone()
        return dict(r) if r else None

    async def fetchall(self, sql, params=None, model=None):
        return [dict(r) for r in self.c.execute(sql, params or {}).fetchall()]


class _Round:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _crud():
    start = CRUD.index("# ── the Tango board")
    end = CRUD.index("async def get_reserved_tango_outpoints(")
    db = _Db()
    counter = iter(range(1, 10_000))

    async def get_silnt_wallets(user, network=None):
        return [_Round(id=f"w-{user}-{network}")]

    ns = {
        "db": db, "Optional": Optional, "time": time,
        "urlsafe_short_hash": lambda: f"id{next(counter)}",
        "TangoRound": lambda **kw: _Round(**kw),
        "get_silnt_wallets": get_silnt_wallets,
    }
    exec(CRUD[start:end], ns)
    return ns, db


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _post(ns, uid="u1", denom=120_000, pieces=1, vis="connections",
          posted=1_000, expires=1_000 + 21 * 3600, net="mainnet", sp=None):
    return run(ns["create_tango_offer"](
        user_id=uid, username=f"name-{uid}", network=net, denom_sats=denom,
        pieces=pieces, visibility=vis, posted_at=posted, expires_at=expires,
        sp_address=sp,
    ))


def test_a_posted_offer_reads_back_and_lists_newest_first():
    ns, _ = _crud()
    a = _post(ns, "u1", posted=1_000)
    b = _post(ns, "u2", posted=2_000)
    assert a["denom_sats"] == 120_000 and a["visibility"] == "connections"
    got = run(ns["list_open_tango_offers"]("mainnet", 1_500))
    assert [o["id"] for o in got] == [b["id"], a["id"]]


def test_an_expired_offer_is_not_listed_even_before_the_sweeper_runs():
    ns, _ = _crud()
    _post(ns, "u1", expires=1_500)
    assert run(ns["list_open_tango_offers"]("mainnet", 1_499))
    assert run(ns["list_open_tango_offers"]("mainnet", 1_500)) == []
    assert run(ns["list_user_tango_offers"]("u1", "mainnet", 1_500)) == []


def test_the_board_is_per_network():
    ns, _ = _crud()
    _post(ns, "u1", net="signet")
    assert run(ns["list_open_tango_offers"]("mainnet", 1_000)) == []
    assert len(run(ns["list_open_tango_offers"]("signet", 1_000))) == 1


def test_the_sweeper_deletes_only_what_has_expired_and_says_how_many():
    ns, db = _crud()
    _post(ns, "u1", expires=1_500)
    _post(ns, "u2", expires=1_600)
    keep = _post(ns, "u3", expires=9_999)
    assert run(ns["delete_expired_tango_offers"](1_600)) == 2
    left = db.c.execute("SELECT id FROM silnt.tango_offers").fetchall()
    assert [r["id"] for r in left] == [keep["id"]]


def test_withdrawing_and_leaving_both_delete_rather_than_mark():
    ns, db = _crud()
    a = _post(ns, "u1")
    _post(ns, "u2")
    run(ns["delete_tango_offer"](a["id"]))
    assert run(ns["get_tango_offer"](a["id"])) is None
    run(ns["delete_tango_offers_for_user_network"]("u2", "mainnet"))
    assert db.c.execute("SELECT COUNT(*) FROM silnt.tango_offers").fetchone()[0] == 0


def test_account_deletion_takes_every_offer_of_that_user_only():
    ns, db = _crud()
    _post(ns, "u1", net="mainnet")
    _post(ns, "u1", net="signet", denom=60_000)
    _post(ns, "u2")
    run(ns["delete_tango_offers_for_user"]("u1"))
    rows = db.c.execute("SELECT user_id FROM silnt.tango_offers").fetchall()
    assert [r["user_id"] for r in rows] == ["u2"]


def test_only_waiting_proposals_against_an_offer_are_listed():
    ns, db = _crud()
    for rid, status, offer, taker in [
        ("r1", "PROPOSED", "o1", "t1"),
        ("r2", "ACCEPTED", "o1", "t2"),
        ("r3", "PROPOSED", "o2", "t1"),
        ("r4", "PROPOSED", None, "t1"),
        ("r5", "CANCELLED", "o1", "t3"),
    ]:
        db.c.execute(
            "INSERT INTO silnt.tango_rounds VALUES (?,?,?,?)",
            (rid, status, taker, offer),
        )
    got = run(ns["list_proposed_rounds_for_offer"]("o1"))
    assert [r.id for r in got] == ["r1"]
    # The taker's count is their PROPOSED board rounds only: an ordinary round
    # (no offer) and an answered one do not count against the board's cap.
    assert run(ns["count_board_proposals_by_taker"]("t1")) == 2


def test_the_makers_spendable_coins_exclude_spent_and_frozen():
    ns, db = _crud()
    for txid, state, frozen in [
        ("a", "unspent", 0), ("b", "unspent", 1), ("c", "spent", 0),
        ("d", "unconfirmed_spent", 0),
    ]:
        db.c.execute(
            "INSERT INTO silnt.utxos VALUES (?,?,?,?,?,?)",
            ("w-u1-mainnet", txid, 0, 10_000, state, frozen),
        )
    rows = run(ns["get_spendable_coin_rows"]("u1", "mainnet"))
    assert [r["txid"] for r in rows] == ["a"]


# ── the wiring, read from source ─────────────────────────────────────────────


def test_the_migration_creates_the_table_and_the_round_link_without_a_created_at():
    body = MIG[MIG.index("async def m047_tango_offers"):]
    assert "CREATE TABLE IF NOT EXISTS silnt.tango_offers" in body
    assert "ADD COLUMN IF NOT EXISTS offer_id TEXT" in body
    # `created_at` means a TIMESTAMP in this schema; the epoch columns are named
    # for what they are.
    assert "posted_at" in body and "created_at" not in body.split('"""')[2]


def test_a_round_and_a_proposal_can_carry_an_offer_id():
    assert re.search(r"class TangoRound\(.*?offer_id: Optional\[str\] = None", MODELS, re.S)
    assert re.search(r"class ProposeTangoData\(.*?offer_id: Optional\[str\] = None", MODELS, re.S)
    assert "class PostTangoOfferData" in MODELS


def test_propose_keeps_the_connection_rule_for_every_round_without_an_offer():
    body = _fn(VIEWS, "api_tango_propose")
    # The connection refusal still exists, and is reached only when there is no
    # offer: the board opens one hole, not the whole rule.
    assert "elif not connected:" in body
    assert "You can only Tango with someone you are connected to" in body
    assert "if data.offer_id:" in body
    assert "_tango_check_board_proposal(" in body
    assert "offer_id=offer[\"id\"] if offer else None" in body


def test_a_board_proposal_is_checked_against_the_offer_in_every_way_that_matters():
    body = _fn(VIEWS, "_tango_check_board_proposal")
    for needle in (
        "is_open(offer[\"expires_at\"], now)",           # not expired
        "offer[\"network\"] != wallet.network",           # same network
        "offer[\"user_id\"] != maker_id",                  # the maker named
        "maker_id == uid",                                 # not your own
        "visible_to(offer[\"visibility\"], connected)",    # connections vs anyone
        "MAX_PROPOSALS_PER_OFFER",                         # inbox bounded
        "MAX_BOARD_PROPOSALS_PER_TAKER",                   # taker bounded
        "fee_cap(",                                        # fee bounded
        "_tango_maker_can_fund(",                          # offer honourable
    ):
        assert needle in body, needle
    # Every refusal that could tell a stranger about the maker is the same
    # "gone": an offer that is not for you reads as no offer.
    assert body.count("raise gone") >= 2


def test_accepting_closes_the_offer_and_cancels_the_other_proposals():
    body = _fn(VIEWS, "api_tango_accept")
    assert "if rnd.offer_id:" in body
    assert "_close_tango_offer(rnd.offer_id, keep_round=rid, reason=OFFER_TAKEN)" in body
    close = _fn(VIEWS, "_close_tango_offer")
    assert "if other.id == keep_round:" in close
    assert "status=\"CANCELLED\"" in close and "delete_tango_offer(offer_id)" in close


def test_withdrawing_is_the_owners_alone():
    body = _fn(VIEWS, "api_tango_offer_withdraw")
    assert "offer[\"user_id\"] != uid" in body
    assert "reason=OFFER_WITHDRAWN" in body


def test_a_proposal_somebody_has_answered_cannot_be_withdrawn():
    """2026-12-19: once a response is waiting, the maker's way out is to answer
    it (declining is free), not to pull the advert out from under the taker."""
    body = _fn(VIEWS, "api_tango_offer_withdraw")
    assert "list_proposed_rounds_for_offer(oid)" in body
    assert "HTTPStatus.CONFLICT" in body
    # The refusal comes BEFORE anything is closed or cancelled.
    assert body.index("list_proposed_rounds_for_offer(oid)") < body.index("_close_tango_offer(")


def test_posting_is_bounded_and_checked():
    body = _fn(VIEWS, "api_tango_offer_post")
    for needle in (
        "_pj_own_wallet(data.wallet_id, uid)",
        "_board_post_limit.allow(uid)",
        "board.validate_offer(",
        "board.MAX_OPEN_OFFERS",
        "_tango_maker_can_fund(",
        "expires_at=board.expires_at_for(now)",
    ):
        assert needle in body, needle


def test_the_listing_hides_what_the_caller_may_not_take_and_never_the_makers_id():
    body = _fn(VIEWS, "api_tango_offers")
    assert "board.visible_to(" in body
    assert "if o[\"user_id\"] == uid:" in body
    view = _fn(VIEWS, "_offer_view")
    assert "user_id" not in view
    # The lists a client renders come from here, not from a copy in the app.
    for key in ("denominations", "pieces", "ttl_seconds", "default_visibility", "now"):
        assert f'"{key}"' in body


def test_expiry_is_swept_and_a_wallet_or_account_going_takes_its_offers():
    assert "delete_expired_tango_offers(now)" in _fn(VIEWS, "run_tango_sweep")
    assert "delete_tango_offers_for_user_network" in VIEWS
    assert "DELETE FROM silnt.tango_offers WHERE user_id = :uid" in CRUD


# ── abuse: the answer window, strikes, one wallet, the operator ──────────────


def test_the_floor_is_not_small():
    """12k and 30k were judged too small to be worth a mix (2026-11-25). The
    floor is one tuple entry; this pins that it did not come back."""
    assert min(board.DENOMINATIONS) >= 60_000


def test_a_board_proposal_gets_two_hours_and_an_answered_one_gets_a_step_window():
    assert board.ANSWER_WINDOW_SECONDS == 2 * 3600
    assert board.ANSWER_WINDOW_SECONDS < 86400
    prop = _fn(VIEWS, "api_tango_propose")
    assert "ANSWER_WINDOW_SECONDS if offer else TANGO_EXPIRY_SECONDS" in prop
    acc = _fn(VIEWS, "api_tango_accept")
    # CHANGED 2026-11-29: an answered board round no longer gets its full day
    # back. The maker's coins lock at the match, so the taker's approval gets
    # STEP_WINDOW_SECONDS (see test_each_step_of_a_board_round_has_two_hours).
    assert '"expires_at": int(time.time()) + STEP_WINDOW_SECONDS' in acc
    assert "TANGO_EXPIRY_SECONDS" not in acc
    assert "if rnd.offer_id" in acc


def test_suspension_arithmetic():
    """One held-up step bans the user for BAN_SECONDS (a day) from the LATEST strike.
    CHANGED 2026-12-01 ("let's drop 3 strikes"): it was three strikes in the window
    and seven days. The counting is the same code, with the limit at one."""
    now = 1_000_000
    window, ban = board.STRIKE_WINDOW_SECONDS, board.BAN_SECONDS
    assert ban == 24 * 3600 and board.STRIKE_LIMIT == 1
    # No strike: free.
    assert board.suspended_for([], now) == 0
    # One strike: a day from it, counting down.
    assert board.suspended_for([now - 60], now) == (now - 60) + ban - now
    # Strikes outside the window do not count at all.
    assert board.suspended_for([now - window - 5], now) == 0
    # A strike that lands during a ban pushes it out rather than being free.
    two = [now - 3600, now - 10]
    assert board.suspended_for(two, now) == (now - 10) + ban - now
    # The ban ends, and never goes negative; the strike is still remembered, so
    # the next held-up step is another ban.
    later = now + ban + 100
    assert board.suspended_for([now - 60], later) == 0
    assert board.suspended_for([now - 60, later - 5], later) == (later - 5) + ban - later


def test_one_wallet_cannot_stand_behind_two_proposals_it_cannot_fund_together():
    """2026-12-01: a user with 120k sats posted a 60k and a 120k proposal. Proposals
    hold no coins, but the same coins cannot back both."""
    m = board.FUNDING_MARGIN_SATS
    assert board.can_fund_all(180_000 + m, [60_000, 120_000]) is True
    assert board.can_fund_all(120_000, [60_000, 120_000]) is False
    assert board.can_fund_all(120_000 + m, [60_000, 120_000]) is False
    # One proposal is exactly the old rule.
    for spendable in (0, 59_999, 60_000, 60_000 + m - 1, 60_000 + m, 10**9):
        assert board.can_fund_all(spendable, [60_000]) == board.can_fund(spendable, 60_000)


def test_the_oldest_proposals_are_kept_and_the_ones_the_coins_cannot_cover_come_down():
    m = board.FUNDING_MARGIN_SATS
    offers = [
        {"id": "b", "denom_sats": 120_000, "posted_at": 200},
        {"id": "a", "denom_sats": 60_000, "posted_at": 100},
    ]
    # 120k free: the older 60k stays, the 120k comes down.
    assert [o["id"] for o in board.unfundable_offers(120_000, offers)] == ["b"]
    # Enough for both: nothing comes down.
    assert board.unfundable_offers(180_000 + m, offers) == []
    # Nothing free: both come down.
    assert len(board.unfundable_offers(0, offers)) == 2
    # One offer behaves exactly as `not can_fund` always did.
    one = [{"id": "x", "denom_sats": 60_000, "posted_at": 1}]
    for spendable in (0, 60_000, 60_000 + m - 1, 60_000 + m):
        assert bool(board.unfundable_offers(spendable, one)) == (not board.can_fund(spendable, 60_000))


def test_posting_the_second_proposal_checks_the_coins_against_both():
    body = _fn(VIEWS, "api_tango_offer_post")
    assert "_tango_maker_can_fund_all(" in body
    assert "Not enough coins for another proposal." in body
    # after the single-offer check and the duplicate check, before the write
    assert body.index("_tango_maker_can_fund(") < body.index("_tango_maker_can_fund_all(") < body.index("create_tango_offer(")


def test_the_listing_offers_only_the_amounts_left_after_the_proposals_already_up():
    body = _fn(VIEWS, "api_tango_offers")
    assert "committed = sum(" in body
    assert "can_fund(spendable - committed" in body


def test_taking_proposals_down_and_the_confirm_count_the_same_coins_once():
    assert "unfundable_offers(" in _fn(VIEWS, "_take_down_unfundable_offers")
    assert "unfundable_offers(" in _fn(VIEWS, "api_tango_proposals_at_risk")


def test_a_held_up_step_is_a_strike_for_whoever_held_it_up():
    sweep = _fn(VIEWS, "run_tango_sweep")
    # PROPOSED: the maker's move. ACCEPTED: the taker's. A_SIGNED: the maker's.
    assert 'rnd.status == "A_SIGNED"' in sweep
    assert "_strike_board_maker(rnd.b_user_id, rnd.network, now)" in sweep
    assert sweep.count("_strike_board_maker(") == 2
    assert "_strike_board_taker(rnd.a_user_id, rnd.network, now)" in sweep


def test_both_ledgers_are_one_ban():
    ban = _fn(VIEWS, "_board_ban")
    assert "list_board_strikes(" in ban and "list_taker_strikes(" in ban
    assert "suspended_for(" in ban and "STRIKE_WINDOW_SECONDS" in ban
    # Posting and taking both read it.
    assert "_board_ban(" in _fn(VIEWS, "_board_refusal")
    assert "_board_ban(" in _fn(VIEWS, "_taker_pause")


def test_the_listing_hands_the_clients_the_numbers_for_the_warning():
    body = _fn(VIEWS, "api_tango_offers")
    for key in ("strike_limit", "ban_seconds", "step_seconds"):
        assert f'"{key}"' in body, key


def test_the_confirm_asks_the_server_which_proposals_would_come_down():
    body = _fn(VIEWS, "api_tango_proposals_at_risk")
    assert "unfundable_offers(" in body and "withdrawn_proposals" in body
    # The same sum as the act it warns about.
    assert "sats_spendable(" in body and "sats_spendable(" in _fn(VIEWS, "_take_down_unfundable_offers")
    # It reads and reserves nothing.
    assert "_close_tango_offer" not in body


def test_strikes_are_counted_per_user_and_network_and_age_out():
    ns, db = _crud()
    for t in (100, 200, 300):
        run(ns["record_board_strike"]("u1", "mainnet", t))
    run(ns["record_board_strike"]("u1", "signet", 250))
    run(ns["record_board_strike"]("u2", "mainnet", 260))
    assert run(ns["list_board_strikes"]("u1", "mainnet", 0)) == [100, 200, 300]
    assert run(ns["list_board_strikes"]("u1", "mainnet", 150)) == [200, 300]
    assert run(ns["list_board_strikes"]("u1", "signet", 0)) == [250]
    assert run(ns["delete_old_board_strikes"](200)) == 2
    assert run(ns["list_board_strikes"]("u1", "mainnet", 0)) == [300]


def test_a_wallets_address_is_counted_across_accounts_and_only_while_open():
    ns, _ = _crud()
    _post(ns, "u1", denom=60_000, sp="tsp1same", expires=5_000)
    _post(ns, "u2", denom=120_000, sp="tsp1same", expires=5_000)
    _post(ns, "u3", denom=60_000, sp="tsp1other", expires=5_000)
    _post(ns, "u4", denom=60_000, sp=None, expires=5_000)   # posted before m048
    count = lambda sp, now=1_000, net="mainnet": run(  # noqa: E731
        ns["count_open_tango_offers_for_address"](net, sp, now))
    assert count("tsp1same") == 2          # two ACCOUNTS, one address
    assert count("tsp1other") == 1
    assert count("tsp1same", now=5_000) == 0   # expired offers do not count
    assert count("tsp1same", net="signet") == 0
    assert count("") == 0 and count(None) == 0  # an unknown address never matches


def test_bans_are_per_user_and_reversible():
    ns, _ = _crud()
    assert run(ns["is_banned_from_board"]("u1")) is False
    run(ns["ban_from_board"]("u1", "alice", 10))
    run(ns["ban_from_board"]("u1", "alice", 20))     # twice is one row
    assert run(ns["is_banned_from_board"]("u1")) is True
    assert run(ns["is_banned_from_board"]("u2")) is False
    assert [b["username"] for b in run(ns["list_board_bans"]())] == ["alice"]
    run(ns["unban_from_board"]("u1"))
    assert run(ns["is_banned_from_board"]("u1")) is False


def test_the_operator_sees_every_open_offer_on_every_network():
    ns, _ = _crud()
    _post(ns, "u1", net="mainnet", expires=5_000)
    _post(ns, "u2", net="signet", denom=60_000, expires=5_000)
    _post(ns, "u3", net="signet", denom=300_000, expires=500)
    got = run(ns["list_all_open_tango_offers"](1_000))
    assert sorted(o["user_id"] for o in got) == ["u1", "u2"]


def test_the_sweep_strikes_only_a_proposal_that_ran_out_unanswered():
    body = _fn(VIEWS, "run_tango_sweep")
    assert 'unanswered = _board_strikes(rnd) and rnd.status == "PROPOSED"' in body
    # Read BEFORE the status is changed, or every expired round would read
    # CANCELLED and none would ever be struck.
    assert body.index("unanswered =") < body.index('status="CANCELLED"')
    assert "_strike_board_maker(rnd.b_user_id, rnd.network, now)" in body
    assert "delete_old_board_strikes" in VIEWS


def test_enough_strikes_take_the_makers_offers_down():
    body = _fn(VIEWS, "_strike_board_maker")
    assert "record_board_strike" in body and "_after_strike(" in body
    after = _fn(VIEWS, "_after_strike")
    assert "_board_ban(" in after
    # Only the PUBLIC ones: a proposal made to the maker's partners stays up.
    assert "delete_public_tango_offers_for_user_network(user_id, network)" in after
    assert "delete_tango_offers_for_user_network(" not in after


def test_a_ban_takes_down_public_proposals_and_leaves_ones_made_to_partners():
    ns, db = _crud()
    pub = _post(ns, "u1", vis="anyone")
    priv = _post(ns, "u1", vis="connections")
    other = _post(ns, "u2", vis="anyone")
    run(ns["delete_public_tango_offers_for_user_network"]("u1", "mainnet"))
    left = {r["id"] for r in db.c.execute("SELECT id FROM silnt.tango_offers").fetchall()}
    assert left == {priv["id"], other["id"]} and pub["id"] not in left


def test_a_strike_ban_does_not_stop_a_proposal_to_partners_but_the_operator_still_can():
    post = _fn(VIEWS, "api_tango_offer_post")
    assert "board.VISIBILITY_CONNECTIONS" in post
    # The skip is for the suspension only; the switch and the operator's ban are
    # other refusals and are not cleared by it.
    assert post.index("board.VISIBILITY_CONNECTIONS") < post.index("_banned_line(")
    listing = _fn(VIEWS, "api_tango_offers")
    assert 'refusal.startswith("suspended:")' in listing


def test_posting_refuses_a_switched_off_board_a_ban_a_suspension_and_a_crowded_address():
    post = _fn(VIEWS, "api_tango_offer_post")
    for needle in (
        "_board_refusal(uid, wallet.network, now)",
        "count_open_tango_offers_for_address(",
        "board.MAX_OPEN_PER_ADDRESS",
        "sp_address=wallet.sp_address",
    ):
        assert needle in post, needle
    refusal = _fn(VIEWS, "_board_refusal")
    for needle in ("tango_board_enabled", "is_banned_from_board(user_id)", "_board_ban("):
        assert needle in refusal, needle


def test_the_listing_says_whether_you_may_post_and_how_long_to_wait():
    body = _fn(VIEWS, "api_tango_offers")
    for key in ("enabled", "suspended_for", "can_post", "answer_seconds"):
        assert f'"{key}"' in body, key
    # A switched-off board lists nothing to take, and still lists your own so
    # you can withdraw them.
    assert '"offers": others if enabled else []' in body


def test_a_switched_off_board_cannot_be_answered():
    body = _fn(VIEWS, "_tango_check_board_proposal")
    assert "tango_board_enabled" in body
    assert "raise gone" in body[body.index("tango_board_enabled"):][:200]


def test_the_operator_endpoints_are_admin_only_and_remove_what_waits():
    for fn in ("api_admin_tango_offers", "api_admin_tango_offer_remove",
               "api_admin_tango_board_ban"):
        assert "require_admin(key_info)" in _fn(VIEWS, fn), fn
    assert "reason=OFFER_WITHDRAWN" in _fn(VIEWS, "api_admin_tango_offer_remove")
    ban = _fn(VIEWS, "api_admin_tango_board_ban")
    assert "ban_from_board(" in ban and "unban_from_board(" in ban
    # Banning takes down what they have up, on every network.
    assert "_close_tango_offer(o[\"id\"]" in ban


def test_the_board_switch_is_a_per_network_setting_that_defaults_on():
    assert re.search(r"tango_board_enabled: bool = True", MODELS)
    assert "class BoardBanData" in MODELS


def test_the_second_migration_adds_the_address_the_strikes_and_the_bans():
    body = MIG[MIG.index("async def m048_tango_board_abuse"):]
    for needle in ("ADD COLUMN IF NOT EXISTS sp_address TEXT",
                   "silnt.tango_board_strikes", "silnt.tango_board_bans"):
        assert needle in body, needle
    assert "created_at" not in body.split('"""')[2]


def test_account_deletion_takes_the_strikes_and_the_ban_too():
    assert "DELETE FROM silnt.tango_board_strikes WHERE user_id = :uid" in CRUD
    assert "DELETE FROM silnt.tango_board_bans WHERE user_id = :uid" in CRUD


# ── an offer is not just "there" or "gone": its state is shown ───────────────


def test_the_board_lists_which_proposals_are_still_waiting():
    ns, db = _crud()
    for rid, status, offer, taker in [
        ("r1", "PROPOSED", "o1", "t1"),
        ("r2", "PROPOSED", "o1", "t2"),
        ("r3", "ACCEPTED", "o1", "t3"),      # answered: not waiting
        ("r4", "CANCELLED", "o2", "t1"),     # over: not waiting
        ("r5", "PROPOSED", None, "t1"),      # an ordinary round, not the board
    ]:
        db.c.execute("INSERT INTO silnt.tango_rounds VALUES (?,?,?,?)",
                     (rid, status, taker, offer))
    got = run(ns["list_waiting_board_proposals"]())
    assert sorted((g["offer_id"], g["a_user_id"]) for g in got) == [("o1", "t1"), ("o1", "t2")]


def test_the_makers_view_counts_waiting_and_everyone_elses_only_says_busy():
    view = _fn(VIEWS, "_offer_view")
    # The maker is told how many; a proposer is told it is theirs; strangers get
    # a yes/no and never a count of who is asking.
    assert '{"waiting": int(waiting)}' in view
    assert '"busy": int(waiting) >= MAX_PROPOSALS_PER_OFFER' in view
    assert '"proposed_by_me": bool(proposed_by_me)' in view
    # `waiting` is only ever emitted on the maker's own view.
    assert view.count('"waiting"') == 1


def test_the_listing_fills_in_that_state_from_one_query():
    body = _fn(VIEWS, "api_tango_offers")
    assert "list_waiting_board_proposals()" in body
    assert "proposed_by_me" in body and "waiting=waiting.get(o[\"id\"], 0)" in body


def test_one_person_cannot_hold_two_of_an_offers_places():
    body = _fn(VIEWS, "_tango_check_board_proposal")
    assert "any(r.a_user_id == uid for r in waiting_here)" in body
    assert "You already responded to this proposal" in body
    # Checked BEFORE the cap, or a full offer would tell you it was full when the
    # truth is that one of the places is yours.
    assert body.index("any(r.a_user_id == uid") < body.index("MAX_PROPOSALS_PER_OFFER:")


def test_matching_cancels_the_other_proposals_the_remaining_coins_cannot_fund():
    # Reported 2026-11-28: matching one proposal left a second, now unaffordable,
    # one waiting for its proposer's coins to time out (a day, or two hours from
    # the board) while nobody could answer it.
    body = _fn(VIEWS, "api_tango_accept")
    assert "_cancel_unfundable_proposals(uid, rnd.network, keep_round=rid)" in body
    fn = _fn(VIEWS, "_cancel_unfundable_proposals")
    # Only proposals waiting on THIS user, never the round just matched.
    assert "other.id == keep_round" in fn and 'other.status != "PROPOSED"' in fn
    assert "other.b_user_id != uid" in fn
    # The round's own plan(), not the board's rough margin (which passed a round
    # the client then could not match), and the reason is a named constant.
    assert "_tango_can_still_match(uid, network, other)" in fn
    assert "_tango_maker_can_fund" not in fn
    can = _fn(VIEWS, "_tango_can_still_match")
    assert "plan(a_rows, mine," in can and "get_reserved_tango_outpoints" in can
    assert "reject_reason=OUT_OF_COINS" in fn
    # It runs after the accept succeeded and must never undo it.
    assert "except Exception" in fn
    assert board.OUT_OF_COINS == "out of coins"


def test_the_boards_margin_is_not_enough_to_match_a_round():
    # The reason the cancel uses plan() and not can_fund(): at a real fee rate
    # coins that clear "amount + margin" can still be short of amount + this
    # side's half of the fee, so a proposal could pass the rough test and be
    # unanswerable. Reported 2026-11-28 as not cancelled.
    pj = sys.modules[f"{PKG}.helpers.payjoin_sp"]

    def coin(amount, n):
        return pj.PayjoinInput(txid=f"{n:064x}", vout=0, amount=amount, pub_key=bytes(32))

    a = [coin(500_000, 1)]
    b = [coin(62_100, 2)]
    assert board.can_fund(62_100, 60_000)
    try:
        tango.plan(a, b, 60_000, 20.0, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("expected 62,100 sats to be short of 60,000 plus a fee share")
    # And a coin that does cover it is accepted by the same call.
    tango.plan(a, [coin(80_000, 3)], 60_000, 20.0, 1)


def test_the_listing_says_what_this_user_could_afford():
    # Reported 2026-11-28: a user with 12K sats could press Take on a 60K offer
    # and had a Post button for amounts they could not fund. The clients draw
    # that from the server's answer and do no sum of their own.
    body = _fn(VIEWS, "api_tango_offers")
    assert "sats_spendable(" in body and "get_reserved_tango_outpoints(uid)" in body
    assert 'view["affordable"] = can_fund(spendable, int(o["denom_sats"]))' in body
    assert '"affordable_denominations"' in body
    # CHANGED 2026-12-01: counted after the proposals already up.
    assert "can_fund(spendable - committed, int(d))" in body
    # And it is the same test the propose and post paths use.
    assert board.can_fund(12_000, 60_000) is False
    assert board.can_fund(62_000, 60_000) is True


# ── an offer its maker can no longer fund comes down (2026-11-29) ───────────


def _take_down_fn(spendable_rows, reserved, offers, closed):
    """The real function, with its imports replaced by fakes in its namespace."""
    src = _fn(VIEWS, "_take_down_unfundable_offers")
    src = re.sub(r"^\s+from \.\S+ import [^\n]*\n", "", src, flags=re.M)
    src = "async " + src if not src.startswith("async ") else src

    async def get_spendable_coin_rows(uid, network):
        return spendable_rows

    async def get_reserved_tango_outpoints(uid):
        return reserved

    async def list_user_tango_offers(uid, network, now):
        return offers

    async def _close_tango_offer(oid, *, keep_round, reason):
        closed.append((oid, keep_round, reason))
        return 0

    ns = {
        "time": time, "logger": types.SimpleNamespace(warning=lambda *a, **k: None),
        "get_spendable_coin_rows": get_spendable_coin_rows,
        "get_reserved_tango_outpoints": get_reserved_tango_outpoints,
        "list_user_tango_offers": list_user_tango_offers,
        "_close_tango_offer": _close_tango_offer,
        "OUT_OF_COINS": board.OUT_OF_COINS, "can_fund": board.can_fund,
        "unfundable_offers": board.unfundable_offers,
        "sats_spendable": board.sats_spendable,
    }
    exec(src, ns)
    return ns["_take_down_unfundable_offers"]


def _coin(n, amount):
    return {"txid": f"{n:064x}", "vout": 0, "amount": amount}


def test_two_proposals_that_the_coins_cannot_cover_together_lose_the_newer_one():
    closed = []
    offers = [{"id": "new", "denom_sats": 120_000, "posted_at": 200},
              {"id": "old", "denom_sats": 60_000, "posted_at": 100}]
    fn = _take_down_fn([_coin(1, 120_000)], set(), offers, closed)
    assert run(fn("u1", "mainnet")) == 1
    assert closed == [("new", None, "out of coins")]


def test_an_offer_the_maker_can_no_longer_fund_is_taken_down():
    # 300k in the wallet, 250k of it now in a round: the 120k offer that was
    # honest when posted is not any more, and the 60k one still is.
    closed = []
    offers = [{"id": "big", "denom_sats": 120_000}, {"id": "small", "denom_sats": 60_000}]
    rows = [_coin(1, 250_000), _coin(2, 70_000)]
    reserved = {tango_key for tango_key in [
        sys.modules[f"{PKG}.helpers.tango"].outpoint_key(f"{1:064x}", 0)]}
    fn = _take_down_fn(rows, reserved, offers, closed)
    assert run(fn("u1", "mainnet")) == 1
    assert closed == [("big", None, "out of coins")]


def test_nothing_is_taken_down_while_the_maker_can_still_fund_it():
    closed = []
    offers = [{"id": "a", "denom_sats": 60_000}]
    fn = _take_down_fn([_coin(1, 500_000)], set(), offers, closed)
    assert run(fn("u1", "mainnet")) == 0 and closed == []


def test_a_failure_while_taking_offers_down_never_undoes_the_accept():
    async def boom(*a, **k):
        raise RuntimeError("db down")

    fn = _take_down_fn([], set(), [], [])
    fn.__globals__["get_spendable_coin_rows"] = boom
    assert run(fn("u1", "mainnet")) == 0


def test_the_calls_sit_after_accept_and_after_propose():
    assert "_take_down_unfundable_offers(uid, rnd.network)" in _fn(VIEWS, "api_tango_accept")
    prop = _fn(VIEWS, "api_tango_propose")
    assert "_take_down_unfundable_offers(uid, wallet.network)" in prop
    # After the round exists: it is the new round's coins that are now spoken for.
    assert prop.index("create_tango_round(") < prop.index("_take_down_unfundable_offers(")


def test_posting_without_coins_says_so_before_it_says_duplicate():
    body = _fn(VIEWS, "api_tango_offer_post")
    assert "No available coins for new proposal." in body
    assert "do not cover that amount" not in body
    assert body.index("_tango_maker_can_fund") < body.index("You already have that proposal up.")


def test_a_proposal_to_partners_needs_a_partner():
    """2026-12-09: with nobody added, a partners-only proposal is refused (the
    clients disable that choice; the server is the authority)."""
    body = _fn(VIEWS, "api_tango_offer_post")
    assert "Add Partners first." in body
    guard = body[body.index("VISIBILITY_CONNECTIONS and not"):body.index("Add Partners first.")]
    assert "list_accepted_contact_user_ids(uid, wallet.network)" in guard
    # Before the limiter and the board's refusals, which would answer another question.
    assert body.index("Add Partners first.") < body.index("_board_refusal(")
    # A public proposal is not asked about partners at all.
    assert "VISIBILITY_ANYONE" not in guard


# ── a taker who backs out after the maker matched (2026-11-29) ───────────────


def test_each_step_of_a_board_round_has_two_hours():
    assert board.STEP_WINDOW_SECONDS == 2 * 3600 < 86400
    sign = _fn(VIEWS, "api_tango_sign")
    # The taker's approval gets a fresh step window for the maker's completion,
    # on a board round only: what is left of the taker's must not be all the
    # maker has, and an ordinary round keeps its day.
    a_branch = sign[sign.index('status="A_SIGNED"'):sign.index("return updated.dict()")]
    assert '"expires_at": int(time.time()) + STEP_WINDOW_SECONDS' in a_branch
    assert "if rnd.offer_id" in a_branch
    # Importable where the handlers use it.
    assert "STEP_WINDOW_SECONDS,\n    RateLimiter" in VIEWS
    # An ordinary round is untouched: the day is still what a proposal gets.
    assert "TANGO_EXPIRY_SECONDS" in _fn(VIEWS, "api_tango_propose")


def test_taker_strikes_are_their_own_table_and_count_per_user_and_network():
    ns, db = _crud()
    for t in (100, 200, 300):
        run(ns["record_taker_strike"]("u1", "mainnet", t))
    run(ns["record_taker_strike"]("u1", "signet", 250))
    # The maker's strikes are not the taker's, in either direction.
    run(ns["record_board_strike"]("u1", "mainnet", 400))
    assert run(ns["list_taker_strikes"]("u1", "mainnet", 0)) == [100, 200, 300]
    assert run(ns["list_taker_strikes"]("u1", "signet", 0)) == [250]
    assert run(ns["list_board_strikes"]("u1", "mainnet", 0)) == [400]
    assert run(ns["delete_old_taker_strikes"](200)) == 2
    assert run(ns["list_taker_strikes"]("u1", "mainnet", 0)) == [300]


def test_a_taker_is_struck_only_for_abandoning_after_the_match():
    cancel = _fn(VIEWS, "api_tango_cancel")
    # Board round, ACCEPTED (the maker has matched), and the canceller is the
    # taker (A). Read BEFORE the status changes.
    assert 'abandoned = _board_strikes(rnd) and rnd.status == "ACCEPTED" and role == "a"' in cancel
    assert cancel.index("abandoned =") < cancel.index('status="CANCELLED"')
    assert "_strike_board_taker(rnd.a_user_id" in cancel
    sweep = _fn(VIEWS, "run_tango_sweep")
    assert 'ghosted = _board_strikes(rnd) and rnd.status == "ACCEPTED"' in sweep
    assert sweep.index("ghosted =") < sweep.index('status="CANCELLED"')
    assert "_strike_board_taker(rnd.a_user_id, rnd.network, now)" in sweep
    assert "delete_old_taker_strikes" in sweep
    # Never raises: it follows a cancel or an expiry that already happened.
    assert "except Exception" in _fn(VIEWS, "_strike_board_taker")


def test_a_paused_taker_cannot_take_and_is_told_how_long():
    prop = _fn(VIEWS, "api_tango_propose")
    assert "_taker_pause(uid, wallet.network" in prop
    # Only a BOARD proposal: connections still propose to each other freely.
    assert prop.index("if data.offer_id:") < prop.index("_taker_pause(")
    assert prop.index("_taker_pause(") < prop.index("_tango_check_board_proposal(")
    assert "_banned_line(pause)" in prop
    assert '"take_suspended_for": await _taker_pause(uid, net, now)' in _fn(VIEWS, "api_tango_offers")
    # The same limit and window as the maker's, by the same arithmetic.
    assert "_board_ban(" in _fn(VIEWS, "_taker_pause")


def test_only_a_round_from_a_public_proposal_can_strike_anybody():
    from types import SimpleNamespace as R
    src = _fn(VIEWS, "_board_strikes")
    assert "rnd.offer_public is True" in src
    # Every place a strike is decided goes through it: none tests offer_id alone.
    for name in ("run_tango_sweep", "api_tango_cancel"):
        body = _fn(VIEWS, name)
        assert "bool(rnd.offer_id) and rnd.status" not in body, name
    assert "stalled = _board_strikes(rnd)" in _fn(VIEWS, "run_tango_sweep")
    # Written at propose, from the offer's own visibility.
    assert 'offer_public=(offer["visibility"] == "anyone") if offer else None' in _fn(VIEWS, "api_tango_propose")
    # Unknown (a round from before the column) is not public: it strikes nobody.
    ns_ = {}
    exec(src, {"bool": bool}, ns_)
    f = ns_["_board_strikes"]
    assert f(R(offer_id="o", offer_public=True)) is True
    assert f(R(offer_id="o", offer_public=False)) is False
    assert f(R(offer_id="o", offer_public=None)) is False
    assert f(R(offer_id=None, offer_public=True)) is False


def test_the_round_remembers_whether_its_proposal_was_public():
    body = MIG[MIG.index("async def m050_tango_round_offer_public"):]
    assert "offer_public BOOLEAN" in body
    assert "JOIN silnt.tango_offers" in body
    assert "offer_public" in CRUD and ":offer_public" in CRUD


def test_the_taker_strike_table_exists_and_goes_with_the_account():
    body = MIG[MIG.index("async def m049_tango_taker_strikes"):]
    assert "silnt.tango_taker_strikes" in body
    assert "DELETE FROM silnt.tango_taker_strikes WHERE user_id = :uid" in CRUD


# ── a coin in a Tango cannot be frozen (2026-11-29) ──────────────────────────


def test_a_coin_a_live_round_holds_cannot_be_frozen():
    body = _fn(VIEWS, "api_set_utxo_frozen")
    # Refused only when freezing, and only for the caller's own reserved set.
    freeze_branch = body[body.index("if data.frozen:"):body.index("else:")]
    assert "get_reserved_tango_outpoints(" in freeze_branch
    assert "outpoint_key(txid, vout)" in freeze_branch
    assert "Coins cannot be Frozen while in Tango." in freeze_branch
    assert "HTTPStatus.CONFLICT" in freeze_branch
    # The refusal sits BEFORE the write, and unfreezing is never refused.
    assert freeze_branch.index("Coins cannot be Frozen while in Tango.") < freeze_branch.index("set_utxo_freeze_manual")
    assert "clear_utxo_freeze_manual" in body[body.index("else:"):]
    assert "Coins cannot" not in body[body.index("else:"):]


def test_plan_says_what_is_required_and_has_no_smaller_amount_to_offer():
    # Reported 2026-11-29: the message told people to "agree a smaller amount",
    # which a proposal does not allow.
    for src in (
        (ROOT / "helpers" / "tango.py").read_text(),
        (ROOT.parent / "thrilla" / "src" / "services" / "tango.ts").read_text()
        if (ROOT.parent / "thrilla" / "src" / "services" / "tango.ts").exists() else "",
    ):
        assert "smaller amount" not in src
        assert "Pick more" not in src


def test_the_wallet_list_says_what_a_tango_is_holding():
    """2026-12-19: the Wallet card showed the whole balance while every coin was in a
    Tango. `in_tango` is filled by the routes, never stored, and `balance` is untouched."""
    assert "_with_in_tango(" in _fn(VIEWS, "api_wallets_retrieve")
    assert "_with_in_tango(" in _fn(VIEWS, "api_wallet_retrieve")
    body = _fn(VIEWS, "_with_in_tango")
    assert "get_reserved_tango_outpoints(" in body and 'u.utxo_state == "unspent"' in body
    assert "in_tango: int = 0" in (ROOT / "models.py").read_text()
