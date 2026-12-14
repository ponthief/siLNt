"""How long free text may be (2026-12-14).

Asked as *"for Add partner on Tango there is no limit on how many chars one can
enter for username… check the limit on the memo field and other free text entry
fields"*. The clients capped some fields and the server capped almost none, so a
script posting at the API could store a page as a label. The numbers live in
helpers/textlimits.py and the routes below refuse a value over its limit.
"""

from __future__ import annotations

import importlib.util
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _limits():
    spec = importlib.util.spec_from_file_location("textlimits", ROOT / "helpers" / "textlimits.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fn(name: str) -> str:
    src = (ROOT / "views_api.py").read_text()
    at = src.index(f"async def {name}(")
    nxt = src.find("\nasync def ", at + 10)
    return src[at:nxt] if nxt != -1 else src[at:]


def test_a_value_over_its_limit_is_refused_not_cut():
    m = _limits()
    assert m.too_long("A label", "x" * m.LABEL_MAX, m.LABEL_MAX) is None
    assert m.too_long("A label", "x" * (m.LABEL_MAX + 1), m.LABEL_MAX) == (
        f"A label can be up to {m.LABEL_MAX} characters.")
    assert m.too_long("A label", None, 5) is None
    # Spaces around it are not part of it.
    assert m.too_long("A label", "  abc  ", 3) is None


def test_the_memo_limit_is_the_sends_memo_limit():
    # src/services/memo.ts is MEMO_MAX = 200; the invoice memo is the same note.
    assert _limits().MEMO_MAX == 200


def test_the_username_limit_is_what_registration_allows():
    src = (ROOT / "helpers" / "email_verification.py").read_text()
    assert f"len(username) > {_limits().USERNAME_MAX}" in src


def test_the_contact_rule_and_the_registry_agree():
    m = _limits()
    crud = (ROOT / "crud.py").read_text()
    assert int(re.search(r"^CONTACT_LABEL_MAX = (\d+)", crud, re.M).group(1)) == m.PARTNER_LABEL_MAX
    assert int(re.search(r"^CONTACT_VALUE_MAX = (\d+)", crud, re.M).group(1)) == m.CONTACT_VALUE_MAX


def test_each_free_text_route_asks():
    asks = {
        "api_payjoin_contact_request": "USERNAME_MAX",
        "api_payjoin_contact_label": "PARTNER_LABEL_MAX",
        "api_update_utxo_label": "LABEL_MAX",
        "api_payjoin_import_descriptor": "LABEL_MAX",
        "api_payjoin_create_invoice": "MEMO_MAX",
        "api_wallet_create": "WALLET_TITLE_MAX",
        "api_wallet_update": "WALLET_TITLE_MAX",
    }
    for fn, const in asks.items():
        assert const in _fn(fn), f"{fn} does not check {const}"


def test_the_partner_request_refuses_before_it_looks_the_name_up():
    body = _fn("api_payjoin_contact_request")
    assert body.index("USERNAME_MAX") < body.index("get_account_by_username(")


def test_a_contact_name_is_capped_for_a_bitmail_too():
    src = (ROOT / "crud.py").read_text()
    at = src.index("CONTACT_LABEL_MAX = ")
    end = src.index('\n# base64("Salted__")')
    ns = {"Optional": __import__("typing").Optional}
    exec(src[at:end], ns)
    problem = ns["contact_label_problem"]
    assert problem("bitmail", "x" * 41)
    assert problem("bitmail", "") is None
    assert ns["contact_value_problem"]("x" * 321)
    assert ns["contact_value_problem"]("x" * 320) is None
