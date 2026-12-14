"""How long the free text a user types may be.

Asked for 2026-12-14 (*"for Add partner on Tango there is no limit on how many
chars one can enter for username… check the limit on the memo field and other
free text entry fields"*). The audit found the clients capped some fields and
the server capped almost none, so a script posting straight at the API could
store a megabyte as a label. The server is the authority; the clients mirror
these numbers in `src/services/textLimits.ts`, and `check:limits` in the thrilla
repo fails if the two files disagree.

A value over its limit is REFUSED with a sentence, never cut short: a label
silently trimmed to 40 characters is a label the person did not write.

Not here, on purpose: things that are machine text rather than prose. An address,
a descriptor, a PSBT and a seed phrase are bounded by their own formats
(`helpers/lnaddress.py` caps a Lightning address, bech32 caps an address), and a
character limit written for a name would cut one of those in half.
"""
from typing import Optional

# An account's username. Registration already refuses over 32
# (helpers/email_verification.py), so no account made here is longer.
USERNAME_MAX = 32
# A wallet's title.
WALLET_TITLE_MAX = 40
# A private label on a Tango/PayJoin partner, and on a saved contact.
PARTNER_LABEL_MAX = 40
# A label on a coin, a transaction, a labelled address or a descriptor.
LABEL_MAX = 60
# A PayJoin invoice's memo. The Send memo (src/services/memo.ts) is 200 as well.
MEMO_MAX = 200
# An email address (RFC 5321).
EMAIL_MAX = 254
# A saved contact's address: an SP address is about 120 characters and a BitMail
# is name@domain, a domain being at most 253.
CONTACT_VALUE_MAX = 320


def too_long(what: str, text: Optional[str], limit: int) -> Optional[str]:
    """The refusal to show, or None when `text` fits (or is absent)."""
    if text is None:
        return None
    if len(str(text).strip()) <= limit:
        return None
    return f"{what} can be up to {limit} characters."
