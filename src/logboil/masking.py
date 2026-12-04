"""Replace the obviously variable parts of a log line with placeholders.

One compiled alternation does the whole job in a single pass over the line.
The order of the rules matters: at any position the first rule that matches
wins, so the specific shapes (UUID, MAC, timestamp, IP) sit ahead of the
generic ones (hex, number).
"""

from __future__ import annotations

import re

WILDCARD = "<*>"

# Invisible marker put in front of digits that must survive masking and must
# never be generalised away (HTTP status codes, exit codes). It is stripped
# again before anything is shown.
PIN = "\x01"

_MONTH = r"(?i:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
_DAY = r"(?i:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_FRAC = r"(?:[.,]\d{1,9})?"
_YEAR = r"(?:19|20)\d{2}"
_DATE = _YEAR + r"-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
_CLOCK = r"\d{2}:\d{2}:\d{2}"
# A zone glued to the time (Z, +01:00, -08), or after one space (+0000, UTC).
_ZONE = r"(?:Z|[+-]\d{2}(?::?\d{2})?| (?:[+-]\d{4}|UTC|GMT)(?![0-9A-Za-z]))?"

_TS_ALTERNATIVES = (
    # 2026-12-03T10:15:02.123Z, 2026-12-03 10:15:02,123 +0000
    _DATE + r"[T ]\d{2}:\d{2}(?::\d{2})?" + _FRAC + _ZONE,
    # 20261203T101502Z
    _YEAR + r"[01]\d[0-3]\dT[0-2]\d[0-5]\d[0-5]\dZ?",
    # 2026/12/03 10:15:02 and 12/03/2026 10:15:02
    _YEAR + r"/\d{2}/\d{2} " + _CLOCK + _FRAC,
    r"\d{2}/\d{2}/" + _YEAR + r"[ T]" + _CLOCK + _FRAC,
    # 03/Dec/2026:10:15:02 +0000 (Apache, nginx) and 03-Dec-2026 10:15:02
    r"\d{2}[/-]" + _MONTH + r"[/-]" + _YEAR + r"[: ]" + _CLOCK + _FRAC
    + r"(?: (?:[+-]\d{4}|UTC|GMT)(?![0-9A-Za-z]))?",
    # Thu, 03 Dec 2026 10:15:02 GMT (RFC 1123)
    _DAY + r", \d{1,2} " + _MONTH + r" " + _YEAR + r" " + _CLOCK + r"(?: (?:GMT|UTC|[+-]\d{4}))?",
    # Dec  3 10:15:02 (syslog), Thu Dec  3 10:15:02 2026 (ctime)
    r"(?:" + _DAY + r" )?" + _MONTH + r" {1,2}\d{1,2} (?:" + _YEAR + r" )?" + _CLOCK + _FRAC
    + r"(?: " + _YEAR + r")?",
    # a date or a time on its own
    _DATE,
    _CLOCK + _FRAC,
)
_TIMESTAMP = r"(?<![A-Za-z0-9])(?:" + "|".join(_TS_ALTERNATIVES) + r")(?![0-9])"

#: Finds the first timestamp in a line; used for the first/last-seen columns.
TIMESTAMP_RE = re.compile(_TIMESTAMP)

_HEXCH = "[0-9a-fA-F]"
_H4 = _HEXCH + r"{1,4}"
_METHOD = r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"

# Keys whose small numeric value is an outcome and must stay readable. The
# first group is recognised before "=" or ":"; the second also when followed
# by a plain space, where a bare "code 123" would be too easy to mistake.
_CODE_KEYS = (r"(?:status|status_?code|http_?status|response_?code|return_?code"
              r"|exit_?code|exit_?status|errno|signal|code|rc)")
_CODE_WORDS = (r"(?:status|status code|response code|return code|exit code|exit status"
               r"|errno|signal)")

_RULES = (
    # Kept as written: the protocol version is not an ID.
    ("KEEP_HTTP", r"HTTP/\d(?:\.\d)?(?![\w.])"),
    # Pinned: the status after a quoted request, "GET /x HTTP/1.1" 500. What
    # is inside the quotes is masked on its own.
    ("PIN_QUOTED", r'"' + _METHOD + r' [^"]{1,2000}"[ \t]{1,2}[1-5]\d{2}(?![\w.])'),
    # Pinned: the status in an unquoted request, GET /path 200 31ms.
    ("PIN_REQ", r"(?<![A-Za-z])" + _METHOD + r" (?:/|https?://)\S* [1-5]\d{2}(?![\w.])"),
    ("UUID", r"(?<![0-9A-Za-z])" + _HEXCH + r"{8}-" + _HEXCH + r"{4}-" + _HEXCH + r"{4}-"
             + _HEXCH + r"{4}-" + _HEXCH + r"{12}(?![0-9A-Za-z])"),
    ("MAC", r"(?<![0-9A-Za-z:])(?:" + _HEXCH + r"{2}:){5}" + _HEXCH + r"{2}(?![0-9A-Za-z:])"),
    ("TS", _TIMESTAMP),
    # Not after "name/": Chrome/131.0.0.0 is a version, and is left to NUM.
    ("IP4", r"(?<![0-9A-Za-z.])(?<![A-Za-z]/)(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z]|\.\d)"),
    # IPv6, including ::ffff:10.1.2.3. A match without a digit is put back
    # as it was, so that names such as std::add are not taken for addresses.
    ("IP6", r"(?<![\w:])(?:"
            r"(?:" + _H4 + r":){7}" + _H4
            + r"|(?:" + _H4 + r":){1,7}:(?:" + _H4 + r"(?::" + _H4 + r"){0,6})?"
            + r"|::" + _H4 + r"(?::" + _H4 + r"){0,6}"
            + r")(?:\.\d{1,3}){0,3}(?![\w:])"),
    # name@instance.service is a systemd unit, not an address.
    ("EMAIL", r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
              r"\.(?!(?:service|socket|timer|target|mount|slice|scope|path|device)\b)[A-Za-z]{2,}"),
    # Pinned: small enumerations named by their key: status=503, "status":500,
    # code: 137, exit code -1, signal 9.
    ("PIN_CODE", r"(?i:(?<![A-Za-z0-9])(?:" + _CODE_KEYS + r"[\"']?[ \t]?[=:][ \t]?[\"']?"
                 r"|" + _CODE_WORDS + r" )-?)\d{1,3}(?![\w.])"),
    ("HEX0X", r"(?<![0-9A-Za-z])0[xX]" + _HEXCH + r"+(?![0-9A-Za-z_])"),
    # Hashes and request IDs: a hex run with at least one letter, either 8+
    # characters long or 6+ with a digit in it. No everyday word is spelled
    # with eight letters from a to f, so "decade" and "facade" are safe.
    ("HEX", r"(?<![0-9A-Za-z_])(?=" + _HEXCH + r"*[a-fA-F])(?:" + _HEXCH + r"{8,}|(?="
            + _HEXCH + r"*[0-9])" + _HEXCH + r"{6,})(?![0-9A-Za-z_])"),
    # A number at the start of a token, optionally followed by a short unit
    # that is left in place: 30000ms -> <NUM>ms.
    ("NUM", r"(?<![A-Za-z0-9_.])[-+]?\d+(?:\.\d+)*(?=[A-Za-zµ%]{0,8}(?![A-Za-z0-9_]))"),
)

# Bounded, so a line with an opening quote and no closing one is not rescanned
# to its end from every quote character.
_QUOTED_RULE = ("STR", r'"(?:[^"\\]|\\.){0,400}"')

_PLACEHOLDERS = {
    "UUID": "<UUID>",
    "MAC": "<MAC>",
    "TS": "<TS>",
    "IP4": "<IP>",
    "EMAIL": "<EMAIL>",
    "HEX0X": "<HEX>",
    "HEX": "<HEX>",
    "NUM": "<NUM>",
    "STR": "<STR>",
}

#: Every placeholder a template can contain, wildcard included.
PLACEHOLDERS = tuple(sorted(set(_PLACEHOLDERS.values()))) + (WILDCARD,)


_HAS_DIGIT = re.compile(r"\d").search


def _compile(rules):
    return re.compile("|".join("(?P<%s>%s)" % rule for rule in rules))


_MASK_RE = _compile(_RULES)
# The quoted-request rule stays ahead of STR so that its status is still pinned.
_MASK_QUOTED_RE = _compile(_RULES[:2] + (_QUOTED_RULE,) + _RULES[2:])


def _replace(match):
    name = match.lastgroup
    placeholder = _PLACEHOLDERS.get(name)
    if placeholder is not None:
        return placeholder
    text = match.group()
    if name == "IP6":
        return "<IP>" if _HAS_DIGIT(text) else text
    if name.startswith("PIN"):
        cut = len(text)
        while cut and text[cut - 1].isdigit():
            cut -= 1
        head = text[:cut]
        if name != "PIN_CODE":
            # The request itself still holds IDs to mask.
            head = _MASK_RE.sub(_replace, head)
        return head + PIN + text[cut:]
    return text


def mask_raw(line, quoted=False):
    """Mask ``line`` and leave the internal pin markers in place."""
    if PIN in line:
        line = line.replace(PIN, "")
    return (_MASK_QUOTED_RE if quoted else _MASK_RE).sub(_replace, line)


def mask(line, quoted=False):
    """Return ``line`` with timestamps, IDs, addresses and numbers replaced.

    >>> mask("user 4821 from 10.0.3.47 took 31ms")
    'user <NUM> from <IP> took <NUM>ms'
    """
    return mask_raw(line, quoted).replace(PIN, "")
