"""Log level detection and ordering."""

from __future__ import annotations

import re

LEVEL_RANK = {
    "TRACE": 10,
    "DEBUG": 20,
    "INFO": 30,
    "NOTICE": 35,
    "WARN": 40,
    "ERROR": 50,
    "FATAL": 60,
}

_ALIASES = {
    "TRACE": "TRACE", "FINEST": "TRACE", "FINER": "TRACE", "VERBOSE": "TRACE",
    "DEBUG": "DEBUG", "FINE": "DEBUG",
    "INFO": "INFO", "INFORMATION": "INFO",
    "NOTICE": "NOTICE",
    "WARN": "WARN", "WARNING": "WARN",
    "ERROR": "ERROR", "SEVERE": "ERROR",
    "FATAL": "FATAL", "CRITICAL": "FATAL", "CRIT": "FATAL", "DPANIC": "FATAL",
    "ALERT": "FATAL", "EMERG": "FATAL", "EMERGENCY": "FATAL", "PANIC": "FATAL",
}

# Abbreviations that are also ordinary words or fragments. They count only
# when the token is decorated like a level: [INF], ERR!, fail:, ERRO[0001].
_SHORT_ALIASES = {
    "VRB": "TRACE", "TRCE": "TRACE", "TRAC": "TRACE",
    "DBG": "DEBUG", "DBUG": "DEBUG", "DEBU": "DEBUG",
    "INF": "INFO",
    "WRN": "WARN",
    "ERR": "ERROR", "ERRO": "ERROR", "FAIL": "ERROR",
    "FTL": "FATAL", "FATA": "FATAL", "PANI": "FATAL",
}

# Level words that are hardly ever used as ordinary words in upper case. One
# of these right after the timestamp and a logger name is a level:
#   2026-12-03 10:15:02 worker ERROR connection lost
_CORE_UPPER = frozenset(("TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "CRITICAL",
                         "FATAL"))

# A syslog tag: sshd[4242]: or myapp: directly before the message.
_SYSLOG_TAG = re.compile(r"(?:[a-z][\w./-]*|[\w./-]+\[[^\]]*\]):\Z")

# Lower-case words taken as a level at the start of a tab-separated line,
# which is how zap's console format writes it.
_BARE_LOWER = frozenset(("trace", "debug", "info", "warn", "warning", "error", "fatal",
                         "panic", "dpanic"))

_KEYS = ("level=", "lvl=", "severity=", "loglevel=", "log_level=", "levelname=")
_STRIP = "[](){}<>|:*,-=!"
_SEPARATORS = frozenset(("-", "|", ":", "--", "—", ">", "*"))
_OPEN_TO_CLOSE = {"[": "]", "(": ")", "<": ">"}

# A token that reads like prose. Such a word before a bare level word means
# the level word is part of a sentence ("The ERROR count is 5").
_PLAIN_WORD = re.compile(r"[A-Za-z][a-z]*\Z")
_LETTERS = re.compile(r"[A-Za-z]+")
_KLOG = re.compile(r"([IWEF])(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\Z")
_KLOG_LEVELS = {"I": "INFO", "W": "WARN", "E": "ERROR", "F": "FATAL"}

# How many leading tokens are searched. A level word deeper in the line is
# part of the message.
_WINDOW = 6


def _alias(word, decorated=False):
    upper = word.upper()
    level = _ALIASES.get(upper)
    if level is None and decorated:
        level = _SHORT_ALIASES.get(upper)
    return level


def is_level_word(token):
    """True for a token that is a level however it is dressed: ERROR, [warn], info:"""
    head = token.partition(":")[0] if ":" in token else token
    return (_alias(token.strip(_STRIP), decorated=True) is not None
            or _alias(head.strip(_STRIP), decorated=True) is not None)


def normalise_level(value):
    """Map a level as found in a structured log to a canonical name, or None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            value = int(text)
        else:
            found = _LETTERS.match(text)   # "ERROR+4" (slog), "error "
            return _alias(found.group(), decorated=True) if found else None
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
    if isinstance(value, (int, float)):
        if value < 0:
            return None
        if value <= 7:  # syslog severities
            return ("FATAL", "FATAL", "FATAL", "ERROR", "WARN", "NOTICE", "INFO", "DEBUG")[int(value)]
        if value <= 10:  # pino / bunyan
            return "TRACE"
        if value <= 20:
            return "DEBUG"
        if value <= 30:
            return "INFO"
        if value <= 40:
            return "WARN"
        if value <= 50:
            return "ERROR"
        return "FATAL"
    return None


def python_level(value):
    """Map a numeric level on Python's ``logging`` scale (``levelno``)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return None
    if value < 10:
        return "TRACE"
    if value < 20:
        return "DEBUG"
    if value < 30:
        return "INFO"
    if value < 40:
        return "WARN"
    if value < 50:
        return "ERROR"
    return "FATAL"


def parse_level_arg(text):
    """argparse ``type=`` for --level."""
    level = _alias(text.strip(), decorated=True)
    if level is None:
        raise ValueError("unknown level %r" % text)
    return level


def _header_like(tokens, upto):
    """True when the tokens before a level word look like a log header.

    Hosts, process tags, thread names and dotted logger names carry digits,
    punctuation or inner capitals. A plain word (``received``, ``The``) means
    a sentence has started, unless a separator such as ``-`` stands directly
    before the level, as in ``root - ERROR - message``.
    """
    if upto and tokens[upto - 1] in _SEPARATORS:
        return True
    for tok in tokens[:upto]:
        if _PLAIN_WORD.match(tok.rstrip(":,;.")):
            return False
    return True


def _drop(tokens, i):
    """Remove the level at ``i`` and what only made sense around it.

    That is one of two separators it stood between, and the closing bracket
    of a padded level such as ``[INFO ]`` or ``[WARN ][logger]``.
    """
    opened = tokens[i][:1] == "[" and "]" not in tokens[i]
    del tokens[i]
    if i < len(tokens):
        if opened and tokens[i][:1] == "]":
            rest = tokens[i][1:]
            if rest:
                tokens[i] = rest
            else:
                del tokens[i]
        elif 0 < i and tokens[i - 1] in _SEPARATORS and tokens[i] in _SEPARATORS:
            del tokens[i]


def pop_level(tokens, after_timestamp=False, bare_lower_ok=False):
    """Find the level among the leading tokens, remove it, and return it.

    ``tokens`` is modified in place. Returns None when no level is found.
    A word only counts when it looks like a level and not like prose:

    - ``level=error`` and friends, any case;
    - enclosed or decorated: ``[ERROR]``, ``[error]``, ``ERROR:``, ``ERR!``;
    - a bare upper-case word with nothing sentence-like before it, or right
      after a syslog tag (``app[12]: WARNING``), or after the timestamp and a
      one-word logger name (``worker ERROR``);
    - a leading ``Error:`` or ``error:``, as compilers and git write it;
    - with ``bare_lower_ok``, a bare lower-case word at the very start, which
      the caller allows for tab-separated formats such as zap's console output.
    """
    for i, tok in enumerate(tokens[:_WINDOW]):
        if "=" in tok:
            low = tok.lower()
            for key in _KEYS:
                if low.startswith(key):
                    value = tok[len(key):].lstrip("\"'")
                    found = _LETTERS.match(value)
                    level = _alias(found.group(), decorated=True) if found else None
                    if level is not None:
                        rest = value[found.end():].lstrip("\"'+0123456789").lstrip(",;")
                        if rest:
                            tokens[i] = rest   # level=error,code=5,msg=... glued together
                        else:
                            _drop(tokens, i)
                        return level
            continue

        core = tok.strip(_STRIP)
        if not core:
            continue
        decorated = len(core) != len(tok)

        level = _alias(core, decorated)
        if level is not None:
            enclosed = _OPEN_TO_CLOSE.get(tok[0]) == tok[-1]
            padded = tok[0] == "[" and i + 1 < len(tokens) and tokens[i + 1][:1] == "]"
            if i == 1 and tokens[0] == "npm":
                accept = decorated or core.upper() in _CORE_UPPER   # npm WARN, npm error, npm ERR!
            elif i == 1 and tokens[0] == "PHP":
                accept = core.istitle()                       # PHP Warning:, PHP Fatal error:
            elif core.isupper():
                accept = (decorated or i == 0 or _header_like(tokens, i)
                          # a syslog line: timestamp, optional host, tag, level
                          or (after_timestamp and i <= 2 and _SYSLOG_TAG.match(tokens[i - 1]))
                          # timestamp, one-word logger name, level
                          or (i == 1 and after_timestamp and core in _CORE_UPPER
                              and tokens[0].islower()))
            elif enclosed or padded:
                accept = i == 0 or _header_like(tokens, i)
            elif tok.endswith(":"):
                # Error: ... / error: ... at the start, or after a syslog tag.
                accept = i == 0 or (i <= 1 and core.istitle()) or tokens[i - 1].endswith(":")
            else:
                accept = i == 0 and bare_lower_ok and core in _BARE_LOWER
            if accept:
                if (tokens[0] == "PHP" and i == 1 and i + 1 < len(tokens)
                        and tokens[i + 1] == "error:"):
                    del tokens[i + 1]
                _drop(tokens, i)
                return level
            continue

        if "." in core and tok.endswith(":"):
            # Laravel / Monolog: production.ERROR: message
            channel, _, name = core.rpartition(".")
            if name.isupper() and channel:
                level = _alias(name)
                if level is not None:
                    tokens[i] = channel
                    return level

        if i == 0:
            # klog: E1203 10:15:02.123456 1 file.go:123] message
            klog = _KLOG.match(tok)
            if klog and len(tokens) > 1 and tokens[1].startswith("<TS>"):
                del tokens[:2]
                return _KLOG_LEVELS[klog.group(1)]

        if tok.endswith("]") and "[" in tok:
            # logrus on a terminal: ERRO[0001] message
            head = tok.partition("[")[0]
            if head.isupper():
                level = _alias(head, decorated=True)
                if level is not None:
                    _drop(tokens, i)
                    return level
            # Apache 2.4: [core:error], [mpm_event:notice]
            if tok[0] == "[" and ":" in core:
                module, _, name = core.rpartition(":")
                level = _alias(name)
                if level is not None and module:
                    tokens[i] = "[%s]" % module
                    return level

        if "/" in tok and tok.endswith("]"):
            # celery: ERROR/ForkPoolWorker-1]
            head, _, rest = tok.partition("/")
            head = head.strip(_STRIP)
            if head.isupper() and rest:
                level = _alias(head)
                if level is not None:
                    tokens[i] = rest
                    return level

        # Python's default format glues it on: ERROR:root:message
        head, colon, rest = tok.partition(":")
        if colon and rest and head.isupper():
            level = _alias(head)
            if level is not None:
                tokens[i] = rest
                return level
    return None


def strip_separators(tokens):
    """Drop separator tokens (``-``, ``|``) left at the front of a line."""
    while len(tokens) > 1 and tokens[0] in _SEPARATORS:
        del tokens[0]
