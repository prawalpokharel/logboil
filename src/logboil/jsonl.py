"""JSON-lines support: group on the message field, read level and time from their fields."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from .levels import normalise_level, python_level
from .masking import TIMESTAMP_RE

_MESSAGE_KEYS = ("message", "msg", "log", "event", "text", "@message", "MESSAGE", "short_message", "body")
_LEVEL_KEYS = ("level", "lvl", "severity", "levelname", "loglevel", "log.level", "@level",
               "level_name", "severity_text", "severityText", "SeverityText", "@l", "PRIORITY")
_TIME_KEYS = ("timestamp", "time", "ts", "@timestamp", "datetime", "date", "asctime", "t",
              "eventTime", "@t", "__REALTIME_TIMESTAMP")

# Fields that say how a request or operation ended. They are appended to the
# message as key=value, so "request completed" with status 500 does not share
# a row with status 200. Each entry: the key shown, then where to look.
_SIGNAL_FIELDS = (
    ("status", ("status", "statusCode", "status_code", "http_status", "res.statusCode",
                "res.status", "response.status", "response.statusCode", "http.status_code",
                "http.response.status_code")),
    ("code", ("code", "err.code", "error.code", "errorCode", "error_code", "exit_code",
              "exitCode", "grpc.code", "grpc.status", "rpc.grpc.status_code")),
    ("error", ("err.type", "err.name", "error.type", "error.name", "error.kind",
               "exception.type", "error", "err", "exception", "exc_info")),
    ("signal", ("signal",)),
)
_MAX_FIELD_LENGTH = 80
_MAX_FIELD_WORDS = 8


def _lookup(obj, path):
    """Follow a dotted path; a literal key with dots in it wins over nesting."""
    if path in obj:
        return obj[path]
    current = obj
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _scalar(value):
    """A field value as short text, or None when it is not a scalar.

    A sentence is cut to its first words and a traceback to its last line, so
    that the cause of an error can sit in the template without filling it.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return str(int(value)) if value == int(value) else str(value)
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return None
        if "\n" in value:
            # A traceback: its last line names the exception.
            value = value.rsplit("\n", 1)[1].strip() or value.split("\n", 1)[0].strip()
        words = value.split()
        if len(words) > _MAX_FIELD_WORDS:
            words = words[:_MAX_FIELD_WORDS]
        value = " ".join(words)
        if len(value) > _MAX_FIELD_LENGTH:
            value = value[:_MAX_FIELD_LENGTH]
        return value or None
    return None


def _field_tokens(obj, fields):
    tokens = []
    used = set()
    for name, paths in _SIGNAL_FIELDS:
        for path in paths:
            text = _scalar(_lookup(obj, path))
            if text is not None:
                tokens.append("%s=%s" % (name, text))
                used.add(path)
                break
    for path in fields:
        if path in used:
            continue   # already shown under its built-in name
        text = _scalar(_lookup(obj, path))
        if text is not None:
            tokens.append("%s=%s" % (path, text))
    return tokens


def _timestamp(value):
    """A time field as text: a timestamp string as written, an epoch as ISO."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit() and len(text) <= 19:
            value = int(text)          # journald writes microseconds as a string
        else:
            return text if text and TIMESTAMP_RE.search(text) else None
    if isinstance(value, (int, float)):
        try:
            seconds = float(value)
            if seconds != seconds:
                return None
            if seconds > 1e17:      # nanoseconds
                seconds /= 1e9
            elif seconds > 1e14:    # microseconds
                seconds /= 1e6
            elif seconds > 1e11:    # milliseconds
                seconds /= 1e3
            elif seconds < 1e8:     # not an epoch time
                return None
            stamp = datetime.fromtimestamp(seconds, timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        return stamp.isoformat(timespec="seconds").replace("+00:00", "Z")
    return None


def _flatten(obj, skip):
    parts = []
    for key, value in obj.items():
        if key in skip:
            continue
        if isinstance(value, str):
            text = value if value and " " not in value else json.dumps(value)
        else:
            text = json.dumps(value, separators=(",", ":"))
        parts.append("%s=%s" % (key, text))
    return " ".join(parts)


def parse_json_line(line, fields=()):
    """Return ``(text, level, timestamp, has_message)`` for a JSON object line, else None.

    ``text`` is the message field when the object has one, followed by any
    status, error or exit-code field and the extra ``fields`` asked for, as
    ``key=value``. Without a message field, the whole object is rendered as
    ``key=value`` pairs so it can still be grouped.
    """
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None

    level = None
    level_key = None
    for key in _LEVEL_KEYS:
        value = _lookup(obj, key) if "." in key else obj.get(key)
        if value is not None:
            level = normalise_level(value)
            if level is not None:
                level_key = key
                break
    if level is None and "levelno" in obj:   # Python's logging scale
        level = python_level(obj["levelno"])
        if level is not None:
            level_key = "levelno"

    stamp = None
    time_key = None
    for key in _TIME_KEYS:
        if key in obj:
            stamp = _timestamp(obj[key])
            if stamp is not None:
                time_key = key
                break

    for key in _MESSAGE_KEYS:
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            extra = _field_tokens(obj, fields)
            if extra:
                value = "%s %s" % (value.rstrip(), " ".join(extra))
            return value, level, stamp, True

    text = _flatten(obj, (level_key, time_key))
    return (text or line), level, stamp, False
