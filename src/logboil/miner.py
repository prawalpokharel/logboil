"""Group masked log lines into templates.

The grouping follows the Drain idea (He et al., 2017) with a shallow tree:
lines are bucketed by level, token count and first token, and inside a bucket
a line joins the most similar template if enough of its tokens agree. This is
an independent implementation, with one deliberate difference: a word that
differs between lines is not turned into a wildcard straight away. Each value
keeps its own row until the position has taken ``variants`` different values,
so ``Failed password`` and ``Accepted password`` stay apart while a user name
with hundreds of values becomes ``<*>``.
"""

from __future__ import annotations

import bisect
import re

from .jsonl import parse_json_line
from .levels import LEVEL_RANK, is_level_word, normalise_level, pop_level, strip_separators
from .masking import PIN, TIMESTAMP_RE, WILDCARD, mask_raw

_DIGIT = re.compile(r"\d")
_VARIABLE = re.compile(r"\d|<[A-Z*]+>")
# A token that is nothing but placeholders and punctuation, such as <UUID> or
# [<TS>]: it says a variable sits here and nothing about which message it is.
_PURE_VARIABLE = re.compile(r"(?:<[A-Z]+>|[^A-Za-z0-9<>])+\Z")

# A wildcard may keep the constant start of a token, cut at one of these.
_PREFIX_BREAKS = "-_/.:=@#,;|[("
# ...and trailing punctuation that both tokens share.
_SUFFIX_CHARS = frozenset(",;:.)]}\"'")

_TS_STRIP = "[]():,|-"
# key=<timestamp> is dropped from the front of a line only under these keys;
# start=10:15:02 is data, not the line's timestamp.
_TIME_NAMES = frozenset(("time", "ts", "t", "timestamp", "date", "datetime", "@timestamp", "at"))

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# RFC 3164 / 5424 priority at the start of a syslog line: <34> or <34>1
_SYSLOG_PRIORITY = re.compile(r"<(\d{1,3})>(?:\d )?")
# Text before the first timestamp that means the timestamp is part of the
# message ("backup scheduled for 2026-12-25") and not when the line was logged.
_WORDS_BEFORE = re.compile(r"[a-z]{3}")
_KEY_BEFORE = re.compile(r"(?i)\W*(?:time|ts|t|timestamp|date|datetime|@timestamp|at)=[\"']?\Z")

# Longer tokens are cut: a 400 kB base64 blob is a variable, not a template.
_MAX_TOKEN = 200
_KEPT_OF_LONG_TOKEN = 60
# Lines whose masked form is longer than this are not remembered in the
# shortcut cache, which keeps its memory bounded on logs of very long lines.
_MAX_CACHED_LINE = 512

# How far into a line a JSON object may start and still be read as JSON, as
# in `kubectl logs --timestamps` or `docker compose logs` output.
_JSON_PREFIX_LIMIT = 160

# Common and combined access-log format, as written by nginx and Apache:
#   host ident user [time] "METHOD path PROTOCOL" status bytes "referer" "agent"
# A fourth leading field is Apache's vhost_combined (host:port first). The
# bracket must hold a day/month/year time and a byte count must follow the
# status, so that an application line with a quoted request is left alone.
_ACCESS_LOG = re.compile(
    r'(?:\S+ ){3,4}\[(\d{2}/[A-Za-z]{3}/\d{4}:[^\]]+)\] '
    r'"([A-Z]{3,12}) (\S+)(?: HTTP/[\d.]+)?" (\d{3}) (?:\d+|-)(?: |$)')

# Words that mark a line as worth reading first. Used only to order rows that
# are otherwise tied, so that among a hundred one-off lines the alarming ones
# come before the routine ones.
_ALARM = re.compile(
    r"(?i)fail|error|denied|refus|kill|segfault|panic|fatal|time(?:d ?)?out|abort|corrupt"
    r"|crash|exception|traceback|unauthori[sz]|forbidden|invalid|unable|cannot|can't"
    r"|out of memory|\boom\b|reject|deadlock|exhaust|expired|violation|critical"
    r"|not in sudoers|unreachable|overflow|unexpected")

# A value of a wide word position still gets its own row when it accounts for
# no more than this share of the lines of its pattern.
_RARE_SHARE = 0.01
# ...unless more values than this are that rare, in which case none stands out.
_MAX_RARE = 5

# In a prefix that wraps a JSON line: a host, pod, container or service name,
# after masking (so api-7f9c-x2x9z arrives as api-<HEX>-x2x9z), and the marks
# a container runtime writes between the timestamp and the line.
_WRAPPER_NAME = re.compile(r"(?:[a-z0-9]+|<[A-Z]+>)(?:[._-](?:[a-z0-9]+|<[A-Z]+>))*\Z")
_RUNTIME_MARKS = frozenset(("stdout", "stderr", "F", "P"))

_BELOW_LEVEL = object()
_NO_LEVEL = object()


def _is_flexible(token):
    """True for a token that looks like a variable: it has a digit or a wildcard."""
    if WILDCARD in token:
        return True
    return PIN not in token and _DIGIT.search(token) is not None


def _generalise(template_token, token):
    """Merge two tokens that differ into one wildcard token.

    The shared start is kept when it ends at a separator, so ``user=alice``
    and ``user=bob`` become ``user=<*>`` and not a bare ``<*>``.
    """
    wild = WILDCARD in template_token
    if wild:
        head, _, tail = template_token.partition(WILDCARD)
    else:
        head = tail = template_token

    limit = min(len(head), len(token))
    n = 0
    while n < limit and head[n] == token[n]:
        n += 1
    prefix = head[:n]
    cut = max(prefix.rfind(ch) for ch in _PREFIX_BREAKS) + 1
    prefix = prefix[:cut]
    if prefix.count("<") != prefix.count(">"):  # never cut inside a placeholder
        prefix = prefix[: prefix.rfind("<")]

    if wild:
        limit = min(len(tail), len(token) - len(prefix))
    else:
        limit = min(len(tail), len(token)) - len(prefix)
    n = 0
    while n < limit and tail[-1 - n] == token[-1 - n] and tail[-1 - n] in _SUFFIX_CHARS:
        n += 1
    suffix = tail[len(tail) - n:] if n else ""

    return prefix + WILDCARD + suffix


def _differ_like_ids(a, b):
    """True when the parts in which two tokens differ both hold a digit.

    ``api-7f-x2x9z`` and ``api-7f-ab3de`` differ like IDs and are a variable
    at once. ``/api/v3/search`` and ``/api/v3/orders`` differ in a word.
    """
    head, _, tail = _generalise(a, b).partition(WILDCARD)
    end_a = len(a) - len(tail)
    end_b = len(b) - len(tail)
    return (_DIGIT.search(a, len(head), end_a) is not None
            and _DIGIT.search(b, len(head), end_b) is not None)


def _same_but_for_hex(a, b):
    """True when two tokens differ only in <HEX> against <NUM>."""
    return a.replace("<HEX>", "<NUM>") == b.replace("<HEX>", "<NUM>")


class Pattern:
    """One row of the result: a template and what was seen of it."""

    __slots__ = ("tokens", "level", "count", "first_seen", "last_seen", "examples",
                 "source", "line", "order", "last_hit", "catch_all", "family")

    def __init__(self, tokens, level, order):
        self.tokens = tokens
        self.level = level
        self.count = 0
        #: timestamp of the first and last matching line, as written in the log
        self.first_seen = None
        self.last_seen = None
        self.examples = []
        #: where the first matching line is: input name (or None) and line number
        self.source = None
        self.line = None
        self.order = order
        self.last_hit = 0
        #: True for the row that collects lines too varied to group
        self.catch_all = False
        #: lines in all the rows that share this row's message shape
        self.family = 0

    @property
    def template(self):
        return " ".join(self.tokens).replace(PIN, "")

    def to_dict(self):
        return {
            "count": self.count,
            "level": self.level,
            "template": self.template,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "source": self.source,
            "line": self.line,
            "examples": list(self.examples),
            "catch_all": self.catch_all,
        }

    def __repr__(self):
        return "Pattern(count=%d, level=%r, template=%r)" % (self.count, self.level, self.template)


class _Row:
    """Counters for the lines of a cluster that share the same slot words."""

    __slots__ = ("cluster", "words", "count", "first_seen", "last_seen", "examples",
                 "source", "line", "order", "first_hit", "last_hit", "into", "dead", "proven")

    def __init__(self, cluster, words, order):
        self.cluster = cluster
        self.words = words
        self.count = 0
        self.first_seen = None
        self.last_seen = None
        self.examples = []
        self.source = None
        self.line = None
        self.order = order
        self.first_hit = 0
        self.last_hit = 0
        self.into = None    # set when this row was merged into another
        self.dead = False   # set when its cluster was swept into the catch-all
        self.proven = False  # set when a swept line came back: never sweep again


class _Cluster:
    """A template under construction.

    ``slots`` maps a token position to the set of words seen there, for the
    positions where a word differs between lines but has taken only a few
    values so far. Lines are counted per combination of those words (a row),
    which is what lets each value be reported on its own.
    """

    __slots__ = ("tokens", "flex", "level", "slots", "closed", "rows", "catch_all")

    def __init__(self, tokens, flex, level):
        self.tokens = tokens
        self.flex = flex
        self.level = level
        self.slots = {}
        self.closed = []    # sorted positions of the slots
        self.rows = {}      # tuple of slot words -> _Row
        self.catch_all = False


class PatternMiner:
    """Feed it lines, ask it for patterns.

    >>> miner = PatternMiner()
    >>> for line in ["user 1 logged in", "user 2 logged in", "disk full"]:
    ...     miner.add(line)
    >>> [(p.count, p.template) for p in miner.patterns()]
    [(1, 'disk full'), (2, 'user <NUM> logged in')]

    ``variants`` is how many different values a word position must take before
    it is treated as a variable and shown as ``<*>``. Below that, each value
    gets its own row.
    """

    def __init__(self, threshold=0.5, variants=8, examples=1, mask_quoted=False,
                 min_level=None, keep_unleveled=False, fields=(), max_children=100,
                 max_bucket=512, max_rows=None, max_display=None, cache_size=50000):
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be between 0 and 1")
        if variants < 1:
            raise ValueError("variants must be 1 or more")
        if min_level is not None and min_level not in LEVEL_RANK:
            raise ValueError("unknown level %r" % (min_level,))
        self.threshold = threshold
        self.variants = variants
        self.examples = max(0, examples)
        self.mask_quoted = mask_quoted
        self.min_rank = LEVEL_RANK[min_level] if min_level else None
        self.keep_unleveled = keep_unleveled
        self.fields = tuple(fields)
        self.max_children = max_children
        self.max_bucket = max_bucket
        # How many value combinations one message is tracked with, and how
        # many of them are printed as rows of their own. Both follow
        # ``variants`` so that a high setting really keeps values apart.
        self.max_rows = max_rows if max_rows is not None else max(64, variants * 4)
        self.max_display = max_display if max_display is not None else max(12, variants)
        # While reading, a word position is tracked value by value for longer
        # than it is shown that way, so that a rare value can still be split
        # off at the end. Past this many values it is a variable for good.
        self._tracked = variants * 4 if variants > 2 else 0
        self.cache_size = cache_size

        #: lines grouped into a pattern
        self.lines = 0
        #: blank lines ignored
        self.blank = 0
        #: lines dropped because their level is below ``min_level``
        self.below_level = 0
        #: lines dropped because ``min_level`` is set and they show no level
        self.no_level = 0

        self._source = None
        self._line = 0
        self._order = 0
        self._nodes = {}       # (level, token count) -> {first token -> [_Cluster]}
        self._cache = {}       # masked line -> _Row or a drop marker
        self._catch_alls = {}  # (level, token count, branch) -> _Row
        self._clusters = {}    # _Cluster -> None, in creation order

    # -- input ------------------------------------------------------------

    def start_source(self, name):
        """Name the input that following lines come from and restart line numbers."""
        self._source = name
        self._line = 0

    def feed(self, lines):
        """Add every line of an iterable; returns self."""
        add = self.add
        for line in lines:
            add(line)
        return self

    def add(self, raw):
        """Add one log line."""
        self._line += 1
        line = raw.rstrip("\r\n")
        if self._line == 1 and line[:1] == "\ufeff":
            line = line[1:]
        if "\x1b" in line:
            line = _ANSI.sub("", line)
        if PIN in line:
            line = line.replace(PIN, "")
        if not line or line.isspace():
            self.blank += 1
            return

        text = line
        level = None
        stamp = None
        hint = ""
        masked = None
        structured = False
        first = line[0]
        if first == "{":
            parsed = parse_json_line(line, self.fields)
            if parsed is not None:
                text, level, stamp, _ = parsed
                structured = True
        else:
            if first == "<":
                priority = _SYSLOG_PRIORITY.match(line)
                if priority is not None:
                    level = normalise_level(int(priority.group(1)) % 8)
                    text = line[priority.end():]
            brace = text.find("{", 1, _JSON_PREFIX_LIMIT)
            wrapper = 0
            if brace > 0 and text[brace - 1] in " \t" and text.rstrip().endswith("}"):
                wrapper = self._wrapper_kind(text[:brace])
            if wrapper:
                parsed = parse_json_line(text[brace:], self.fields)
                if parsed is not None and (parsed[3] or wrapper == 2):
                    prefix = text[:brace]
                    text, json_level, stamp, _ = parsed
                    level = json_level or level
                    structured = True
                    if stamp is None:
                        found = TIMESTAMP_RE.search(prefix)
                        if found is not None:
                            stamp = found.group()
        if not structured:
            access = _ACCESS_LOG.match(text) if '] "' in text else None
            if access is not None:
                # Group requests by method, path and status. The client, the
                # byte count, the referer and the user agent would otherwise
                # split one endpoint into hundreds of rows.
                stamp, method, path, status = access.groups()
                path = path.partition("?")[0]
                hint = path[: path.find("/", 1)] if path.find("/", 1) > 0 else path
                masked = "%s %s %s%s" % (method, mask_raw(path), PIN, status)
            else:
                found = TIMESTAMP_RE.search(text, 0, 96)
                if found is not None:
                    before = text[: found.start()]
                    if _WORDS_BEFORE.search(before) is None or _KEY_BEFORE.match(before):
                        stamp = found.group()

        if masked is None:
            masked = mask_raw(text, self.mask_quoted)
        key = masked if level is None else (level, masked)
        row = self._cache.get(key)
        if row is None:
            row = self._place(masked, level, hint)
            if len(masked) <= _MAX_CACHED_LINE:
                if len(self._cache) >= self.cache_size:
                    self._cache.clear()
                self._cache[key] = row

        if row is _BELOW_LEVEL:
            self.below_level += 1
            return
        if row is _NO_LEVEL:
            self.no_level += 1
            return

        if row.into is not None:
            if row.dead:
                # Its one-off cluster was swept away; this line repeats after
                # all, so it earns a pattern of its own, and keeps it.
                row = self._place(masked, level, hint)
                row.proven = True
            else:
                while row.into is not None:
                    row = row.into
            self._cache[key] = row

        self.lines += 1
        row.count += 1
        row.last_hit = self.lines
        if row.line is None:
            row.first_hit = self.lines
            row.source = self._source
            row.line = self._line
        if stamp is not None:
            if row.first_seen is None:
                row.first_seen = stamp
            row.last_seen = stamp
        if len(row.examples) < self.examples:
            row.examples.append(line)

    @staticmethod
    def _wrapper_kind(prefix):
        """Say whether the text before a JSON object is a wrapper, not a message.

        `kubectl logs --timestamps`, stern, docker compose and container
        runtimes put a timestamp, a pod name or a `name |` in front of each
        line. A line such as `ERROR payment failed {"order": 5}` is different:
        there the text is the message and the object is its context.

        Only these tokens may appear in a wrapper: a timestamp, a `|`, the
        runtime's `stdout`/`stderr` and `F`/`P` marks, and one name written
        like a host or a pod (lower case, digits, `.`, `_`, `-`), or two when
        one of them carries a digit as a pod name does.
        Anything else, such as `failed:`, `[worker]`, `POST` or `retry=3`,
        makes the prefix message text.

        Returns 2 when the wrapper is certain (timestamps, runtime marks, or
        a `name |`), 1 when it rests on a bare name, which is trusted only if
        the object has a message field, and 0 for message text.
        """
        tokens = mask_raw(prefix).split()
        if not tokens or len(tokens) > 5:
            return 0
        names = 0
        named_with_digit = False
        marked = False
        piped = False
        for tok in tokens:
            if tok == "<TS>" or tok in _RUNTIME_MARKS:
                marked = True
            elif tok == "|":
                piped = True
            elif _WRAPPER_NAME.match(tok) and not is_level_word(tok):
                names += 1
                if "<" in tok or _DIGIT.search(tok) is not None:
                    named_with_digit = True
            else:
                return 0
        if names > 2 or (names and not (marked or piped or named_with_digit)):
            return 0
        if names == 2 and not named_with_digit:
            return 0   # two plain words are a message, not a pod and its container
        if piped and names == 1:
            return 2
        return 1 if names else 2

    # -- clustering -------------------------------------------------------

    def _place(self, masked, level, hint=""):
        """Find or create the row for a masked line seen for the first time.

        ``hint`` narrows the bucket beyond the first token; access-log lines
        pass the first path segment, so /api and /static never share a row.
        """
        tokens = masked.split()
        if not tokens:
            tokens = [masked]
        if "][" in tokens[0]:
            # Elasticsearch glues its header fields: [time][ERROR][logger]
            tokens[0:1] = tokens[0].replace("][", "] [").split()
        after_timestamp = self._strip_leading_timestamps(tokens)
        if level is None:
            # zap's console format writes the level in lower case between tabs.
            tabbed = after_timestamp and ("\t%s\t" % tokens[0]) in masked
            level = pop_level(tokens, after_timestamp, tabbed)
        strip_separators(tokens)
        if not tokens:  # the line was nothing but its level
            tokens = masked.split()
        for i, tok in enumerate(tokens):
            if len(tok) > _MAX_TOKEN:
                kept = tok[:_KEPT_OF_LONG_TOKEN]
                if kept.count("<") != kept.count(">"):
                    kept = kept[: kept.rfind("<")]
                tokens[i] = kept + WILDCARD

        if self.min_rank is not None:
            if level is None:
                if not self.keep_unleveled:
                    return _NO_LEVEL
            elif LEVEL_RANK[level] < self.min_rank:
                return _BELOW_LEVEL

        n = len(tokens)
        node = self._nodes.get((level, n))
        if node is None:
            node = self._nodes[(level, n)] = {}
        branch = self._branch(tokens[0])
        if hint:
            branch = "%s %s" % (branch, hint if _DIGIT.search(hint) is None else WILDCARD)
        bucket = node.get(branch)
        if bucket is None:
            if branch != WILDCARD and len(node) >= self.max_children:
                branch = WILDCARD
                bucket = node.get(branch)
            if bucket is None:
                bucket = node[branch] = []

        flex = [_is_flexible(tok) for tok in tokens]
        pure = [_PURE_VARIABLE.match(tok) is not None for tok in tokens]
        best = None
        best_score = -1.0
        best_agree = -1
        allowed = n * (1.0 - self.threshold) + 1e-9
        for candidate in bucket:
            result = self._agreement(candidate, tokens, flex, pure, allowed)
            if result is None:
                continue
            agree, disagree = result
            score = agree / (agree + disagree) if disagree else 1.0
            if score > best_score or (score == best_score and agree > best_agree):
                best, best_score, best_agree = candidate, score, agree
                if not disagree:
                    break

        if best is not None and best_score >= self.threshold - 1e-9:
            return self._absorb(best, tokens, flex)

        if len(bucket) >= self.max_bucket:
            self._sweep(level, n, branch, bucket)
            if len(bucket) >= self.max_bucket * 4:
                return self._catch_all(level, n, branch, tokens)

        cluster = _Cluster(tokens, flex, level)
        bucket.append(cluster)
        self._clusters[cluster] = None
        return self._new_row(cluster, ())

    def _new_row(self, cluster, words):
        row = _Row(cluster, words, self._order)
        self._order += 1
        cluster.rows[words] = row
        return row

    def _sweep(self, level, n, branch, bucket):
        """Make room in a full bucket by moving its one-off patterns to a catch-all.

        Free text (search terms, chat messages) never repeats, so without a
        ceiling every such line would become its own pattern and each new line
        would be compared against all of them. Patterns that repeated stay.
        """
        kept = []
        for cluster in bucket:
            if len(cluster.rows) == 1:
                (row,) = cluster.rows.values()
                if row.count <= 1 and not row.proven:
                    self._merge_rows(self._catch_all(level, n, branch, cluster.tokens), row)
                    row.dead = True
                    row.cluster = None
                    cluster.rows = {}
                    del self._clusters[cluster]
                    continue
            kept.append(cluster)
        bucket[:] = kept

    def _catch_all(self, level, n, branch, tokens):
        """The row that counts lines too varied to group.

        A status or exit code in the line is kept, so there is one catch-all
        per code and a 500 among unrepeatable lines is still visible as one.
        """
        pinned = tuple([(i, tok) for i, tok in enumerate(tokens) if PIN in tok])
        key = (level, n, branch, pinned)
        row = self._catch_alls.get(key)
        if row is None:
            head = branch.partition(" ")[0]
            if head.endswith("="):
                head += WILDCARD
            template = [head] + [WILDCARD] * (n - 1)
            for i, tok in pinned:
                template[i] = tok
            cluster = _Cluster(template, [PIN not in tok for tok in template], level)
            cluster.catch_all = True
            self._clusters[cluster] = None
            row = self._catch_alls[key] = self._new_row(cluster, ())
        return row

    @staticmethod
    def _branch(first):
        """The bucket a line goes to, from its first token.

        A constant word is its own bucket, ``key=value`` goes by its key, and
        anything that looks like a variable shares the wildcard bucket.
        """
        if PIN in first:
            return first
        key, equals, _ = first.partition("=")
        if equals and key and _VARIABLE.search(key) is None:
            return key + "="
        if _VARIABLE.search(first) is None:
            return first
        return WILDCARD

    @staticmethod
    def _strip_leading_timestamps(tokens):
        """Drop the timestamp tokens a line starts with; True if any was dropped."""
        dropped = False
        for _ in range(3):
            if len(tokens) < 2:
                break
            tok = tokens[0]
            if tok.strip(_TS_STRIP) == "<TS>":
                del tokens[0]
            elif "=" in tok:
                name, _, value = tok.partition("=")
                if name.lower() in _TIME_NAMES and value.strip("\"',") == "<TS>":
                    del tokens[0]
                else:
                    break
            else:
                break
            dropped = True
        return dropped

    @staticmethod
    def _agreement(cluster, tokens, flex, pure, allowed):
        """Compare a line with a template, position by position.

        Returns ``(agree, disagree)``: how many positions back the match with
        a shared constant, and how many speak against it. Positions where both
        sides hold a variable count for neither, so two messages do not look
        alike just because both carry a UUID. Returns None when a pinned token
        (a status or exit code) differs: such lines never share a template.
        Also returns None as soon as more than ``allowed`` positions disagree,
        since the line can no longer reach the threshold.
        """
        agree = 0
        disagree = 0
        template = cluster.tokens
        template_flex = cluster.flex
        slots = cluster.slots
        for i, b in enumerate(tokens):
            a = template[i]
            if a == b:
                if not pure[i]:
                    agree += 1
                continue
            if PIN in a or PIN in b:
                return None
            if "<" in a and _same_but_for_hex(a, b):
                # An ID made only of digits was masked as <NUM>, its peers as <HEX>.
                if not pure[i]:
                    agree += 1
                continue
            if template_flex[i]:
                if flex[i]:
                    continue
                values = slots.get(i)
                if values is not None:
                    if b in values:
                        agree += 1
                        continue
                elif a == WILDCARD:
                    # An established variable: one more word says nothing.
                    continue
                if a != WILDCARD:
                    head, _, tail = a.partition(WILDCARD)
                    if (len(b) >= len(head) + len(tail) and b.startswith(head)
                            and b.endswith(tail)):
                        agree += 1
                        continue
            elif ("=" in a and "=" in b and a[0] != "="
                    and a.partition("=")[0] == b.partition("=")[0]):
                agree += 1
                continue
            disagree += 1
            if disagree > allowed:
                return None
        return agree, disagree

    def _absorb(self, cluster, tokens, flex):
        """Fit a line into a cluster and return the row that counts it."""
        template = cluster.tokens
        slots = cluster.slots
        tracked = self._tracked
        for i, token in enumerate(tokens):
            current = template[i]
            if current == token:
                continue
            if "<" in current and _same_but_for_hex(current, token):
                if "<HEX>" in token:
                    template[i] = token
                continue
            values = slots.get(i)
            if values is not None:
                # A word slot: keep the value apart until there are too many.
                if WILDCARD in token:
                    self._open(cluster, i)
                elif token not in values:
                    values.add(token)
                    if len(values) >= tracked:
                        self._open(cluster, i)
            elif (tracked and WILDCARD not in current and WILDCARD not in token
                    and not _differ_like_ids(current, token)):
                # Two words differ here for the first time. Whether the
                # position is a variable is decided by how many values it
                # takes, so a name with a digit in it (csv_v2, s3, oauth2)
                # does not turn its neighbours into a wildcard.
                self._close(cluster, i, current, token)
            template[i] = _generalise(current, token)
            cluster.flex[i] = True

        words = tuple([tokens[i] for i in cluster.closed])
        row = cluster.rows.get(words)
        while row is None and len(cluster.rows) >= self.max_rows and cluster.closed:
            # Too many combinations: give up on the slot with the most values.
            self._open(cluster, max(cluster.closed, key=lambda i: len(slots[i])))
            words = tuple([tokens[i] for i in cluster.closed])
            row = cluster.rows.get(words)
        if row is None:
            row = self._new_row(cluster, words)
        return row

    @staticmethod
    def _close(cluster, position, first_word, second_word):
        """Start a word slot at ``position``; existing rows all held ``first_word``."""
        cluster.slots[position] = {first_word, second_word}
        bisect.insort(cluster.closed, position)
        index = cluster.closed.index(position)
        rows = {}
        for words, row in cluster.rows.items():
            row.words = words[:index] + (first_word,) + words[index:]
            rows[row.words] = row
        cluster.rows = rows

    def _open(self, cluster, position):
        """Turn a word slot into a plain wildcard and merge the rows it kept apart."""
        index = cluster.closed.index(position)
        del cluster.closed[index]
        del cluster.slots[position]
        rows = {}
        for row in sorted(cluster.rows.values(), key=lambda r: r.order):
            words = row.words[:index] + row.words[index + 1:]
            keeper = rows.get(words)
            if keeper is None:
                row.words = words
                rows[words] = row
            else:
                self._merge_rows(keeper, row)
        cluster.rows = rows

    def _merge_rows(self, keeper, row):
        """Add the counts of ``row`` to ``keeper`` and forward ``row`` to it."""
        if row.count:
            if not keeper.count or row.first_hit < keeper.first_hit:
                keeper.first_hit = row.first_hit
                keeper.source, keeper.line = row.source, row.line
                if row.first_seen is not None:
                    keeper.first_seen = row.first_seen
                keeper.examples = (row.examples + keeper.examples)[: self.examples]
            else:
                if keeper.first_seen is None:
                    keeper.first_seen = row.first_seen
                room = self.examples - len(keeper.examples)
                if room > 0:
                    keeper.examples.extend(row.examples[:room])
            if row.last_seen is not None and (keeper.last_seen is None
                                              or row.last_hit > keeper.last_hit):
                keeper.last_seen = row.last_seen
            if row.last_hit > keeper.last_hit:
                keeper.last_hit = row.last_hit
            keeper.count += row.count
        row.into = keeper

    # -- output -----------------------------------------------------------

    def patterns(self, top=False):
        """All patterns, rarest first (or most frequent first with ``top``).

        Ties go to the more severe level, then to rows whose text holds an
        alarming word (failed, denied, timeout), then to the rare variant of a
        frequent message over a message seen only once, then to the pattern
        seen first.
        """
        found = []
        for cluster in self._clusters:
            family = sum(row.count for row in cluster.rows.values())
            for key, rows in self._display_groups(cluster).items():
                pattern = self._to_pattern(cluster, key, rows)
                pattern.family = family
                found.append(pattern)
        found = self._merge_first_tokens(found)
        severity = {id(p): self._severity(p) for p in found}
        if top:
            found.sort(key=lambda p: (-p.count, -severity[id(p)], p.order))
        else:
            found.sort(key=lambda p: (p.count, -severity[id(p)], -p.family, p.order))
        return found

    @staticmethod
    def _severity(pattern):
        rank = LEVEL_RANK.get(pattern.level, 0) * 2
        if _ALARM.search(pattern.template) is not None:
            # Without a level, an alarming line ranks between WARN and ERROR.
            rank = rank + 1 if pattern.level else LEVEL_RANK["WARN"] * 2 + 1
        return rank

    def _display_groups(self, cluster):
        """Decide which rows of a cluster are shown apart and which together.

        Returns ``{key: rows}``; ``key`` holds one entry per word slot, the
        word itself or None where the slot is shown as a wildcard. A slot is
        collapsed when it has taken ``variants`` values, and the widest
        remaining ones are collapsed while the cluster would still print more
        than ``max_display`` rows. A value that is rare within its pattern
        keeps its own row either way.
        """
        groups = {}
        for row in cluster.rows.values():
            if row.count:
                groups[row.words] = [row]
        if not cluster.closed:
            return groups
        sizes = [len(cluster.slots[position]) for position in cluster.closed]
        for index in sorted(range(len(sizes)), key=lambda i: -sizes[i]):
            if sizes[index] >= self.variants or len(groups) > self.max_display:
                groups = self._collapse(groups, index)
        return groups

    @staticmethod
    def _collapse(groups, index):
        """Merge groups that differ only at slot ``index``, sparing rare values."""
        families = {}
        for key, rows in groups.items():
            base = key[:index] + (None,) + key[index + 1:]
            families.setdefault(base, []).append((key, rows, sum(r.count for r in rows)))
        result = {}
        for base, members in families.items():
            if len(members) == 1:
                result[members[0][0]] = members[0][1]
                continue
            total = sum(count for _, _, count in members)
            common = []
            rare = []
            for key, rows, count in members:
                if key[index] is not None and count <= total * _RARE_SHARE:
                    rare.append((key, rows))
                else:
                    common.append((key, rows))
            merged = []
            if len(common) == 1:
                result[common[0][0]] = common[0][1]
            else:
                merged = common
            if len(rare) > _MAX_RARE:
                merged = merged + rare     # too many to single any of them out
            else:
                for key, rows in rare:
                    result[key] = rows
            if len(merged) == 1:
                result[merged[0][0]] = merged[0][1]
            elif merged:
                pool = result.setdefault(base, [])
                for _, rows in merged:
                    pool.extend(rows)
        return result

    def _to_pattern(self, cluster, key, rows):
        tokens = list(cluster.tokens)
        for index, position in enumerate(cluster.closed):
            if key[index] is not None:
                tokens[position] = key[index]
        rows = sorted(rows, key=lambda r: r.first_hit)
        first = rows[0]
        pattern = Pattern(tokens, cluster.level, min(r.order for r in rows))
        pattern.count = sum(r.count for r in rows)
        pattern.source, pattern.line = first.source, first.line
        pattern.last_hit = max(r.last_hit for r in rows)
        stamped = [r for r in rows if r.first_seen is not None]
        if stamped:
            pattern.first_seen = stamped[0].first_seen
            pattern.last_seen = max(stamped, key=lambda r: r.last_hit).last_seen
        # One example from each row before a second from any, earliest first.
        for depth in range(self.examples):
            for row in rows:
                if depth < len(row.examples) and len(pattern.examples) < self.examples:
                    pattern.examples.append(row.examples[depth])
        pattern.catch_all = cluster.catch_all
        return pattern

    def _merge_first_tokens(self, patterns):
        """Merge templates that differ only in their first token.

        The first token routes a line to its bucket, so ``alice logged in``
        and ``bob logged in`` never meet while streaming. When ``variants``
        templates share everything but that token, it is a variable.
        """
        needed = max(2, self.variants)
        groups = {}
        for pattern in patterns:
            if len(pattern.tokens) < 2:
                continue
            key = (pattern.level, len(pattern.tokens), tuple(pattern.tokens[1:]))
            groups.setdefault(key, []).append(pattern)

        merged_away = set()
        merged = []
        for members in groups.values():
            if len(members) < needed:
                continue
            if any(PIN in member.tokens[0] for member in members):
                continue
            members.sort(key=lambda m: m.order)
            first = members[0].tokens[0]
            for member in members[1:]:
                if member.tokens[0] != first:
                    first = _generalise(first, member.tokens[0])
            combined = Pattern([first] + list(members[0].tokens[1:]), members[0].level,
                               members[0].order)
            combined.count = sum(member.count for member in members)
            combined.family = sum(member.family for member in members)
            combined.catch_all = any(member.catch_all for member in members)
            combined.last_hit = max(member.last_hit for member in members)
            combined.source, combined.line = members[0].source, members[0].line
            stamped = [m for m in members if m.first_seen is not None]
            if stamped:
                combined.first_seen = stamped[0].first_seen
                combined.last_seen = max(stamped, key=lambda m: m.last_hit).last_seen
            for member in members:
                room = self.examples - len(combined.examples)
                if room <= 0:
                    break
                combined.examples.extend(member.examples[:room])
            merged.append(combined)
            merged_away.update(id(member) for member in members)

        return [p for p in patterns if id(p) not in merged_away] + merged
