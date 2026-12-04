"""Command line interface."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import sys
import zlib

from . import __version__
from .levels import parse_level_arg
from .miner import PatternMiner

_EXAMPLE_WIDTH = 240

_EPILOG = """\
examples:
  cat app.log | logboil                 rarest patterns first
  logboil --top --max-patterns 10 *.log the ten noisiest patterns
  logboil --level warn app.log.gz       warnings and errors only
  kubectl logs deploy/api | logboil --compact
                                        smallest output, for a coding agent

Each compact row ends in @N, the line number of the first match.
"""


def _threshold(text):
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a number" % text)
    if not 0.0 <= value <= 1.0:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return value


def _whole_number(text):
    try:
        return int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a whole number" % text)


def _non_negative(text):
    value = _whole_number(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _positive(text):
    value = _whole_number(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def _field_list(text):
    return tuple(part.strip() for part in text.split(",") if part.strip())


def _level(text):
    try:
        return parse_level_arg(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "unknown level %r (try debug, info, warn, error, fatal)" % text)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="logboil",
        description="Group log lines into templates with counts, rarest first. Lines "
                    "that differ only in IDs, timestamps and numbers collapse into one row.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("files", nargs="*", metavar="FILE",
                        help="log files to read, gzip included; stdin when omitted or '-'")
    parser.add_argument("--top", action="store_true",
                        help="most frequent patterns first (default: rarest first)")
    parser.add_argument("--threshold", type=_threshold, default=0.5, metavar="T",
                        help="share of a line's constant tokens that must match a "
                             "pattern for it to join, 0 to 1; higher means more, "
                             "stricter patterns (default: 0.5)")
    parser.add_argument("--variants", type=_positive, default=8, metavar="N",
                        help="how many different values a word must take before it is "
                             "treated as a variable and shown as <*>; below that, each "
                             "value keeps its own row, and so does a rare value "
                             "after that (default: 8)")
    parser.add_argument("--min-count", type=_non_negative, default=1, metavar="N",
                        help="hide patterns seen fewer than N times")
    parser.add_argument("--max-patterns", type=_non_negative, default=100, metavar="N",
                        help="show at most N patterns, 0 for all (default: 100)")
    parser.add_argument("--level", type=_level, metavar="LEVEL",
                        help="keep only lines at or above LEVEL; lines with no "
                             "detectable level are dropped unless --keep-unleveled")
    parser.add_argument("--keep-unleveled", action="store_true",
                        help="with --level, keep lines that show no level")
    parser.add_argument("--examples", type=_non_negative, default=1, metavar="N",
                        help="raw example lines to show per pattern (default: 1)")
    parser.add_argument("--fields", type=_field_list, default=(), metavar="A,B",
                        help="JSON logs: extra fields to add to each template, comma-"
                             "separated, dotted for nested ones (status, code and error "
                             "fields are added without asking)")
    parser.add_argument("--mask-quoted", action="store_true",
                        help='also replace "double-quoted strings" with <STR>')
    fmt = parser.add_mutually_exclusive_group()
    fmt.add_argument("--compact", action="store_true",
                     help="one pattern per line: count, level, template, @line")
    fmt.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--version", action="version", version="logboil " + __version__)
    return parser


def _decoded_lines(binary):
    """Lines of a binary stream. Gzip and UTF-16 are recognised by the first bytes.

    The stream is opened once and peeked at, never reopened, so pipes, FIFOs
    and `<(process substitution)` work like regular files. It is left open:
    closing it is the caller's business.
    """
    head = binary.peek(2)[:2]
    encoding = "utf-8-sig"
    unpacked = None
    if head == b"\x1f\x8b":
        binary = unpacked = gzip.GzipFile(fileobj=binary)
    elif head in (b"\xff\xfe", b"\xfe\xff"):
        encoding = "utf-16"
    text = io.TextIOWrapper(binary, encoding=encoding, errors="replace")
    try:
        for line in text:
            yield line
    finally:
        try:
            text.detach()
        except ValueError:
            pass
        if unpacked is not None:
            unpacked.close()


def _stdin_lines():
    stream = sys.stdin
    binary = getattr(stream, "buffer", None)
    if binary is not None and hasattr(binary, "peek"):
        for line in _decoded_lines(binary):
            yield line
        return
    for line in stream:   # a replaced stdin, as in tests
        yield line


def _file_lines(path):
    with open(path, "rb") as binary:
        for line in _decoded_lines(binary):
            yield line


def iter_sources(paths):
    """Yield ``(path, name, lines)`` per input; ``name`` is None for a single input."""
    if not paths:
        paths = ["-"]
    if paths.count("-") > 1:   # stdin can only be read once
        first = paths.index("-")
        paths = [path for i, path in enumerate(paths) if path != "-" or i == first]
    single = len(paths) == 1
    for path in paths:
        name = None if single else ("stdin" if path == "-" else path)
        yield path, name, (_stdin_lines() if path == "-" else _file_lines(path))


def build_report(miner, top=False, min_count=1, max_patterns=100):
    """Select and order what will be shown."""
    patterns = miner.patterns(top=top)
    eligible = [p for p in patterns if p.count >= min_count]
    shown = eligible[:max_patterns] if max_patterns else eligible
    return {
        "lines": miner.lines,
        "patterns": len(patterns),
        "order": "top" if top else "rarest",
        "shown": shown,
        "hidden_patterns": len(patterns) - len(shown),
        "hidden_lines": miner.lines - sum(p.count for p in shown),
        "catch_all_lines": sum(p.count for p in patterns if p.catch_all),
        "below_level": miner.below_level,
        "no_level": miner.no_level,
    }


def _clip(text, width=_EXAMPLE_WIDTH):
    text = text.strip()
    return text if len(text) <= width else text[: width - 1] + "…"


def _where(pattern, spell_out=False):
    """Where the first line of a pattern is: `line 12`, or `app.log:12`."""
    if pattern.line is None:
        return ""
    if pattern.source is not None:
        return "%s:%d" % (pattern.source, pattern.line)
    return ("line %d" if spell_out else "%d") % pattern.line


def _hidden_note(report):
    return "%s more %s (%s lines) not shown" % (
        format(report["hidden_patterns"], ","),
        "pattern" if report["hidden_patterns"] == 1 else "patterns",
        format(report["hidden_lines"], ","),
    )


def render_text(report):
    shown = report["shown"]
    out = ["logboil: %s lines -> %s %s (%s first)" % (
        format(report["lines"], ","),
        format(report["patterns"], ","),
        "pattern" if report["patterns"] == 1 else "patterns",
        "most frequent" if report["order"] == "top" else "rarest",
    )]
    if shown:
        out.append("")
        count_width = max(len(format(p.count, ",")) for p in shown)
        level_width = max(len(p.level or "") for p in shown)
        indent = " " * (count_width + 2 + (level_width + 2 if level_width else 0))
        for p in shown:
            row = format(p.count, ",").rjust(count_width) + "  "
            if level_width:
                row += (p.level or "").ljust(level_width) + "  "
            out.append(row + p.template)
            where = _where(p, spell_out=True)
            if p.first_seen is None:
                seen = ""
            elif p.last_seen != p.first_seen:
                seen = "seen %s .. %s" % (p.first_seen, p.last_seen)
            else:
                seen = "seen %s" % p.first_seen
            if seen and where:
                out.append("%s%s, first at %s" % (indent, seen, where))
            elif seen or where:
                out.append(indent + (seen or "first at " + where))
            if p.catch_all:
                out.append("%s(catch-all: lines too varied to group)" % indent)
            for example in p.examples:
                out.append("%se.g. %s" % (indent, _clip(example)))
    if report["hidden_patterns"]:
        out.append("")
        out.append("... " + _hidden_note(report))
    return "\n".join(out) + "\n"


def render_compact(report):
    out = []
    for p in report["shown"]:
        row = "%d %s %s" % (p.count, p.level, p.template) if p.level else "%d %s" % (
            p.count, p.template)
        where = _where(p)
        out.append("%s @%s" % (row, where) if where else row)
    if report["hidden_patterns"]:
        out.append("+" + _hidden_note(report))
    return "\n".join(out) + "\n" if out else ""


def render_json(report, ascii_only=False):
    document = {
        "lines": report["lines"],
        "patterns": report["patterns"],
        "order": report["order"],
        "hidden_patterns": report["hidden_patterns"],
        "hidden_lines": report["hidden_lines"],
        "catch_all_lines": report["catch_all_lines"],
        "skipped": {"below_level": report["below_level"], "no_level": report["no_level"]},
        "results": [p.to_dict() for p in report["shown"]],
    }
    return json.dumps(document, indent=2, ensure_ascii=ascii_only) + "\n"


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        # Never fail on a character the terminal's encoding cannot show.
        sys.stdout.reconfigure(errors="backslashreplace")

    if not args.files or "-" in args.files:
        if sys.stdin is None or sys.stdin.closed:
            sys.stderr.write("logboil: stdin is closed; name a file to read\n")
            return 2
        if not args.files and sys.stdin.isatty():
            parser.print_usage(sys.stderr)
            sys.stderr.write("logboil: no input; pipe a log in or name a file\n")
            return 2

    miner = PatternMiner(
        threshold=args.threshold,
        variants=args.variants,
        fields=args.fields,
        examples=0 if args.compact else args.examples,
        mask_quoted=args.mask_quoted,
        min_level=args.level,
        keep_unleveled=args.keep_unleveled,
    )
    status = 0
    reading = None
    try:
        for path, name, lines in iter_sources(args.files):
            reading = path
            miner.start_source(name)
            for line in lines:
                miner.add(line)
    except (OSError, EOFError, zlib.error) as error:
        if isinstance(error, OSError) and error.strerror:
            reason = error.strerror
        else:
            reason = "truncated or corrupt compressed data"
        sys.stderr.write("logboil: %s: %s\n" % (reading or "input", reason))
        status = 1
        if not miner.lines:
            return status
        sys.stderr.write("logboil: the result covers only what was read before the error\n")
    except KeyboardInterrupt:
        # Ctrl-C on a live stream (tail -f): report what was read so far.
        sys.stderr.write("\n")

    report = build_report(miner, top=args.top, min_count=args.min_count,
                          max_patterns=args.max_patterns)
    if args.json:
        # JSON must stay valid on a terminal that is not UTF-8.
        encoding = (getattr(sys.stdout, "encoding", None) or "").lower().replace("-", "")
        text = render_json(report, ascii_only=encoding not in ("utf8", "utf8sig"))
    elif args.compact:
        text = render_compact(report)
    else:
        text = render_text(report)

    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader went away (| head). Point stdout at devnull so the
        # interpreter does not complain again while shutting down.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return status
    except KeyboardInterrupt:
        return 130

    if report["catch_all_lines"] and not args.json:
        sys.stderr.write(
            "logboil: %s lines were too varied to group and are counted in "
            "catch-all rows (<*> ...)\n" % format(report["catch_all_lines"], ","))
    if miner.no_level and not args.json:
        sys.stderr.write(
            "logboil: skipped %s lines with no detectable level; "
            "--keep-unleveled includes them\n" % format(miner.no_level, ","))
    return status


if __name__ == "__main__":
    sys.exit(main())
