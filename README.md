# logboil

[![CI](https://github.com/prawalpokharel/logboil/actions/workflows/ci.yml/badge.svg)](https://github.com/prawalpokharel/logboil/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://github.com/prawalpokharel/logboil/blob/main/pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/prawalpokharel/logboil/blob/main/LICENSE)

Group log lines into templates with counts, rarest first.

Lines that differ only in IDs, timestamps and numbers collapse into one row. A log of thousands of lines becomes a list of its distinct message shapes, with the unusual ones at the top.

```bash
logboil examples/sample.log
```

Output for the 64-line `examples/sample.log` in this repository (middle rows omitted):

```text
logboil: 64 lines -> 11 patterns (rarest first)

 1  ERROR  [payments] provider timeout after <NUM>ms for order <NUM> (attempt <NUM>)
           seen 2026-12-01T09:00:36.169Z, first at line 45
           e.g. 2026-12-01T09:00:36.169Z ERROR [payments] provider timeout after 30000ms for order 88104 (attempt 3)
 1  INFO   [payments] payment <NUM> declined
           seen 2026-12-01T09:00:37.896Z, first at line 47
           e.g. 2026-12-01T09:00:37.896Z INFO  [payments] payment 5199 declined
 1  INFO   [http] POST /api/payments 502 <NUM>ms request_id=<HEX>
           seen 2026-12-01T09:00:37.496Z, first at line 46
           e.g. 2026-12-01T09:00:37.496Z INFO  [http] POST /api/payments 502 30004ms request_id=b8e4a6c1
...
24  INFO   [http] GET /api/users/<NUM> 200 <NUM>ms request_id=<HEX>
           seen 2026-12-01T09:00:01.270Z .. 2026-12-01T09:00:47.277Z, first at line 3
           e.g. 2026-12-01T09:00:01.270Z INFO  [http] GET /api/users/2296 200 14ms request_id=ad3c2d6d
```

logboil is one command. It uses only the Python standard library, needs no configuration, and does not call a model or a network service.

## Install

logboil is not on PyPI yet. Install it from GitHub:

```bash
pip install git+https://github.com/prawalpokharel/logboil.git
```

Or keep it out of your project environment with pipx:

```bash
pipx install git+https://github.com/prawalpokharel/logboil.git
```

Or run it once without installing, using uv:

```bash
uvx --from git+https://github.com/prawalpokharel/logboil.git logboil app.log
```

From a checkout of this repository:

```bash
pip install .
```

Python 3.9 or newer. No other dependencies.

## Usage

Read from a pipe:

```bash
kubectl logs deploy/api | logboil
```

Read files. Gzip is recognised by content, whatever the file is called:

```bash
logboil app.log worker.log.gz
```

Show the ten noisiest patterns instead of the rarest:

```bash
logboil --top --max-patterns 10 app.log
```

Keep warnings and errors only:

```bash
logboil --level warn app.log
```

Get JSON for a script:

```bash
logboil --json app.log
```

logboil prints its result when the input ends. On a live stream such as `tail -f`, press Ctrl-C to get the result for what was read so far.

## Reading the output

Each row is a pattern: how many lines matched, the log level, and the template. Under it are the timestamps of the first and last matching lines (taken from the start of each line), the line number of the first match, and that line as an example.

A template is the line with its variable parts replaced by placeholders:

| Placeholder | Stands for |
| --- | --- |
| `<NUM>` | a number; units stay, so `31ms` becomes `<NUM>ms` |
| `<TS>` | a timestamp inside the message; the leading one is removed and shown as "seen" |
| `<UUID>` `<HEX>` | UUIDs, hashes and hex IDs |
| `<IP>` `<MAC>` `<EMAIL>` | addresses |
| `<STR>` | a quoted string, only with `--mask-quoted` |
| `<*>` | a word that took many different values, such as a user name |

Placeholders are assigned by shape, not meaning. A key type such as `ED25519` looks like a hex ID and shows as `<HEX>`, and a version such as `1.2.3.4` looks like an address and shows as `<IP>`.

Three rules keep important differences visible:

- **A word stays a word until it has varied a lot.** Where lines differ in one word, each value keeps its own row, so `Failed password for root` and `Accepted password for root` stay separate. Once a position has taken 8 different values it is shown as `<*>`. Even then, a value that accounts for 1% or less of its message keeps its own row, so one `state chargeback_fraud` among thousands of ordinary states is still listed. So does a value that is the only common one, as in `state ok` beside a handful of one-offs. Change the 8 with `--variants`.
- **A status or exit code is kept as written when logboil can tell that it is one**: after a request (`GET /x 500`, `"GET /x HTTP/1.1" 500`), after a key (`status=503`, `"status": 500`, `code: 137`, `exit code 1`, `signal 9`), and in the status fields of JSON logs. Lines with different recognised codes never share a row. A bare number anywhere else, as in `returned 503`, is masked like any other.
- **Rows are ordered rarest first.** Among rows with the same count, the more severe level comes first. A row with no level that contains a word such as `failed`, `denied` or `timeout` is placed just above WARN, and such a word also lifts a row above others of its own level. After that, the rare variant of a frequent message comes ahead of a message seen only once.

Three things work the other way, and are worth knowing:

- Words that differ like IDs, with a digit in the part that differs (`eth0` and `eth1`, `pod-x2x9z` and `pod-ab3de`), are treated as a variable at once.
- One message is printed as at most 12 rows of common values; with more combinations than that, the word with the most values is shown as `<*>`. Up to 5 rare values per word are listed on top of that. With more than 5, none is singled out.
- With 32 or more values, a position is a variable for good and rare values are no longer split off.

## For coding agents

An agent that reads a raw log spends tokens on every repeated line. `--compact` prints one pattern per line: count, level, template, and `@N`, the line number of the first match.

```bash
logboil --compact examples/sample.log
```

```text
1 ERROR [payments] provider timeout after <NUM>ms for order <NUM> (attempt <NUM>) @45
1 INFO [payments] payment <NUM> declined @47
1 INFO [http] POST /api/payments 502 <NUM>ms request_id=<HEX> @46
2 DEBUG [cache] miss key=session:<UUID> @4
3 WARN [db] slow query took <NUM>ms: SELECT * FROM orders WHERE customer_id = <NUM> @10
5 INFO [payments] payment <NUM> authorized @19
6 INFO [orders] created order <NUM> for customer <NUM> total=<NUM> @1
6 INFO [http] POST /api/orders 201 <NUM>ms request_id=<HEX> @5
6 DEBUG [cache] hit key=session:<UUID> ttl=<NUM>s @2
9 INFO [auth] user <*> logged in from <IP> @6
24 INFO [http] GET /api/users/<NUM> 200 <NUM>ms request_id=<HEX> @3
```

The sample shrinks from 5.5 kB to 0.7 kB. Repetitive logs shrink far more: the generated 100,000-line log in `tests/test_perf.py` goes from 9.0 MB to 20 lines (1.3 kB). That log is synthetic and has only 20 message shapes, so the ratio is a best case and not a prediction for your logs.

A line you can add to an agent's instructions:

```text
Run `logboil --compact FILE` for an overview of a log before reading it. Each row ends in @N, the line number of the first match; read that line with `sed -n 'Np' FILE`. The overview is lossy: numbers are masked and a <*> hides the words that varied, so check the raw file before concluding that something did not happen.
```

## Options

| Option | What it does |
| --- | --- |
| `--top` | Most frequent patterns first. The default is rarest first. |
| `--variants N` | How many different values a word must take before it is shown as `<*>`. Default 8. Lower it for fewer rows; raise it to keep more values apart (the 12-row and 32-value limits above rise with it). |
| `--threshold T` | How alike two lines must be to share a pattern: the share of their fixed words that must match, from 0 to 1. Default 0.5. Raise it when one row mixes different messages; lower it when one message is split across many rows. |
| `--min-count N` | Hide patterns seen fewer than N times. |
| `--max-patterns N` | Show at most N patterns. Default 100; 0 shows all. The output says how many were left out. |
| `--level LEVEL` | Keep only lines at or above LEVEL (`debug`, `info`, `warn`, `error`, `fatal`). Lines with no recognisable level are dropped and counted on stderr. Access logs and most syslog lines carry no level, so this drops them. |
| `--keep-unleveled` | With `--level`, keep lines that show no level. Use it for logs with stack traces, where the exception line itself carries no level. |
| `--examples N` | Raw example lines per pattern. Default 1. Not shown with `--compact`. |
| `--fields A,B` | JSON logs: extra fields to add to each template, comma-separated, dotted for nested ones (`--fields tenant,req.method`). A long value is cut to its first 8 words. |
| `--mask-quoted` | Also replace `"double-quoted strings"` with `<STR>`. |
| `--compact` | One pattern per line: count, level, template, `@line`. |
| `--json` | One JSON document. Each result has `count`, `level`, `template`, `first_seen`, `last_seen`, `source`, `line`, `examples` and `catch_all`. |

With no file, or `-`, input comes from stdin. Pipes and `<(process substitution)` work, and gzip is recognised on stdin too. Several files are read as one stream and summarised together; the position of each pattern's first line is then shown as `file:line`.

logboil is developed on macOS and tested on Linux and macOS. Windows is untested.

The exit code is 0 on success, 1 when a file cannot be read, and 2 for a usage error. If a file fails part-way, as a truncated gzip does, the result for what was read is still printed and the exit code is 1.

Files are read as UTF-8; bytes that are not valid UTF-8 are replaced, and UTF-16 files with a byte-order mark are recognised.

## JSON-lines logs

A line that is a JSON object is grouped on its message field (`message`, `msg`, `log`, `event`, `text` and a few others).

- The level comes from `level`, `severity`, `levelname`, `log.level` and similar keys, as a name or as a pino, bunyan or syslog number. A numeric `level` is read on the pino scale (30 is info, 50 is error); Python's scale is used for `levelno`.
- The time comes from `timestamp`, `time`, `ts` or `@timestamp`. Epoch seconds and milliseconds are shown as ISO times.
- Fields that say how something ended are added to the template as `key=value`: an HTTP status (`status`, `statusCode`, `res.statusCode`, `response.status`), an error, exit or gRPC code (`code`, `err.code`, `error.code`, `exit_code`, `grpc.code`), the error itself (`err.type`, `err.name`, `error`, `exception`) and `signal`. So `request completed status=500` gets its own row. An error message is cut to its first 8 words, and a traceback to its last line.
- All other fields are ignored unless you name them with `--fields`.
- An object with no message field is grouped as `key=value` pairs.
- The object may follow a wrapper prefix, as in `kubectl logs --timestamps`, stern, `docker compose logs` and container runtime logs. A wrapper is made only of timestamps, a `service |`, the runtime's `stdout F` marks, and a pod or container name. A prefix that ends in a bare name, as stern's `pod container` does, is trusted only when the object has a message field. Anything else before the object is message text: `ERROR payment failed {"order": 5}`, `[worker] failed: {"order": 5}` and `POST /hook 500 {"message": "done"}` are read as plain lines, object included.

Plain and JSON lines can be mixed in one stream.

## Access logs

Lines in the common or combined log format of nginx and Apache are reduced to method, path and status before grouping, with the query string removed. These four lines:

```text
203.0.113.9 - - [03/Dec/2026:10:15:02 +0000] "GET /api/v2/users/4821?fields=name HTTP/1.1" 200 512 "-" "Mozilla/5.0 (X11; Linux x86_64)"
198.51.100.7 - - [03/Dec/2026:10:15:03 +0000] "GET /api/v2/users/77 HTTP/1.1" 200 498 "https://example.com/" "curl/8.5.0"
203.0.113.9 - alice [03/Dec/2026:10:15:04 +0000] "POST /api/v2/checkout HTTP/1.1" 500 87 "-" "Mozilla/5.0 (Macintosh)"
192.0.2.44 - - [03/Dec/2026:10:15:05 +0000] "GET /.env HTTP/1.1" 200 1432 "-" "python-requests/2.32"
```

give this with `--compact`:

```text
1 POST /api/v2/checkout 500 @3
1 GET /.env 200 @4
2 GET /api/v2/users/<NUM> 200 @1
```

The client address, byte count, referer and user agent are dropped, since they would otherwise split one endpoint into hundreds of rows. Paths are kept apart by their first segment, so `/api/...` and `/static/...` never share a row; below that, the rule for words applies, so the eighth distinct endpoint under one segment turns them into `/api/<*>`.

Nothing in the query string is shown, so an attack carried there (`?file=../../etc/passwd`) is invisible. A burst from one client shows only as a count. Apache's `vhost_combined` layout is recognised; other custom layouts are treated as plain text. For per-client or per-agent analysis, use a dedicated access-log tool such as GoAccess.

## How it works

Each line goes through two steps.

1. **Masking.** One regular-expression pass replaces what is obviously variable with a placeholder: timestamps, UUIDs, IP and MAC addresses, emails, hex IDs and numbers.
2. **Grouping.** The masked line is split into words on whitespace and grouped in the manner of the Drain algorithm (He et al., 2017). Lines are first sorted into buckets by level, word count and first word. Within a bucket, a line joins the pattern it agrees with most, provided at least `--threshold` of their fixed words match. A position where the lines disagree is counted value by value. When the result is printed, a position with `--variants` or more values is shown as `<*>`, keeping any shared prefix, so `user=alice` and `user=bob` and their peers become `user=<*>`.

Positions where both lines hold a placeholder count neither for nor against a match, so two different messages do not look alike just because both carry a UUID. The leading timestamp and the level are removed before grouping and shown in their own columns.

The result is deterministic: the same input gives the same output. It can depend on the order of the lines, since a pattern is shaped by the lines that reach it first.

## When to use something else

- **You know what you are looking for.** `grep` is faster and exact.
- **Access logs, in depth.** logboil gives method, path and status. GoAccess or `awk` gives clients, agents, bytes and timings.
- **JSON logs whose meaning is in the fields.** `jq` lets you group on any field. logboil uses the message, the status and error fields listed above, and whatever you pass to `--fields`.
- **Numeric outliers.** Durations and sizes are masked, so a 30-second request looks like a 3-millisecond one.
- **Bursts and timing.** logboil counts lines; it does not show when they clustered, beyond first and last seen.
- **Interactive exploration.** lnav and angle-grinder are built for that. Drain3 is the library to use if you need online template mining inside a Python service.

Against `sort | uniq -c`, logboil's advantage is the masking: raw lines that differ only in an ID are all distinct to `uniq`.

## Limits

- Lines with different word counts never share a pattern. A message with a free-text field shows up as several rows.
- The first word of a message decides its bucket, so messages that differ in their first word are grouped separately. When 8 or more patterns differ only in that first word, they are merged at the end.
- A rare line is listed first only if little else is rare. In a log with hundreds of one-off messages and no levels, an important one-off can sort past the default 100 rows. `--max-patterns 0` prints everything; `--level` and `--min-count 2` help only when the important line has a level or repeats.
- A value hidden behind `<*>` is not shown unless it is rare within a frequent message. If every value of a word is rare, none stands out.
- Stack frames are grouped like any other line. In a log with many traces, most frames merge into rows such as `at <*>`; the exception line keeps its own row, and its line number leads to the full trace. `--variants 1000` keeps frames apart.
- Text that never repeats, such as search terms or chat messages, cannot be grouped. When 512 patterns share a bucket, those seen only once are moved to a catch-all row shown as `<*> <*> ...`, and a note on stderr says how many lines went there. A status or exit code is kept in the catch-all row. A line that turns up again after being moved usually gets its row back.
- Level detection is by shape. A level word counts when it is written like one (`ERROR`, `[error]`, `level=error`, `error:` at the start) and nothing sentence-like stands before it. One case is a judgement call: a timestamp, one lower-case word and an upper-case level, as in `2026-12-03 10:15:02 worker ERROR connection lost`, is read as a logger name and a level, so the rare sentence of that shape (`... received ERROR from upstream`) is read the same way. Formats logboil does not know, Android logcat among them, are read as having no level.
- First and last seen are the first and last occurrence in input order, printed as written in the log. They are not parsed or sorted.
- Templates may contain unbalanced quotes or brackets where a `<*>` replaced part of a quoted string. Words longer than 200 characters are cut.

## Speed

`tests/test_perf.py` groups a generated 100,000-line log (9 MB) in a little over one second on an Apple M5 Max laptop with Python 3.12. Repetitive logs of short lines are the fast case. Input where no two lines are alike is the slow case: a few thousand lines per second, falling to a few hundred for lines of hundreds of words.

Input is read one line at a time. Memory depends on the number of patterns and on a bounded cache of recent lines, not on the size of the log: a 191 MB test log that groups to one pattern peaked at 19 MB.

## Use from Python

```python
from logboil import PatternMiner

miner = PatternMiner(threshold=0.5, variants=8, examples=1)
with open("app.log") as handle:
    miner.feed(handle)

for pattern in miner.patterns():          # rarest first
    print(pattern.count, pattern.level, pattern.template, pattern.line)
```

`logboil.mask(line)` applies the masking step on its own. The Python API may change before version 1.0.

## Contributing

Contributions are welcome. The most useful ones are small: a log format that groups badly, a value that should have been masked, a level that was not detected. If logboil gives a poor result on your logs, [open an issue](https://github.com/prawalpokharel/logboil/issues/new/choose) with a few anonymised lines and the output you expected.

[CONTRIBUTING.md](https://github.com/prawalpokharel/logboil/blob/main/CONTRIBUTING.md) has the setup, the code layout, how to add a masking rule, and what a pull request needs. Changes are listed in the [changelog](https://github.com/prawalpokharel/logboil/blob/main/CHANGELOG.md).

## License

MIT. See [LICENSE](https://github.com/prawalpokharel/logboil/blob/main/LICENSE).
