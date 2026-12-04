# Contributing to logboil

Thanks for taking the time. logboil is small on purpose, and most improvements come from real logs that group badly. You do not need to know the codebase to help.

## Ways to help

- **Report a log that groups badly.** [Open an issue](https://github.com/prawalpokharel/logboil/issues/new/choose) with five to twenty anonymised lines, the output you got, and the output you expected. This is the most valuable kind of report, because it turns directly into a test.
- **Fix a masking gap.** A timestamp format that is not recognised, an ID that stays unmasked, a constant that gets masked by mistake.
- **Improve level detection** for a logging library that writes levels in a way logboil misses.
- **Improve the docs.** If an instruction did not work as written, that is a bug.

## Setup

You need Python 3.9 or newer, on Linux or macOS. Some tests use `bash`, FIFOs and `/dev/stdin`, so on Windows run the suite under WSL.

```bash
python3 -m venv .venv
```

Editable installs need pip 21.3 or newer, and the pip bundled with older Pythons is older than that, so upgrade it first:

```bash
.venv/bin/python -m pip install --upgrade pip
```

```bash
.venv/bin/pip install -e ".[dev]"
```

```bash
.venv/bin/python -m pytest
```

The suite runs in about ten seconds. Add `-s` to see the timing of the 100,000-line check. CI runs the same suite on Python 3.9 to 3.15 for every pull request. There is no linter configuration; the test suite is the gate.

## Layout

| File | What it holds |
| --- | --- |
| `src/logboil/masking.py` | The regular expressions that replace variables with placeholders. |
| `src/logboil/levels.py` | Log level detection and ordering. |
| `src/logboil/jsonl.py` | JSON-lines support: message, level and time fields. |
| `src/logboil/miner.py` | Grouping masked lines into templates. |
| `src/logboil/cli.py` | Argument parsing and the three output formats. |
| `tests/` | One test file per module, `test_perf.py` for timing, and `test_regressions.py` for cases that were once wrong. |

## Adding a masking rule

1. Add a `(name, pattern)` pair to `_RULES` in `masking.py`, and the placeholder for it to `_PLACEHOLDERS`. A placeholder must be `<` + upper-case letters + `>`, such as `<PORT>`; the grouping code recognises placeholders by that shape, so `<POD_ID>` or `<IPv6>` would be treated as ordinary text.
2. Mind the order. At any position in the line the first rule that matches wins, so a specific shape must come before a general one. A new rule usually belongs above `HEX` and `NUM`.
3. Use only non-capturing groups, `(?:...)`, inside the pattern. The rules are joined into one expression and told apart by their group name.
4. Start the pattern with a lookbehind that pins it to the start of a token where you can. Without one, the rule is tried at every character and can slow every line down.
5. Two naming conventions matter. A rule whose name is not in `_PLACEHOLDERS` leaves its match as written (`KEEP_HTTP`). A rule whose name starts with `PIN` also marks the trailing digits as a status or exit code that must never be merged; use it sparingly, because every distinct value becomes its own row.
6. Add cases to `tests/test_masking.py`: lines that must be masked, and lines that look similar and must be left alone. Grouping behaviour is tested in `tests/test_miner.py`.
7. If the rule adds a placeholder, add it to the table in `README.md`.

## What a pull request needs

- A test that fails without the change and passes with it.
- The whole suite passing, including `tests/test_perf.py`. If the 100,000-line timing gets noticeably worse, say so in the pull request and explain why it is worth it.
- No new runtime dependencies. logboil uses only the standard library.
- Code that still runs on Python 3.9.
- If behaviour changes, the matching update to `README.md` and a line under "Unreleased" in `CHANGELOG.md`. The sample output in the README is real output; regenerate it with `logboil examples/sample.log` and `logboil --compact examples/sample.log` if it changes.

## Design choices

- **Deterministic and offline.** The same input always gives the same output. There is no model, no network call and no state between runs.
- **Rarest first.** The default order exists to surface the unusual line. Changes that bury rare patterns, or merge an error into a common pattern, need a strong reason.
- **A word is a variable only once it has varied a lot.** A position keeps one row per value until it has taken `--variants` different values, and a rare value keeps its row after that. This is what keeps `Failed` and `Accepted` apart. Words that differ like IDs, with a digit in the differing part, are the exception.
- **Recognised status and exit codes are never merged.** `500` versus `200` is usually what the reader is looking for.
- **When unsure, keep patterns apart.** Two rows that could have been one cost the reader a second. One row that hides a distinct error costs them the answer.

## Releasing (maintainers)

Releases go to PyPI from GitHub Actions, using PyPI's trusted publishing, so no token is stored.

1. Set the new version in `pyproject.toml` and in `src/logboil/__init__.py`.
2. In `CHANGELOG.md`, move the entries under "Unreleased" to a heading for the version.
3. Commit, then tag and push: `git tag v0.2.0 && git push origin main v0.2.0`.

The "Publish to PyPI" workflow checks that the tag matches the version, runs the tests, builds the package and uploads it.

## Conduct

Everyone taking part is expected to follow the [code of conduct](https://github.com/prawalpokharel/logboil/blob/main/CODE_OF_CONDUCT.md).

## Reporting a bug

Include the command you ran, a few input lines that reproduce it, the output, and your Python version (`python3 --version`) and logboil version (`logboil --version`). Remove anything private from the log lines first; replacing real values with made-up ones of the same shape is fine.
