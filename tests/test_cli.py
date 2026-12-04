import gzip
import io
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from logboil.cli import main

LOG = "\n".join(
    ["2026-12-01T09:00:%02dZ INFO request %d served in %dms" % (i, 1000 + i, i * 3) for i in range(20)]
    + ["2026-12-01T09:01:%02dZ WARN retry %d for upstream billing" % (i, i) for i in range(4)]
    + ["2026-12-01T09:02:00Z ERROR payment 88122 failed: provider timeout"]
    + ["continuation line without a level"]
) + "\n"


@pytest.fixture
def logfile(tmp_path):
    path = tmp_path / "app.log"
    path.write_text(LOG)
    return str(path)


def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_default_output_is_rarest_first_with_details(capsys, logfile):
    code, out, err = run(capsys, logfile)
    assert code == 0 and err == ""
    lines = out.splitlines()
    assert lines[0] == "logboil: 26 lines -> 4 patterns (rarest first)"
    rows = [line for line in lines[2:] if not line.startswith("    ")]
    assert rows == [
        " 1  ERROR  payment <NUM> failed: provider timeout",
        " 1         continuation line without a level",
        " 4  WARN   retry <NUM> for upstream billing",
        "20  INFO   request <NUM> served in <NUM>ms",
    ]
    assert "           seen 2026-12-01T09:01:00Z .. 2026-12-01T09:01:03Z, first at line 21" in lines
    assert "           first at line 26" in lines
    assert "           e.g. 2026-12-01T09:02:00Z ERROR payment 88122 failed: provider timeout" in lines


def test_reads_stdin_when_no_file_is_given(capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(LOG))
    code, out, _ = run(capsys, "--compact")
    assert code == 0
    assert out.splitlines() == [
        "1 ERROR payment <NUM> failed: provider timeout @25",
        "1 continuation line without a level @26",
        "4 WARN retry <NUM> for upstream billing @21",
        "20 INFO request <NUM> served in <NUM>ms @1",
    ]


def test_dash_means_stdin(capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("job 1 done\njob 2 done\n"))
    code, out, _ = run(capsys, "--compact", "-")
    assert (code, out) == (0, "2 job <NUM> done @1\n")


def test_top_reverses_the_order(capsys, logfile):
    _, out, _ = run(capsys, "--compact", "--top", logfile)
    assert [line.split()[0] for line in out.splitlines()] == ["20", "4", "1", "1"]


def test_min_count_and_max_patterns_report_what_they_hide(capsys, logfile):
    _, out, _ = run(capsys, "--compact", "--min-count", "2", logfile)
    assert out.splitlines() == [
        "4 WARN retry <NUM> for upstream billing @21",
        "20 INFO request <NUM> served in <NUM>ms @1",
        "+2 more patterns (2 lines) not shown",
    ]

    _, out, _ = run(capsys, "--max-patterns", "1", logfile)
    assert out.splitlines()[-1] == "... 3 more patterns (25 lines) not shown"

    _, out, _ = run(capsys, "--compact", "--max-patterns", "0", logfile)
    assert len(out.splitlines()) == 4


def test_level_filter_and_its_note(capsys, logfile):
    code, out, err = run(capsys, "--compact", "--level", "warn", logfile)
    assert code == 0
    assert out.splitlines() == [
        "1 ERROR payment <NUM> failed: provider timeout @25",
        "4 WARN retry <NUM> for upstream billing @21",
    ]
    assert "skipped 1 lines with no detectable level" in err

    _, out, err = run(capsys, "--compact", "--level", "warn", "--keep-unleveled", logfile)
    assert "1 continuation line without a level @26" in out.splitlines()
    assert err == ""


def test_json_output(capsys, logfile):
    code, out, _ = run(capsys, "--json", "--examples", "2", "--level", "info", logfile)
    document = json.loads(out)
    assert code == 0
    assert document["lines"] == 25
    assert document["patterns"] == 3
    assert document["order"] == "rarest"
    assert document["skipped"] == {"below_level": 0, "no_level": 1}
    first = document["results"][0]
    assert first == {
        "count": 1,
        "level": "ERROR",
        "template": "payment <NUM> failed: provider timeout",
        "first_seen": "2026-12-01T09:02:00Z",
        "last_seen": "2026-12-01T09:02:00Z",
        "source": None,
        "line": 25,
        "examples": ["2026-12-01T09:02:00Z ERROR payment 88122 failed: provider timeout"],
        "catch_all": False,
    }
    assert document["catch_all_lines"] == 0
    assert len(document["results"][-1]["examples"]) == 2


def test_examples_zero_prints_no_example_lines(capsys, logfile):
    _, out, _ = run(capsys, "--examples", "0", logfile)
    assert "e.g." not in out
    _, out, _ = run(capsys, "--examples", "3", logfile)
    assert out.count("e.g.") == 1 + 1 + 3 + 3


def test_threshold_option(capsys, tmp_path):
    path = tmp_path / "t.log"
    path.write_text("Sync alpha beta gamma\nSync alpha delta epsilon\n")
    _, out, _ = run(capsys, "--compact", "--variants", "2", str(path))
    assert out == "2 Sync alpha <*> <*> @1\n"
    _, out, _ = run(capsys, "--compact", "--variants", "2", "--threshold", "0.9", str(path))
    assert len(out.splitlines()) == 2


def test_variants_option(capsys, tmp_path):
    path = tmp_path / "v.log"
    path.write_text("".join("deploy to %s finished\n" % env for env in ("dev", "staging", "prod")))
    _, out, _ = run(capsys, "--compact", str(path))
    assert out.splitlines() == ["1 deploy to dev finished @1", "1 deploy to staging finished @2",
                                "1 deploy to prod finished @3"]
    _, out, _ = run(capsys, "--compact", "--variants", "3", str(path))
    assert out == "3 deploy to <*> finished @1\n"


def test_fields_option_adds_json_fields_to_the_template(capsys, tmp_path):
    path = tmp_path / "f.log"
    path.write_text(
        '{"level":"info","msg":"request completed","res":{"statusCode":200},"tenant":"acme","req":{"method":"GET"}}\n'
        '{"level":"info","msg":"request completed","res":{"statusCode":200},"tenant":"globex","req":{"method":"GET"}}\n'
        '{"level":"info","msg":"request completed","res":{"statusCode":500},"tenant":"acme","req":{"method":"GET"}}\n')
    _, out, _ = run(capsys, "--compact", str(path))
    assert out.splitlines() == ["1 INFO request completed status=500 @3",
                                "2 INFO request completed status=200 @1"]
    _, out, _ = run(capsys, "--compact", "--fields", "tenant, req.method", str(path))
    assert out.splitlines() == [
        "1 INFO request completed status=200 tenant=acme req.method=GET @1",
        "1 INFO request completed status=200 tenant=globex req.method=GET @2",
        "1 INFO request completed status=500 tenant=acme req.method=GET @3",
    ]


def test_mask_quoted_option(capsys, tmp_path):
    path = tmp_path / "q.log"
    path.write_text('saved "first long title" ok\nsaved "another" ok\n')
    _, out, _ = run(capsys, "--compact", "--mask-quoted", str(path))
    assert out == "2 saved <STR> ok @1\n"


def test_several_files_and_gzip(capsys, tmp_path):
    plain = tmp_path / "a.log"
    plain.write_text("job 1 done\njob 2 done\n")
    packed = tmp_path / "b.log.gz"
    with gzip.open(packed, "wt", encoding="utf-8") as handle:
        handle.write("job 3 done\nother thing\n")
    _, out, _ = run(capsys, "--compact", str(plain), str(packed))
    assert out.splitlines() == ["1 other thing @%s:2" % packed, "3 job <NUM> done @%s:1" % plain]


def test_undecodable_bytes_do_not_crash(capsys, tmp_path):
    path = tmp_path / "bin.log"
    path.write_bytes(b"ok line 1\n\xff\xfe broken \x80 line 2\nok line 3\n")
    code, out, _ = run(capsys, "--compact", str(path))
    assert code == 0 and "2 ok line <NUM> @1" in out.splitlines()


def test_empty_input(capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    code, out, _ = run(capsys)
    assert (code, out) == (0, "logboil: 0 lines -> 0 patterns (rarest first)\n")


def test_missing_file_is_an_error(capsys, tmp_path):
    code, out, err = run(capsys, str(tmp_path / "nope.log"))
    assert code == 1 and out == ""
    assert "nope.log" in err and "No such file" in err


@pytest.mark.parametrize("argv", [
    ["--threshold", "2"], ["--level", "loud"], ["--min-count", "-1"], ["--json", "--compact"],
    ["--variants", "0"],
])
def test_bad_options_exit_with_usage_error(capsys, argv):
    with pytest.raises(SystemExit) as error:
        main(argv)
    assert error.value.code == 2
    capsys.readouterr()


def test_runs_as_a_module_with_piped_input():
    done = subprocess.run([sys.executable, "-m", "logboil", "--compact"], input=LOG,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0
    assert done.stdout.splitlines()[0] == "1 ERROR payment <NUM> failed: provider timeout @25"


def test_console_script_is_installed():
    script = Path(sys.executable).parent / "logboil"
    if not script.exists():
        pytest.skip("console script not on this interpreter's path")
    done = subprocess.run([str(script), "--version"], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and done.stdout.startswith("logboil ")


def test_closed_pipe_is_quiet():
    big = "".join("line %d of kind %s\n" % (i, "abcdefghij"[i % 10] * (i % 50 + 1)) for i in range(4000))
    command = "%s -m logboil --max-patterns 0 --threshold 1 | head -n 1" % shlex.quote(sys.executable)
    done = subprocess.run(command, shell=True, input=big, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0
    assert "BrokenPipe" not in done.stderr and "Traceback" not in done.stderr


def test_catch_all_rows_are_flagged(capsys, tmp_path):
    import random
    rng = random.Random(9)
    words = ["".join(rng.choice("klmnopqrst") for _ in range(7)) for _ in range(4000)]
    path = tmp_path / "free.log"
    path.write_text("".join("note %s\n" % " ".join(rng.choice(words) for _ in range(6))
                            for _ in range(700)))
    code, out, err = run(capsys, "--top", "--max-patterns", "1", str(path))
    assert code == 0
    assert "note <*> <*> <*> <*> <*> <*>" in out
    assert "(catch-all: lines too varied to group)" in out
    assert "too varied to group" in err
