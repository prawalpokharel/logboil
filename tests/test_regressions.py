"""Cases found by pre-release review. Each one was wrong once."""

import gzip
import io
import json
import os
import random
import shlex
import subprocess
import sys
import time

import pytest

from logboil import PatternMiner, mask
from logboil.cli import main


def group(lines, **options):
    return {p.template: p.count for p in PatternMiner(**options).feed(lines).patterns()}


def levels(lines, **options):
    return [(p.level, p.template) for p in PatternMiner(**options).feed(lines).patterns()]


# -- a rare outcome must not vanish into the common one ---------------------

@pytest.mark.parametrize("common, rare", [
    ("Connection to 10.0.0.%d established", "Connection to 10.0.0.7 refused"),
    ("login succeeded", "login failed"),
    ("2026-12-01T09:00:00Z INFO payment %d accepted", "2026-12-01T09:00:01Z INFO payment 7 declined"),
    ("backup of volume vol-%d completed", "backup of volume vol-3 failed"),
    ("healthcheck db ok", "healthcheck db down"),
    ("result=ok", "result=failed"),
    ("level=info event=login user=u%d", "level=info event=crash user=u7"),
])
def test_rare_outcome_keeps_its_own_row(common, rare):
    lines = [common % i if "%d" in common else common for i in range(300)] + [rare]
    for threshold in (0.0, 0.5, 1.0):
        found = PatternMiner(threshold=threshold).feed(lines).patterns()
        assert [p.count for p in found] == [1, 300], (threshold, found)


def test_same_key_with_different_values_is_not_one_pattern():
    lines = ["level=error msg=timeout component=db", "level=error msg=refused component=db",
             "level=error msg=deadlock component=db"]
    assert group(lines) == {"msg=timeout component=db": 1, "msg=refused component=db": 1,
                           "msg=deadlock component=db": 1}


def test_distinct_routes_stay_distinct():
    lines = ["INFO GET /api/health 200 3ms", "INFO GET /admin/export-all 200 9000ms",
             "INFO GET /login 200 5ms"]
    assert len(group(lines)) == 3


# -- status and exit codes ---------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ('"GET / HTTP/1.1" 500', '"GET / HTTP/1.1" 500'),
    ('"GET /a HTTP/1.1"\t404', '"GET /a HTTP/1.1"\t404'),
    ('"GET /a HTTP/1.1"  404 12', '"GET /a HTTP/1.1"  404 <NUM>'),
    ('"POST /users/42/edit HTTP/2" 503 0', '"POST /users/<NUM>/edit HTTP/2" 503 <NUM>'),
    ("status = 200", "status = 200"),
    ("status='503'", "status='503'"),
    ("upstream_status=502 took 3ms", "upstream_status=502 took <NUM>ms"),
    ('{"status":500,"path":"/x"}', '{"status":500,"path":"/x"}'),
    ("exit code -1", "exit code -1"),
    ("killed by signal 9", "killed by signal 9"),
])
def test_codes_that_are_kept(raw, expected):
    assert mask(raw) == expected


@pytest.mark.parametrize("raw, expected", [
    ('cache "users" 123 bytes', 'cache "users" <NUM> bytes'),
    ("DELETE took 250 ms", "DELETE took <NUM> ms"),
    ("HEAD is 123 commits ahead", "HEAD is <NUM> commits ahead"),
    ("sent verification code 123 to user", "sent verification code <NUM> to user"),
    ("zip code 123", "zip code <NUM>"),
    ("country code 44", "country code <NUM>"),
])
def test_numbers_that_are_not_codes_are_masked(raw, expected):
    assert mask(raw) == expected


def test_status_at_end_of_line_is_not_merged():
    lines = ['10.0.0.1 "GET /index.html HTTP/1.1" 200'] * 50 + ['10.0.0.1 "GET /index.html HTTP/1.1" 500']
    assert sorted(group(lines).values()) == [1, 50]


# -- masking shapes ----------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("client ::ffff:10.1.2.3 connected", "client <IP> connected"),
    ("call std::add then db::add", "call std::add then db::add"),
    ("bad::face is not an address", "bad::face is not an address"),
    ("id 1234-56-78 rejected", "id <NUM>-<NUM>-<NUM> rejected"),
    ("12/03/2026 10:15:02 started", "<TS> started"),
    ("03-Dec-2026 10:15:02 started", "<TS> started"),
    ("Thu, 03 Dec 2026 10:15:02 GMT started", "<TS> started"),
    ("Thu Dec  3 10:15:02 2026 started", "<TS> started"),
    ("20261203T101502Z started", "<TS> started"),
    ("DEC  3 10:15:02 host up", "<TS> host up"),
    ("[2026-12-03 10:15:02 +0000] [42] [INFO] Booting", "[<TS>] [<NUM>] [INFO] Booting"),
])
def test_shapes(raw, expected):
    assert mask(raw) == expected


def test_mask_quoted_stays_linear_without_a_closing_quote():
    line = 'INFO sent payload="' + '{\\"k\\":\\"v\\",' * 20000
    started = time.perf_counter()
    mask(line, quoted=True)
    assert time.perf_counter() - started < 10.0


# -- level detection ---------------------------------------------------------

@pytest.mark.parametrize("line", [
    "Sending ALERT email to ops",
    "The ERROR count is 5",
    "Changing level to ERROR",
    "Request failed (error 5)",
    "I am FINE thanks",
    "process INF NaN values",
    "the job finally said INFO too late",
])
def test_prose_keeps_its_words_and_has_no_level(line):
    ((level, template),) = levels([line])
    assert level is None
    assert template == mask(line)


@pytest.mark.parametrize("line, level", [
    ("fail: Microsoft.AspNetCore[1] request died", "ERROR"),
    ("crit: Microsoft.AspNetCore[1] host down", "FATAL"),
    ("dbug: Microsoft.AspNetCore[1] routing", "DEBUG"),
    ("2026-12-03T10:15:02.123Z\terror\tserver/main.go:42\tdb down", "ERROR"),
    ("E1203 10:15:02.123456       1 reflector.go:123] watch failed", "ERROR"),
    ("W1203 10:15:02.123456       1 reflector.go:123] watch slow", "WARN"),
    ("ERRO[0001] upload failed", "ERROR"),
    ("[Thu Dec 03 10:15:02.123456 2026] [core:error] [pid 123] AH00124: loop", "ERROR"),
    ("[2026-12-03 10:15:02,123: ERROR/ForkPoolWorker-1] Task x raised", "ERROR"),
    ("[2026-12-03T10:15:02,123][ERROR][o.e.b.Bootstrap ] [node-1] boot failed", "ERROR"),
    ("\x1b[31mERROR\x1b[0m red line", "ERROR"),
    ("Dec  3 10:15:02 web1 sshd[1]: error: maximum authentication attempts exceeded", "ERROR"),
    ("<34>Dec  3 10:15:02 web1 su: auth failure", "FATAL"),
    ("<165>1 2026-12-03T10:15:02Z web1 app - - - started", "NOTICE"),
    ("time=2026-12-03T10:15:02Z level=ERROR+4 msg=boom", "ERROR"),
    ("npm ERR! code E404", "ERROR"),
    ("2026-12-03 10:15:02,123 4242 MainThread app.billing ERROR charge failed", "ERROR"),
    ("2026-12-03 10:15:02 - root - WARNING - disk at 91%", "WARN"),
    ("2026-12-03 10:15:02 uvicorn.error INFO started", "INFO"),
])
def test_levels_of_common_formats(line, level):
    ((found, _),) = levels([line])
    assert found == level


@pytest.mark.parametrize("record, level", [
    ({"PRIORITY": "3", "MESSAGE": "unit failed"}, "ERROR"),
    ({"log": {"level": "error"}, "message": "nested ecs"}, "ERROR"),
    ({"@l": "Warning", "@t": "2026-12-03T10:15:02Z", "message": "serilog"}, "WARN"),
    ({"severityText": "ERROR", "body": "otel"}, "ERROR"),
    ({"level": "dpanic", "msg": "zap"}, "FATAL"),
    ({"level": "30", "msg": "string number"}, "INFO"),
    ({"levelno": 40, "message": "python scale"}, "ERROR"),
    ({"level": float("nan"), "msg": "not a level"}, None),
])
def test_levels_of_json_formats(record, level):
    ((found, _),) = levels([json.dumps(record)])
    assert found == level


def test_a_bare_level_line_has_no_invented_timestamp():
    assert levels(["ERROR"]) == [("ERROR", "ERROR")]


# -- what counts as the line's timestamp -------------------------------------

def test_a_date_inside_the_message_is_not_when_it_was_logged():
    (pattern,) = PatternMiner().feed(["backup scheduled for 2026-12-25 10:00:00 by admin"]).patterns()
    assert pattern.first_seen is None
    assert pattern.template == "backup scheduled for <TS> by admin"


def test_only_time_keys_are_dropped_from_the_front():
    assert group(["start=10:15:02 end=10:15:09 job=5"]) == {"start=<TS> end=<TS> job=<NUM>": 1}
    (pattern,) = PatternMiner().feed(['time="2026-12-03T10:15:02Z" msg=ok']).patterns()
    assert (pattern.template, pattern.first_seen) == ("msg=ok", "2026-12-03T10:15:02Z")


def test_json_time_field_must_look_like_a_time():
    (pattern,) = PatternMiner().feed([json.dumps({"t": "hello", "msg": "x"})]).patterns()
    assert pattern.first_seen is None
    (pattern,) = PatternMiner().feed(
        [json.dumps({"__REALTIME_TIMESTAMP": "1796292000123456", "MESSAGE": "x"})]).patterns()
    assert pattern.first_seen == "2026-12-03T10:00:00Z"


# -- grouping edge cases -----------------------------------------------------

def test_a_json_line_and_a_lookalike_raw_line_do_not_collide():
    miner = PatternMiner().feed(['{"level":"error","msg":"foo"}', "ERROR\x00foo"])
    assert sorted(p.count for p in miner.patterns()) == [1, 1]


def test_an_all_digit_hex_id_joins_its_peers():
    lines = ["commit 8f3a2b9c pushed", "commit 12345678 pushed", "commit c2a9f1e7 pushed",
             "trace=00112233 ok", "trace=aabb0011 ok"]
    assert group(lines) == {"commit <HEX> pushed": 3, "trace=<HEX> ok": 2}


def test_very_long_tokens_are_cut():
    blob = "QUJD" * 100000
    lines = ["upload %s done" % blob, "upload %s done" % blob[::-1]]
    (pattern,) = PatternMiner().feed(lines).patterns()
    assert pattern.count == 2 and len(pattern.template) < 200


def test_repeating_patterns_survive_a_flood_of_one_off_lines():
    rng = random.Random(1)
    words = ["".join(rng.choice("klmnopqrstuvwxyz") for _ in range(6)) for _ in range(4000)]
    lines = ["job " + " ".join(rng.choice(words) for _ in range(6)) for _ in range(700)]
    lines += ["job backup finished with exit code 0"] * 50
    lines += ["job backup finished with exit code 137"]
    lines += ["job GET /health 200 in 5ms ok"] * 50
    lines += ["job GET /health 500 in 5ms ok"]
    miner = PatternMiner(max_bucket=100).feed(lines)
    found = {p.template: p.count for p in miner.patterns()}
    assert found["job backup finished with exit code 0"] == 50
    assert found["job backup finished with exit code 137"] == 1
    assert found["job GET /health 200 in <NUM>ms ok"] == 50
    assert found["job GET /health 500 in <NUM>ms ok"] == 1
    assert sum(found.values()) == len(lines)
    assert sum(p.count for p in miner.patterns() if p.catch_all) >= 500


def test_a_one_off_that_repeats_later_gets_its_row_back():
    rng = random.Random(2)
    words = ["".join(rng.choice("klmnopqrstuvwxyz") for _ in range(6)) for _ in range(4000)]
    lines = ["note disk on rack seven replaced"]
    lines += ["note " + " ".join(rng.choice(words) for _ in range(5)) for _ in range(300)]
    lines += ["note disk on rack seven replaced"] * 5
    miner = PatternMiner(max_bucket=50).feed(lines)
    found = {p.template: p.count for p in miner.patterns()}
    assert found["note disk on rack seven replaced"] == 5
    assert sum(found.values()) == len(lines)


def test_memory_of_the_shortcut_cache_is_bounded():
    miner = PatternMiner(cache_size=100)
    miner.feed("event %s seen" % ("x" * 600 + str(i)) for i in range(50))
    miner.feed("user u%d-%s logged in" % (i, "abcdefgh"[i % 8] * (i % 40)) for i in range(5000))
    assert len(miner._cache) <= 100
    assert all(len(key) <= 512 for key in miner._cache if isinstance(key, str))


# -- the command line must not crash -----------------------------------------

def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_truncated_gzip_reports_what_it_could_read(capsys, tmp_path):
    whole = tmp_path / "whole.gz"
    rng = random.Random(4)
    with gzip.open(whole, "wt") as handle:
        for i in range(20000):
            handle.write("job %d done in %dms by %08x\n" % (i, rng.randrange(9999), rng.getrandbits(32)))
    cut = tmp_path / "cut.log.gz"
    cut.write_bytes(whole.read_bytes()[: whole.stat().st_size // 2])
    code, out, err = run(capsys, "--compact", str(cut))
    assert code == 1
    assert "truncated or corrupt" in err and "cut.log.gz" in err and "Traceback" not in err
    (row,) = out.splitlines()
    assert row.endswith("job <NUM> done in <NUM>ms by <HEX> @1") and int(row.split()[0]) > 1000


def test_corrupt_gzip_is_an_error_not_a_traceback(capsys, tmp_path):
    path = tmp_path / "bad.gz"
    path.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 6 + b"not deflate data at all" * 4)
    code, out, err = run(capsys, str(path))
    assert code == 1 and out == "" and "bad.gz" in err


def test_gzip_is_recognised_without_its_extension(capsys, tmp_path):
    path = tmp_path / "rotated.1"
    with gzip.open(path, "wt") as handle:
        handle.write("job 1 done\njob 2 done\n")
    code, out, _ = run(capsys, "--compact", str(path))
    assert (code, out) == (0, "2 job <NUM> done @1\n")


def test_a_gz_name_on_plain_text_is_read_as_text(capsys, tmp_path):
    path = tmp_path / "plain.gz"
    path.write_text("job 1 done\n")
    code, out, _ = run(capsys, "--compact", str(path))
    assert (code, out) == (0, "1 job <NUM> done @1\n")


def test_bom_and_utf16_files(capsys, tmp_path):
    text = "2026-12-01T09:00:00Z INFO job 1 done\n2026-12-01T09:00:01Z INFO job 2 done\n"
    for name, data in (("bom.log", b"\xef\xbb\xbf" + text.encode()),
                       ("wide.log", text.encode("utf-16"))):
        path = tmp_path / name
        path.write_bytes(data)
        code, out, _ = run(capsys, "--compact", str(path))
        assert (code, out) == (0, "2 INFO job <NUM> done @1\n"), name


def test_bom_on_stdin(capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO('﻿{"level":"warn","msg":"first line"}\n'))
    code, out, _ = run(capsys, "--compact")
    assert (code, out) == (0, "1 WARN first line @1\n")


@pytest.mark.parametrize("line", [
    '{"ts": 1' + "0" * 400 + ', "msg": "huge number"}',
    '{"a":' + "[" * 50000,
    '{"msg":"bad \\ud83d emoji"}',
])
def test_hostile_json_lines_do_not_crash(line):
    done = subprocess.run([sys.executable, "-m", "logboil"], input=line + "\n",
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "Traceback" not in done.stderr
    assert done.stdout.startswith("logboil: 1 lines -> 1 pattern")


@pytest.mark.parametrize("encoding", ["ascii", "latin-1", "cp1252"])
def test_output_survives_a_narrow_terminal_encoding(tmp_path, encoding):
    path = tmp_path / "wide.log"
    path.write_bytes(b"caf\xc3\xa9 opened \xff\xfe at table 4 " + b"x" * 300 + b"\n")
    done = subprocess.run([sys.executable, "-m", "logboil", str(path)], capture_output=True,
                          timeout=60, env=dict(os.environ, PYTHONIOENCODING=encoding))
    assert done.returncode == 0, done.stderr
    assert b"Traceback" not in done.stderr


def test_closed_stdin_is_a_usage_error():
    done = subprocess.run("%s -m logboil <&-" % shlex.quote(sys.executable), shell=True,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 2
    assert "Traceback" not in done.stderr and "stdin" in done.stderr


def test_option_errors_do_not_name_internal_functions(capsys):
    with pytest.raises(SystemExit):
        main(["--threshold", "abc"])
    err = capsys.readouterr().err
    assert "'abc' is not a number" in err and "_threshold" not in err


# -- second review round -----------------------------------------------------

def test_systemd_units_are_not_email_addresses():
    assert mask("Stopped postgresql@16-main.service") == "Stopped postgresql@<NUM>-main.service"
    assert mask("Started getty@tty1.service") == "Started getty@tty1.service"
    assert mask("mail to ops@example.services failed") == "mail to <EMAIL> failed"


def test_python_default_format_leaves_no_doubled_separator():
    ((level, template),) = levels(["2026-12-03 10:15:02,123 - app.reports - ERROR - Statement export failed"])
    assert (level, template) == ("ERROR", "app.reports - Statement export failed")


def test_apache_vhost_combined_is_an_access_log():
    lines = ['shop.example.com:443 203.0.113.9 - - [03/Dec/2026:10:15:02 +0000] "GET /cart HTTP/1.1" 200 512 "-" "curl/8"',
             'shop.example.com:443 203.0.113.9 - - [03/Dec/2026:10:15:03 +0000] "GET /cart HTTP/1.1" 500 12 "-" "curl/8"']
    assert group(lines) == {"GET /cart 200": 1, "GET /cart 500": 1}


def test_access_log_endpoints_under_one_prefix_stay_apart():
    template = '203.0.113.9 - - [03/Dec/2026:10:15:02 +0000] "GET %s HTTP/1.1" 200 512'
    lines = [template % "/api/v3/search"] * 3 + [template % "/api/v3/orders",
                                                 template % "/admin/debug/heapdump"]
    assert group(lines) == {"GET /api/v3/search 200": 3, "GET /api/v3/orders 200": 1,
                           "GET /admin/debug/heapdump 200": 1}


# -- second correctness round ------------------------------------------------

def test_pipes_and_process_substitution_are_read(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("job 1 done\njob 2 done\n")
    quoted = shlex.quote(str(log))
    python = shlex.quote(sys.executable)
    for command in ("%s -m logboil --compact <(cat %s)" % (python, quoted),
                    "cat %s | %s -m logboil --compact /dev/stdin" % (quoted, python)):
        done = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=60)
        assert (done.returncode, done.stdout) == (0, "2 job <NUM> done @1\n"), (command, done.stderr)


def test_named_pipe_is_read(tmp_path):
    fifo = tmp_path / "ff"
    command = "mkfifo %s && (printf 'job 1 done\\njob 2 done\\n' > %s &) && %s -m logboil --compact %s" % (
        shlex.quote(str(fifo)), shlex.quote(str(fifo)), shlex.quote(sys.executable), shlex.quote(str(fifo)))
    done = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=30)
    assert (done.returncode, done.stdout) == (0, "2 job <NUM> done @1\n"), done.stderr


def test_gzip_on_stdin_is_recognised(tmp_path):
    packed = tmp_path / "x.gz"
    with gzip.open(packed, "wt") as handle:
        handle.write("job 1 done\njob 2 done\n")
    with open(packed, "rb") as stream:
        done = subprocess.run([sys.executable, "-m", "logboil", "--compact"], stdin=stream,
                              capture_output=True, text=True, timeout=60)
    assert (done.returncode, done.stdout) == (0, "2 job <NUM> done @1\n")


@pytest.mark.parametrize("line, level, template", [
    ('2026-12-03 10:15:02 ERROR payment failed {"order": 5, "reason": "declined"}', "ERROR",
     'payment failed {"order": <NUM>, "reason": "declined"}'),
    ('2026-12-03 10:15:04 FATAL {"msg":"db gone"}', "FATAL", '{"msg":"db gone"}'),
    ('INFO:root:received event {"type": "push"}', "INFO", 'root:received event {"type": "push"}'),
    ("2026-12-03 10:15:04 WARN retrying {}", "WARN", "retrying {}"),
    ('sending notification {"message": "hi"}', None, 'sending notification {"message": "hi"}'),
])
def test_a_trailing_json_object_is_context_not_the_line(line, level, template):
    assert levels([line]) == [(level, template)]


def test_masking_is_linear_on_dots_and_hex_runs():
    rng = random.Random(8)
    shapes = ["Downloading " + "." * 200000 + " done", "a." * 100000, ".1" * 100000,
              "".join(rng.choice("abcdef.:") for _ in range(400000)), "::ffff:1." * 20000]
    for shape in shapes:
        started = time.perf_counter()
        mask(shape)
        assert time.perf_counter() - started < 10.0, shape[:20]


@pytest.mark.parametrize("line, fields", [
    ('{"msg":"request done","status":1e999}', ()),
    ('{"msg":"request done","code":NaN}', ()),
    ('{"msg":"m","tenant":Infinity}', ("tenant",)),
])
def test_non_finite_json_numbers_do_not_crash(line, fields):
    (pattern,) = PatternMiner(fields=fields).feed([line]).patterns()
    assert pattern.count == 1


@pytest.mark.parametrize("lines, expected", [
    (["login succeeded"] * 500 + ["login failed", "login v2"],
     {"login succeeded": 500, "login failed": 1, "login v2": 1}),
    (["sync with peer ok"] * 300 + ["sync with peer failed", "sync with peer http2"],
     {"sync with peer ok": 300, "sync with peer failed": 1, "sync with peer http2": 1}),
    (["job step1"] + ["job started"] * 300 + ["job crashed"],
     {"job step1": 1, "job started": 300, "job crashed": 1}),
])
def test_a_word_with_a_digit_does_not_undo_the_per_value_rows(lines, expected):
    assert group(lines) == expected


def test_a_line_that_repeats_sparsely_among_free_text_gets_its_row():
    rng = random.Random(6)
    words = ["".join(rng.choice("klmnopqrstuvwxyz") for _ in range(6)) for _ in range(4000)]
    lines = []
    for i in range(20000):
        if i % 700 == 0:
            lines.append("job nightly backup failed on host alpha")
        lines.append("job " + " ".join(rng.choice(words) for _ in range(6)))
    found = group(lines)
    assert found["job nightly backup failed on host alpha"] >= 27
    assert sum(found.values()) == len(lines)


def test_one_off_lines_with_a_code_keep_the_code_in_the_catch_all():
    rng = random.Random(7)
    words = ["".join(rng.choice("klmnopqrstuvwxyz") for _ in range(6)) for _ in range(4000)]
    lines = ["req %s status=%d" % (" ".join(rng.choice(words) for _ in range(6)),
                                    rng.choice([200, 200, 200, 404, 500])) for _ in range(6000)]
    started = time.perf_counter()
    miner = PatternMiner().feed(lines)
    patterns = miner.patterns()
    assert time.perf_counter() - started < 20
    catch_alls = {p.template: p.count for p in patterns if p.catch_all}
    assert set(catch_alls) == {"req <*> <*> <*> <*> <*> <*> status=%d" % code for code in (200, 404, 500)}
    assert sum(p.count for p in patterns) == len(lines)
    assert len(patterns) < 1200


def test_json_output_is_valid_on_an_ascii_terminal(tmp_path):
    path = tmp_path / "utf8.log"
    path.write_bytes("caf\u00e9 opened by user 5\n".encode())
    done = subprocess.run([sys.executable, "-m", "logboil", "--json", str(path)], capture_output=True,
                          timeout=60, env=dict(os.environ, PYTHONIOENCODING="ascii"))
    assert done.returncode == 0
    assert json.loads(done.stdout)["results"][0]["template"] == "caf\u00e9 opened by user <NUM>"


def test_access_log_status_is_kept_for_any_method():
    line = '203.0.113.9 - - [03/Dec/2026:10:15:02 +0000] "%s" %d 0 "-" "-"'
    lines = [line % ("PROPFIND /dav HTTP/1.1", 207)] * 5 + [line % ("PROPFIND /dav HTTP/1.1", 500),
                                                             line % ("CONNECT example.com:443 HTTP/1.1", 600)]
    assert group(lines) == {"PROPFIND /dav 207": 5, "PROPFIND /dav 500": 1,
                           "CONNECT example.com:<NUM> 600": 1}


def test_an_application_line_with_a_quoted_request_keeps_its_text():
    line = 'app worker 3 [pool-1] "GET /health" 500 upstream timed out after 30s'
    (pattern,) = PatternMiner().feed([line]).patterns()
    assert pattern.template == 'app worker <NUM> [pool-<NUM>] "GET /health" 500 upstream timed out after <NUM>s'
    assert pattern.first_seen is None


@pytest.mark.parametrize("line", [
    "received ERROR response from upstream",
    "sending ALERT to pager",
    "10:15:02 error rate is 5%",
    "2026-12-03 10:15:02 info page loaded",
    "gcc -o DEBUG/main.o main.c",
    "F2026 10:15:02 fan speed",
    "Request failed (error)",
])
def test_more_prose_that_is_not_a_level(line):
    ((level, _),) = levels([line])
    assert level is None


def test_a_level_glued_to_other_fields_keeps_the_fields():
    assert levels(["level=error,code=5,msg=disk_full on sda"]) == [("ERROR", "code=5,msg=disk_full on sda")]


def test_variants_one_merges_at_least_as_much_as_two():
    lines = ["alice left", "bob left", "carol left"]
    assert group(lines, variants=1) == group(lines, variants=2) == {"<*> left": 3}


def test_a_time_under_an_ordinary_key_is_not_when_the_line_was_logged():
    (pattern,) = PatternMiner().feed(["start=10:15:02 end=10:15:09 job=5"]).patterns()
    assert pattern.first_seen is None


def test_swept_clusters_are_released():
    rng = random.Random(9)
    words = ["".join(rng.choice("klmnopqrstuvwxyz") for _ in range(6)) for _ in range(4000)]
    miner = PatternMiner()
    miner.feed("note " + " ".join(rng.choice(words) for _ in range(30)) for _ in range(5000))
    assert len(miner._clusters) < 1100
    assert all(row.cluster is None for row in miner._cache.values() if getattr(row, "dead", False))


# -- final confirmation round ------------------------------------------------

@pytest.mark.parametrize("line, level", [
    ("2026-12-03 10:15:02 worker ERROR connection lost", "ERROR"),
    ("2026-12-03 10:15:02 root WARNING disk almost full", "WARN"),
    ("Dec  3 10:15:02 myhost myapp[123]: WARNING disk almost full", "WARN"),
    ("npm WARN deprecated foo@1.0.0", "WARN"),
    ("2026-12-03 10:15:02 sending ALERT to pager", None),
    ("worker ERROR without a timestamp", None),
])
def test_a_bare_level_after_a_logger_name_or_syslog_tag(line, level):
    ((found, _),) = levels([line])
    assert found == level


def test_many_rare_values_are_not_listed_one_by_one():
    rng = random.Random(10)
    lines = ["task done"] * 10000
    lines += ["task " + "".join(rng.choice("klmnopqrst") for _ in range(7)) for _ in range(25)]
    assert group(lines) == {"task done": 10000, "task <*>": 25}

    few = ["task done"] * 10000 + ["task stalled", "task orphaned"]
    assert group(few) == {"task done": 10000, "task stalled": 1, "task orphaned": 1}


def test_message_less_json_after_a_pure_wrapper_prefix():
    line = '2026-12-03T10:15:02Z {"level":"error","status":500,"path":"/x"}'
    assert levels([line]) == [("ERROR", "status=500 path=/x")]


@pytest.mark.parametrize("line, template", [
    ('10:15:02 webhook received {"event": "push", "repo": "x"}',
     'webhook received {"event": "push", "repo": "x"}'),
    ('2026-12-03 10:15:02 payment declined {"message": "card expired", "order": 5}',
     'payment declined {"message": "card expired", "order": <NUM>}'),
])
def test_words_before_a_json_object_are_the_message(line, template):
    assert levels([line]) == [(None, template)]


def test_tie_order_is_level_then_alarm_words():
    lines = ["cache warmed", "disk failed", "INFO started", "WARN slow",
             "connection refused by peer", "ERROR boom", "user logged in", "WARN upload failed"]
    order = [(p.level, p.template) for p in PatternMiner().feed(lines).patterns()]
    assert order == [("ERROR", "boom"), (None, "disk failed"), (None, "connection refused by peer"),
                     ("WARN", "upload failed"), ("WARN", "slow"), ("INFO", "started"),
                     (None, "cache warmed"), (None, "user logged in")]


# -- release check -----------------------------------------------------------

@pytest.mark.parametrize("line, template", [
    ('10:15:02 [worker] failed: {"order": 5}', '[worker] failed: {"order": <NUM>}'),
    ('2026-12-03 10:15:02 Response: {"status": "ok", "items": 3}', 'Response: {"status": "ok", "items": <NUM>}'),
    ('POST /v1/hook 500 {"message":"hook done"}', 'POST /v1/hook 500 {"message":"hook done"}'),
    ('2026-12-03 10:15:02 payment-failed: retrying-soon {"order": 5}',
     'payment-failed: retrying-soon {"order": <NUM>}'),
    ('user_id=42 login_failed {"ip": "10.0.0.1"}', 'user_id=<NUM> login_failed {"ip": "<IP>"}'),
    ('2026-12-03 10:15:02 Request failed: {"message": "bad gateway"}', 'Request failed: {"message": "bad gateway"}'),
    ('retry=3 backoff=2s {"msg":"x"}', 'retry=<NUM> backoff=<NUM>s {"msg":"x"}'),
    ('service | {"order": 5}', "order=<NUM>"),
    ('api-7f9c-x2x9z api {"order": 5}', 'api-7f9c-x2x9z api {"order": <NUM>}'),
    ('api-7f9c-x2x9z api {"msg": "ready"}', "ready"),
    ('web-1  | {"msg": "ready"}', "ready"),
])
def test_what_counts_as_a_wrapper_before_json(line, template):
    ((_, found),) = levels([line])
    assert found == template


def test_text_before_json_keeps_outcomes_and_codes_apart():
    lines = ['10:15:02 [worker] failed: {"order": 5}', '10:15:03 [worker] failed: {"order": 6}',
             '10:15:04 [worker] started: {"order": 7}',
             'POST /v1/hook 500 {"message":"hook done"}', 'POST /v1/hook 200 {"message":"hook done"}']
    assert group(lines) == {
        '[worker] failed: {"order": <NUM>}': 2, '[worker] started: {"order": <NUM>}': 1,
        'POST /v1/hook 500 {"message":"hook done"}': 1, 'POST /v1/hook 200 {"message":"hook done"}': 1}


def test_container_runtime_lines_are_unwrapped():
    line = '2026-12-03T10:15:02.123456789Z stdout F {"level":"error","msg":"cri line"}'
    (pattern,) = PatternMiner().feed([line]).patterns()
    assert (pattern.level, pattern.template, pattern.first_seen) == (
        "ERROR", "cri line", "2026-12-03T10:15:02.123456789Z")


@pytest.mark.parametrize("line", [
    "Set log level to: DEBUG for module auth",
    "Total: ERROR 0 WARNING 3",
    "2026-12-03 10:15:02 status of job 7 is: WARNING ignored by policy",
    "changing level from: INFO to: DEBUG",
])
def test_a_colon_in_a_sentence_is_not_a_syslog_tag(line):
    ((level, _),) = levels([line])
    assert level is None


@pytest.mark.parametrize("line, level, template", [
    ("2026-12-03T10:15:02Z [info     ] request served", "INFO", "request served"),
    ("2026-12-03 10:15:02 [INFO ] request served", "INFO", "request served"),
    ("[2026-12-03T10:15:02,123][WARN ][o.e.c.r.a.DiskThresholdMonitor] [node-1] high disk watermark",
     "WARN", "[o.e.c.r.a.DiskThresholdMonitor] [node-<NUM>] high disk watermark"),
    ("[2026-12-03 10:15:02] production.ERROR: Uncaught exception", "ERROR", "production Uncaught exception"),
    ("[03-Dec-2026 10:15:02 UTC] PHP Warning:  Undefined variable $x in /app/a.php on line 3", "WARN",
     "PHP Undefined variable $x in /app/a.php on line <NUM>"),
    ("[03-Dec-2026 10:15:02 UTC] PHP Fatal error:  Uncaught Exception", "FATAL", "PHP Uncaught Exception"),
    ("npm warn deprecated foo@1.0.0", "WARN", "npm deprecated foo@<NUM>"),
    ("npm error code E404", "ERROR", "npm code E404"),
    ("03-Dec-2026 10:15:02.123 SEVERE [main] org.apache.catalina.startup.Catalina.start failed", "ERROR",
     "[main] org.apache.catalina.startup.Catalina.start failed"),
    ("Dec  3 10:15:02 web1 CRON[4242]: ERROR bad minute", "ERROR", "web1 CRON[<NUM>]: bad minute"),
])
def test_more_level_formats(line, level, template):
    assert levels([line]) == [(level, template)]


def test_stdin_named_twice_is_read_once():
    done = subprocess.run([sys.executable, "-m", "logboil", "--compact", "-", "-"], input="x 1\nx 2\n",
                          capture_output=True, text=True, timeout=60)
    assert (done.returncode, done.stdout, done.stderr) == (0, "2 x <NUM> @1\n", "")


def test_files_are_closed(tmp_path):
    plain = tmp_path / "a.log"
    plain.write_text("job 1 done\n")
    packed = tmp_path / "b.gz"
    with gzip.open(packed, "wt") as handle:
        handle.write("job 2 done\n")
    done = subprocess.run([sys.executable, "-X", "dev", "-W", "error", "-m", "logboil", "--compact",
                           str(plain), str(packed)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and "ResourceWarning" not in done.stderr, done.stderr
