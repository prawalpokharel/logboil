import random

import pytest

from logboil import PatternMiner


def group(lines, **options):
    miner = PatternMiner(**options).feed(lines)
    return miner, {p.template: p for p in miner.patterns()}


def test_known_templates_are_recovered():
    rng = random.Random(7)
    lines = []
    expected = {
        "INFO|Accepted connection from <IP>:<NUM>": 400,
        "INFO|Request <UUID> finished in <NUM>ms": 300,
        "WARN|Queue depth <NUM> exceeds limit <NUM>": 40,
        "ERROR|Failed to write block <HEX> to disk": 5,
        "DEBUG|Cache hit for key user:<NUM>": None,
        "DEBUG|Cache miss for key user:<NUM>": None,
    }
    for _ in range(400):
        lines.append("2026-12-01T10:%02d:%02dZ INFO Accepted connection from 10.%d.%d.%d:%d" % (
            rng.randrange(60), rng.randrange(60), rng.randrange(256), rng.randrange(256),
            rng.randrange(256), rng.randrange(1024, 65535)))
    for _ in range(300):
        uuid = "%08x-%04x-%04x-%04x-%012x" % (
            rng.getrandbits(32), rng.getrandbits(16), rng.getrandbits(16),
            rng.getrandbits(16), rng.getrandbits(48))
        lines.append("2026-12-01T10:00:00Z INFO Request %s finished in %dms" % (uuid, rng.randrange(900)))
    for _ in range(40):
        lines.append("2026-12-01T10:00:00Z WARN Queue depth %d exceeds limit %d" % (
            rng.randrange(1000, 9999), 1000))
    for _ in range(5):
        lines.append("2026-12-01T10:00:00Z ERROR Failed to write block %s to disk" % (
            "%04xab12" % rng.getrandbits(16)))
    for _ in range(200):
        lines.append("2026-12-01T10:00:00Z DEBUG Cache %s for key user:%d" % (
            rng.choice(["hit", "miss"]), rng.randrange(100000)))
    rng.shuffle(lines)

    miner, found = group(lines)
    got = {"%s|%s" % (p.level, template): p.count for template, p in found.items()}
    assert set(got) == set(expected)
    assert all(got[key] == count for key, count in expected.items() if count is not None)
    assert got["DEBUG|Cache hit for key user:<NUM>"] + got["DEBUG|Cache miss for key user:<NUM>"] == 200
    assert miner.lines == len(lines)


NAMES = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"]


def test_a_word_with_few_values_keeps_one_row_per_value():
    _, found = group(["User alice logged in", "User bob logged in", "User alice logged in"])
    assert {template: p.count for template, p in found.items()} == {
        "User alice logged in": 2, "User bob logged in": 1}


def test_a_word_with_many_values_becomes_a_wildcard():
    lines = ["User %s logged in" % name for name in NAMES]
    _, found = group(lines)
    assert {template: p.count for template, p in found.items()} == {"User <*> logged in": 10}

    _, seven = group(lines[:7])
    assert len(seven) == 7
    _, eight = group(lines[:8])
    assert list(eight) == ["User <*> logged in"]


def test_variants_sets_where_a_word_becomes_a_wildcard():
    lines = ["User alice logged in", "User bob logged in", "User carol logged in"]
    _, eager = group(lines, variants=2)
    assert list(eager) == ["User <*> logged in"]
    _, at_three = group(lines, variants=3)
    assert list(at_three) == ["User <*> logged in"]
    _, patient = group(lines, variants=4)
    assert len(patient) == 3


def test_opposite_outcomes_are_not_merged():
    lines = ["sshd[%d]: Failed password for root from 198.51.100.%d port %d ssh2" % (
        4000 + i, i % 250, 50000 + i) for i in range(1500)]
    lines.insert(900, "sshd[40112]: Accepted password for root from 198.51.100.23 port 50022 ssh2")
    miner, found = group(lines)
    assert {template: p.count for template, p in found.items()} == {
        "sshd[<NUM>]: Failed password for root from <IP> port <NUM> ssh2": 1500,
        "sshd[<NUM>]: Accepted password for root from <IP> port <NUM> ssh2": 1,
    }
    rarest = miner.patterns()[0]
    assert rarest.template.startswith("sshd[<NUM>]: Accepted") and rarest.line == 901


def test_an_outcome_word_survives_next_to_a_real_variable():
    lines = []
    for i, name in enumerate(NAMES * 3):
        lines.append("job %s %s" % (name, "failed" if i == 17 else "finished"))
    _, found = group(lines)
    assert {template: p.count for template, p in found.items()} == {
        "job <*> finished": 29, "job heidi failed": 1}


def test_merged_rows_keep_their_counts_times_and_first_example():
    lines = ["2026-12-01T09:00:%02dZ User %s logged in" % (i, name) for i, name in enumerate(NAMES)]
    lines += ["2026-12-01T09:01:00Z User alice logged in"] * 2
    miner = PatternMiner(examples=2).feed(lines)
    (pattern,) = miner.patterns()
    assert pattern.template == "User <*> logged in"
    assert pattern.count == 12
    assert pattern.first_seen == "2026-12-01T09:00:00Z"
    assert pattern.last_seen == "2026-12-01T09:01:00Z"
    assert pattern.examples == lines[:2]
    assert pattern.line == 1


def test_too_many_combinations_gives_up_on_the_widest_word():
    lines = ["sync %s to %s" % (a, b) for a in NAMES[:6] for b in ("east", "west", "north")]
    miner = PatternMiner(max_rows=10).feed(lines)
    found = {p.template: p.count for p in miner.patterns()}
    assert found == {"sync <*> to east": 6, "sync <*> to west": 6, "sync <*> to north": 6}


def test_first_line_position_is_recorded():
    miner = PatternMiner()
    miner.feed(["", "job 1 done", "disk full", "job 2 done"])
    miner.start_source("b.log")
    miner.feed(["job 3 done", "fan failed"])
    where = {p.template: (p.source, p.line) for p in miner.patterns()}
    assert where == {"job <NUM> done": (None, 2), "disk full": (None, 3), "fan failed": ("b.log", 2)}


def test_a_line_that_is_only_a_level():
    miner = PatternMiner().feed(["ERROR", "ERROR", "[WARN]"])
    assert sorted((p.level, p.template, p.count) for p in miner.patterns()) == [
        ("ERROR", "ERROR", 2), ("WARN", "[WARN]", 1)]


def test_different_leading_words_stay_apart():
    _, found = group(["Starting service billing", "Stopping service billing"])
    assert set(found) == {"Starting service billing", "Stopping service billing"}


def test_a_first_token_with_many_values_is_merged_at_the_end():
    lines = ["%s logged out" % name for name in NAMES]
    _, found = group(lines)
    assert list(found) == ["<*> logged out"]
    assert found["<*> logged out"].count == len(NAMES)

    _, few = group(lines[:7])
    assert len(few) == 7
    _, eager = group(lines[:2], variants=1)
    assert list(eager) == ["<*> logged out"]


def test_few_distinct_first_tokens_are_not_merged():
    lines = ["Starting worker pool", "Stopping worker pool", "Restarting worker pool"]
    _, found = group(lines)
    assert len(found) == 3


def test_levels_never_share_a_pattern():
    miner, _ = group(["INFO disk check finished", "ERROR disk check finished"])
    assert sorted((p.level, p.template) for p in miner.patterns()) == [
        ("ERROR", "disk check finished"), ("INFO", "disk check finished")]


def test_status_codes_never_merge_even_at_threshold_zero():
    lines = ["GET /api/items/%d 200 %dms" % (i, i) for i in range(50)]
    lines.append("GET /api/items/7 500 3ms")
    _, found = group(lines, threshold=0.0)
    assert found["GET /api/items/<NUM> 200 <NUM>ms"].count == 50
    assert found["GET /api/items/<NUM> 500 <NUM>ms"].count == 1


def test_key_value_tokens_keep_their_key():
    two = ["user=alice action=login ok", "user=bob action=login ok"]
    _, found = group(two)
    assert set(found) == set(two)
    _, found = group(["user=%s action=login ok" % name for name in NAMES])
    assert list(found) == ["user=<*> action=login ok"]


def test_wildcards_keep_shared_prefix_and_trailing_punctuation():
    _, found = group([
        "pod api-7d9f8b6c5-x2x9z ready",
        "pod api-7d9f8b6c5-ab3de ready",
        "pod api-7d9f8b6c5-q8w1e ready",
    ])
    assert list(found) == ["pod api-<HEX>-<*> ready"]

    _, found = group(["saved (%s), done" % name for name in NAMES])
    assert list(found) == ["saved (<*>), done"]


def test_threshold_controls_how_readily_lines_merge():
    lines = ["Sync alpha beta gamma", "Sync alpha delta epsilon"]
    _, loose = group(lines, threshold=0.5, variants=2)
    _, strict = group(lines, threshold=0.9, variants=2)
    assert list(loose) == ["Sync alpha <*> <*>"]
    assert len(strict) == 2


def test_a_wildcard_template_cannot_swallow_unrelated_lines():
    lines = ["Sync alpha beta", "Sync gamma beta", "Sync delta other", "Sync one two"]
    _, found = group(lines)
    assert set(found) == set(lines)


def test_leading_timestamp_is_stripped_and_tracked():
    lines = [
        "2026-12-01T09:00:00Z INFO job 1 done",
        "2026-12-01T09:05:00Z INFO job 2 done",
        "2026-12-01T09:09:00Z INFO job 3 done",
    ]
    _, found = group(lines, examples=2)
    pattern = found["job <NUM> done"]
    assert pattern.level == "INFO"
    assert pattern.first_seen == "2026-12-01T09:00:00Z"
    assert pattern.last_seen == "2026-12-01T09:09:00Z"
    assert pattern.examples == lines[:2]


def test_order_is_rarest_first_then_most_severe():
    lines = ["INFO tick"] * 5 + ["DEBUG rare debug line", "ERROR rare error line", "WARN twice"] + ["WARN twice"]
    miner = PatternMiner().feed(lines)
    assert [(p.count, p.level) for p in miner.patterns()] == [
        (1, "ERROR"), (1, "DEBUG"), (2, "WARN"), (5, "INFO")]
    assert [(p.count, p.level) for p in miner.patterns(top=True)] == [
        (5, "INFO"), (2, "WARN"), (1, "ERROR"), (1, "DEBUG")]


def test_min_level_filters_and_counts_what_it_dropped():
    lines = ["INFO a b", "DEBUG c d", "WARN e f", "ERROR g h", "no level here", "FATAL i j"]
    miner = PatternMiner(min_level="WARN").feed(lines)
    assert sorted(p.level for p in miner.patterns()) == ["ERROR", "FATAL", "WARN"]
    assert (miner.lines, miner.below_level, miner.no_level) == (3, 2, 1)

    kept = PatternMiner(min_level="WARN", keep_unleveled=True).feed(lines)
    assert kept.lines == 4 and kept.no_level == 0


def test_dropped_lines_are_counted_on_every_repeat():
    miner = PatternMiner(min_level="ERROR").feed(["INFO same line"] * 10 + ["plain line"] * 4)
    assert (miner.lines, miner.below_level, miner.no_level) == (0, 10, 4)


def test_blank_lines_are_ignored():
    miner = PatternMiner().feed(["", "   ", "\n", "real line"])
    assert (miner.lines, miner.blank) == (1, 3)


def test_input_is_consumed_lazily_and_a_tiny_cache_changes_nothing():
    def stream():
        for i in range(2000):
            yield "INFO worker %d finished batch %d\n" % (i % 7, i)
            yield "WARN retry %d for host db-%d\n" % (i % 3, i % 5)

    small = PatternMiner(cache_size=2).feed(stream())
    large = PatternMiner().feed(stream())
    as_set = lambda miner: {(p.level, p.template, p.count) for p in miner.patterns()}
    assert as_set(small) == as_set(large) == {
        ("INFO", "worker <NUM> finished batch <NUM>", 2000),
        ("WARN", "retry <NUM> for host db-<NUM>", 2000),
    }


def test_patterns_can_be_read_mid_stream():
    miner = PatternMiner()
    miner.feed("%s signed in" % name for name in "abcdefgh")
    assert [p.count for p in miner.patterns()] == [8]
    miner.add("z signed in")
    assert [p.count for p in miner.patterns()] == [9]
    miner.feed(["a signed in"] * 3)
    assert [p.count for p in miner.patterns()] == [12]


def test_bad_arguments_are_rejected():
    with pytest.raises(ValueError):
        PatternMiner(threshold=1.5)
    with pytest.raises(ValueError):
        PatternMiner(min_level="LOUD")
    with pytest.raises(ValueError):
        PatternMiner(variants=0)


def test_a_shared_variable_does_not_make_two_messages_alike():
    lines = []
    for i in range(20):
        uuid = "%08x-0000-4000-8000-%012x" % (i, i)
        lines.append("INFO [queue] job %s started on worker-%d" % (uuid, i % 4))
        lines.append("INFO [queue] job %s finished in %dms" % (uuid, 100 + i))
    _, found = group(lines)
    assert {template: p.count for template, p in found.items()} == {
        "[queue] job <UUID> started on worker-<NUM>": 20,
        "[queue] job <UUID> finished in <NUM>ms": 20,
    }


def test_lines_made_only_of_variables_group_together():
    _, found = group(["4821 10.0.0.1", "77 10.0.0.2", "903 10.9.9.9"])
    assert {template: p.count for template, p in found.items()} == {"<NUM> <IP>": 3}


def test_unrepeatable_free_text_goes_to_a_catch_all_row():
    rng = random.Random(3)
    words = ["".join(rng.choice("klmnopqrst") for _ in range(6)) for _ in range(500)]
    lines = ["search " + " ".join(rng.choice(words) for _ in range(5)) for _ in range(300)]
    miner = PatternMiner(max_bucket=20).feed(lines)
    patterns = miner.patterns()
    catch_all = [p for p in patterns if p.catch_all]
    assert len(catch_all) == 1 and 21 <= len(patterns) <= 30
    assert catch_all[0].template == "search <*> <*> <*> <*> <*>"
    assert catch_all[0].count >= 260
    assert sum(p.count for p in patterns) == len(lines)
    assert catch_all[0].to_dict()["catch_all"] is True


def test_one_name_with_a_digit_does_not_hide_its_neighbours():
    flags = ["new_nav", "dark_mode", "csv_v2", "disable_auth"]
    lines = ['level=info msg="feature flag changed" flag=%s value=true' % flag for flag in flags]
    _, found = group(lines)
    assert set(found) == {'msg="feature flag changed" flag=%s value=true' % flag for flag in flags}

    _, found = group(["backup to gcs finished"] * 3 + ["backup to s3 finished"])
    assert {t: p.count for t, p in found.items()} == {
        "backup to gcs finished": 3, "backup to s3 finished": 1}

    _, found = group(["GET /api/v3/search ok", "GET /api/v3/orders ok", "GET /api/v3/search ok"])
    assert {t: p.count for t, p in found.items()} == {
        "GET /api/v3/search ok": 2, "GET /api/v3/orders ok": 1}


def test_tokens_that_differ_like_ids_are_a_variable_at_once():
    _, found = group(["link eth0 up", "link eth1 up", "session x2x9z closed", "session ab3de closed"])
    assert {t: p.count for t, p in found.items()} == {"link <*> up": 2, "session <*> closed": 2}


def test_a_rare_value_of_a_wide_word_keeps_its_row():
    states = ["created", "queued", "approved", "settled", "refunded", "voided", "expired", "captured"]
    lines = []
    for i in range(1600):
        lines.append("INFO refund %d state %s" % (1000 + i, states[i % len(states)]))
    lines.insert(1200, "INFO refund 9999 state chargeback_fraud")
    miner, found = group(lines)
    assert {t: p.count for t, p in found.items()} == {
        "refund <NUM> state <*>": 1600, "refund <NUM> state chargeback_fraud": 1}
    assert miner.patterns()[0].template == "refund <NUM> state chargeback_fraud"


def test_rows_of_one_message_are_capped():
    hosts = ["alpha", "bravo", "charlie", "delta", "echo"]
    causes = ["refused", "reset", "closed", "dropped"]
    lines = ["webhook to %s failed: connection %s" % (h, c) for h in hosts for c in causes] * 3
    miner = PatternMiner().feed(lines)
    patterns = miner.patterns()
    assert len(patterns) <= 12
    assert sum(p.count for p in patterns) == len(lines)
    assert {p.template for p in patterns} == {"webhook to <*> failed: connection %s" % c for c in causes}

    assert len(PatternMiner(max_display=100).feed(lines).patterns()) == 20


def test_alarming_one_offs_sort_before_routine_ones():
    lines = ["cron job tidy finished", "session opened for user deploy",
             "nvme nvme0: I/O 412 QID 7 timeout, aborting", "rotated 3 files",
             "www-data : user NOT in sudoers", "INFO routine line"]
    order = [p.template for p in PatternMiner().feed(lines).patterns()]
    assert order[:2] == ["nvme nvme0: I/O <NUM> QID <NUM> timeout, aborting",
                         "www-data : user NOT in sudoers"]
    assert order[2] == "routine line"   # a level still outranks no level


def test_stack_frames_with_long_names_are_not_cut_into_one_row():
    frames = [
        "\tat com.example.shop.report.CsvExporter.export(CsvExporter.java:88)",
        "\tat org.apache.catalina.core.StandardWrapperValve.invoke(StandardWrapperValve.java:167)",
        "\tat java.base/java.lang.Thread.run(Thread.java:1583)",
    ]
    _, found = group(frames)
    assert len(found) == 3


def test_examples_come_from_the_earliest_lines():
    lines = ["User %s logged in" % name for name in NAMES] + ["User alice logged in"]
    (pattern,) = PatternMiner(examples=3).feed(lines).patterns()
    assert pattern.examples == lines[:3]


def test_a_rare_variant_of_a_busy_message_sorts_before_unrelated_one_offs():
    lines = ["tidy job alpha ran", "sshd: Accepted password for admin from 203.0.113.50",
             "mount of scratch disk done"]
    lines += ["sshd: Failed password for root from 198.51.100.%d" % (i % 250) for i in range(500)]
    order = [p.template for p in PatternMiner().feed(lines).patterns()]
    assert order[0] == "sshd: Accepted password for admin from <IP>"
