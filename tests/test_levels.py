import pytest

from logboil.levels import normalise_level, parse_level_arg, pop_level


@pytest.mark.parametrize("line, level, rest", [
    ("INFO starting up", "INFO", "starting up"),
    ("[ERROR] disk full", "ERROR", "disk full"),
    ("[error] disk full", "ERROR", "disk full"),
    ("WARN: low memory", "WARN", "low memory"),
    ("WARNING low memory", "WARN", "low memory"),
    ("Error: cannot open file", "ERROR", "cannot open file"),
    ("fatal: not a git repository", "FATAL", "not a git repository"),
    ("warning: unused variable x", "WARN", "unused variable x"),
    ("[main] CRITICAL core dumped", "FATAL", "[main] core dumped"),
    ("level=error msg=boom", "ERROR", "msg=boom"),
    ('ts=1 level="warn" msg=x', "WARN", "ts=1 msg=x"),
    ("ERROR:root:boom happened", "ERROR", "root:boom happened"),
    ("[<TS> ERR] short form", "ERROR", "[<TS> short form"),
])
def test_level_is_found_and_removed(line, level, rest):
    tokens = line.split()
    assert pop_level(tokens) == level
    assert " ".join(tokens) == rest


@pytest.mark.parametrize("line", [
    "user alert sent to ops",
    "an error occurred while saving",
    "an error: the disk is full",
    "fine tuning finished",
    "the job finally said INFO far too late",
    "Traceback (most recent call last):",
])
def test_prose_is_not_mistaken_for_a_level(line):
    tokens = line.split()
    assert pop_level(tokens) is None
    assert " ".join(tokens) == line


@pytest.mark.parametrize("value, expected", [
    ("info", "INFO"), ("Warning", "WARN"), ("CRITICAL", "FATAL"), ("nope", None),
    (10, "TRACE"), (20, "DEBUG"), (30, "INFO"), (40, "WARN"), (50, "ERROR"), (60, "FATAL"),
    (3, "ERROR"), (6, "INFO"), (None, None), (True, None),
])
def test_structured_levels_are_normalised(value, expected):
    assert normalise_level(value) == expected


def test_level_argument():
    assert parse_level_arg("warn") == "WARN"
    assert parse_level_arg("Warning") == "WARN"
    with pytest.raises(ValueError):
        parse_level_arg("loud")
