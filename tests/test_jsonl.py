import json

from logboil import PatternMiner


def patterns(lines, **options):
    return PatternMiner(**options).feed(lines).patterns()


def test_groups_on_the_message_field():
    lines = [json.dumps({"timestamp": "2026-12-01T09:00:0%dZ" % i, "level": "info",
                         "msg": "user %d logged in" % (100 + i), "pid": 4000 + i})
             for i in range(5)]
    (pattern,) = patterns(lines)
    assert pattern.template == "user <NUM> logged in"
    assert pattern.level == "INFO"
    assert pattern.count == 5
    assert pattern.first_seen == "2026-12-01T09:00:00Z"
    assert pattern.last_seen == "2026-12-01T09:00:04Z"
    assert pattern.examples == [lines[0]]


def test_numeric_level_and_epoch_time():
    line = json.dumps({"time": 1796292000123, "level": 50, "msg": "db connection lost"})
    (pattern,) = patterns([line])
    assert pattern.level == "ERROR"
    assert pattern.first_seen == "2026-12-03T10:00:00Z"


def test_level_field_keeps_same_message_apart():
    lines = [json.dumps({"level": "info", "message": "cache rebuilt"}),
             json.dumps({"level": "error", "message": "cache rebuilt"})]
    assert sorted(p.level for p in patterns(lines)) == ["ERROR", "INFO"]


def test_level_inside_the_message_is_used_when_no_field_has_one():
    line = json.dumps({"log": "2026-12-01T09:00:00Z WARN disk at 91%\n", "stream": "stdout"})
    (pattern,) = patterns([line])
    assert (pattern.level, pattern.template) == ("WARN", "disk at <NUM>%")


def test_object_without_a_message_is_grouped_as_key_value_pairs():
    lines = [json.dumps({"level": "info", "user_id": i, "action": "login", "ms": i * 3})
             for i in range(1, 6)]
    (pattern,) = patterns(lines)
    assert pattern.template == "user_id=<NUM> action=login ms=<NUM>"
    assert pattern.count == 5


def test_broken_json_is_treated_as_text():
    lines = ["{not json at all 1", "{not json at all 2"]
    (pattern,) = patterns(lines)
    assert pattern.template == "{not json at all <NUM>"
    assert pattern.count == 2


def test_json_and_plain_lines_can_be_mixed():
    lines = [json.dumps({"level": "error", "msg": "payment 17 failed"}),
             "2026-12-01T09:00:00Z ERROR payment 18 failed",
             "[]",
             "42"]
    found = {p.template: p.count for p in patterns(lines)}
    assert found == {"payment <NUM> failed": 2, "[]": 1, "<NUM>": 1}


def test_status_and_error_fields_join_the_template():
    lines = [
        json.dumps({"level": 30, "msg": "request completed", "res": {"statusCode": 200}}),
        json.dumps({"level": 30, "msg": "request completed", "res": {"statusCode": 200}}),
        json.dumps({"level": 30, "msg": "request completed", "res": {"statusCode": 500}}),
        json.dumps({"level": 50, "msg": "upstream request failed",
                    "err": {"code": "ETIMEDOUT", "message": "timed out after 3000 ms"}}),
        json.dumps({"level": 50, "msg": "upstream request failed",
                    "err": {"code": "ECONNREFUSED", "message": "connect ECONNREFUSED 10.96.14.7:5432"}}),
    ]
    found = {(p.level, p.template): p.count for p in patterns(lines)}
    assert found == {
        ("INFO", "request completed status=200"): 2,
        ("INFO", "request completed status=500"): 1,
        ("ERROR", "upstream request failed code=ETIMEDOUT"): 1,
        ("ERROR", "upstream request failed code=ECONNREFUSED"): 1,
    }


def test_structured_field_values_are_not_added():
    lines = [json.dumps({"msg": "saved", "status": {"a": 1}, "code": [1, 2]}),
             json.dumps({"msg": "saved", "error": None, "code": None})]
    (pattern,) = patterns(lines)
    assert (pattern.template, pattern.count) == ("saved", 2)


def test_the_cause_of_an_error_joins_the_template():
    routine = json.dumps({"level": "error", "msg": "failed to process event",
                          "error": "context deadline exceeded"})
    expired = json.dumps({"level": "error", "msg": "failed to process event",
                          "error": "x509: certificate has expired or is not yet valid: current time "
                                   "2026-12-02T11:00:00Z is after 2026-12-01T23:59:59Z"})
    found = {p.template: p.count for p in patterns([routine] * 40 + [expired])}
    assert found == {
        "failed to process event error=context deadline exceeded": 40,
        "failed to process event error=x509: certificate has expired or is not yet": 1,
    }


def test_a_traceback_field_is_reduced_to_its_last_line():
    trace = ("Traceback (most recent call last):\n  File \"/app/billing/fees.py\", line 41, in split_fee\n"
             "    share = total / len(parties)\nZeroDivisionError: division by zero")
    line = json.dumps({"event": "unhandled exception", "level": "error", "exception": trace})
    (pattern,) = patterns([line])
    assert pattern.template == "unhandled exception error=ZeroDivisionError: division by zero"


def test_requested_fields_with_spaces_are_cut_not_dropped():
    line = json.dumps({"msg": "call failed", "grpc": {"code": "Unavailable"},
                       "detail": "upstream connect error or disconnect/reset before headers were sent"})
    (pattern,) = patterns([line], fields=("grpc.code", "detail"))
    assert pattern.template == ("call failed code=Unavailable "
                                "detail=upstream connect error or disconnect/reset before headers were")


def test_extra_fields_can_be_requested():
    lines = [json.dumps({"msg": "cache rebuilt", "tenant": "acme", "meta": {"region": "eu"}}),
             json.dumps({"msg": "cache rebuilt", "tenant": "globex", "meta": {"region": "eu"}})]
    found = {p.template for p in patterns(lines, fields=("tenant", "meta.region", "absent"))}
    assert found == {"cache rebuilt tenant=acme meta.region=eu", "cache rebuilt tenant=globex meta.region=eu"}


def test_json_behind_a_prefix_is_still_json():
    body = json.dumps({"level": 50, "time": 1796292000123, "msg": "db connection lost"})
    lines = ["2026-12-03T10:00:01.123456789Z " + body,
             "api-7d9f8b6c5-x2x9z api " + body,
             "web-1  | " + body]
    (pattern,) = patterns(lines)
    assert (pattern.level, pattern.template, pattern.count) == ("ERROR", "db connection lost", 3)
    assert pattern.first_seen == "2026-12-03T10:00:00Z"

    no_time = json.dumps({"level": "warn", "msg": "slow"})
    (pattern,) = patterns(["2026-12-03T10:00:01.5Z " + no_time])
    assert (pattern.level, pattern.first_seen) == ("WARN", "2026-12-03T10:00:01.5Z")


def test_braces_in_ordinary_text_are_left_alone():
    lines = ["rendered template {name} for user 4", "rendered template {name} for user 5",
             "payload was {broken json}"]
    found = {p.template: p.count for p in patterns(lines)}
    assert found == {"rendered template {name} for user <NUM>": 2, "payload was {broken json}": 1}


def test_grpc_status_is_a_built_in_field():
    ok = json.dumps({"level": "info", "msg": "rpc finished", "grpc": {"code": "OK"}})
    bad = json.dumps({"level": "info", "msg": "rpc finished", "grpc": {"code": "Unavailable"}})
    found = {p.template: p.count for p in patterns([ok] * 30 + [bad])}
    assert found == {"rpc finished code=OK": 30, "rpc finished code=Unavailable": 1}
