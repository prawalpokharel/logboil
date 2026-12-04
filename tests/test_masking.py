import pytest

from logboil import mask
from logboil.masking import PIN, TIMESTAMP_RE, mask_raw


@pytest.mark.parametrize("raw, expected", [
    ("user 4821 logged in", "user <NUM> logged in"),
    ("took 31ms", "took <NUM>ms"),
    ("took 1.5s and used 12MB", "took <NUM>s and used <NUM>MB"),
    ("cpu at 93%", "cpu at <NUM>%"),
    ("retry in 5min", "retry in <NUM>min"),
    ("temp -5 delta +3", "temp <NUM> delta <NUM>"),
    ("range 10-20", "range <NUM>-<NUM>"),
    ("id=3f2c9a1e-5b7d-4c8e-9f10-2a6b7c8d9e0f done", "id=<UUID> done"),
    ("from 10.0.3.47:8080", "from <IP>:<NUM>"),
    ("fetch http://10.0.3.47/health", "fetch http://<IP>/health"),
    ("agent Chrome/131.0.0.0 Safari/537.36", "agent Chrome/<NUM> Safari/<NUM>"),
    ("peer fe80::1ff:fe23:4567:890a up", "peer <IP> up"),
    ("peer ::1 up", "peer <IP> up"),
    ("mac 00:1A:2b:3c:4D:5e seen", "mac <MAC> seen"),
    ("mail to jane.doe+x@example.co.uk failed", "mail to <EMAIL> failed"),
    ("commit 8f3a2b9c pushed", "commit <HEX> pushed"),
    ("ptr 0xDEADBEEF", "ptr <HEX>"),
    ("trace deadbeefcafe sampled", "trace <HEX> sampled"),
    ("epoch 1796292000 reached", "epoch <NUM> reached"),
    ("fetch /api/users/4821/orders/77", "fetch /api/users/<NUM>/orders/<NUM>"),
    ("sshd[4242]: ok", "sshd[<NUM>]: ok"),
])
def test_variables_are_masked(raw, expected):
    assert mask(raw) == expected


@pytest.mark.parametrize("raw, expected", [
    ("2026-12-01T09:00:01.120Z up", "<TS> up"),
    ("2026-12-01T09:00:01+01:00 up", "<TS> up"),
    ("2026-12-01 09:00:01-08 up", "<TS> up"),
    ("2026-12-01 09:00:01,120 up", "<TS> up"),
    ("2026/12/01 09:00:01 up", "<TS> up"),
    ("Dec  3 10:15:02 host up", "<TS> host up"),
    ("Dec 13 10:15:02 host up", "<TS> host up"),
    ("[03/Dec/2026:10:15:02 +0000] x", "[<TS>] x"),
    ("at 10:15:02 sharp", "at <TS> sharp"),
    ("released 2026-12-03", "released <TS>"),
])
def test_timestamps_are_masked(raw, expected):
    assert mask(raw) == expected


@pytest.mark.parametrize("raw", [
    "sha256 utf8 s3 k8s oauth2",
    "release v1.2.3 shipped",
    "decade facade added",
    "served over HTTP/1.1",
    "plain words only",
])
def test_constants_are_left_alone(raw):
    assert mask(raw) == raw


@pytest.mark.parametrize("raw, expected", [
    ('"GET /a HTTP/1.1" 200 512', '"GET /a HTTP/1.1" 200 <NUM>'),
    ('"GET /a HTTP/1.1" 500 12', '"GET /a HTTP/1.1" 500 <NUM>'),
    ("GET /api/users/42 200 31ms", "GET /api/users/<NUM> 200 <NUM>ms"),
    ("POST /api/pay 502 30004ms", "POST /api/pay 502 <NUM>ms"),
    ("upstream status=503 retrying", "upstream status=503 retrying"),
    ("process exited with exit code 1", "process exited with exit code 1"),
    ("failed with code: 137", "failed with code: 137"),
    ("error code 4012 from vendor", "error code <NUM> from vendor"),
    ("worker 9 exited with signal 9", "worker <NUM> exited with signal 9"),
])
def test_status_and_exit_codes_survive(raw, expected):
    assert mask(raw) == expected


def test_pinned_codes_are_marked_internally_only():
    raw = "GET /x 500 3ms"
    assert PIN in mask_raw(raw)
    assert PIN not in mask(raw)
    assert mask_raw(raw).replace(PIN, "") == mask(raw)


def test_a_pin_marker_in_the_input_is_dropped():
    assert mask("odd" + PIN + " line 7") == "odd line <NUM>"


def test_quoted_strings_are_masked_only_on_request():
    raw = 'user "alice smith" said "hi \\"there\\""'
    assert mask(raw) == raw
    assert mask(raw, quoted=True) == "user <STR> said <STR>"


def test_timestamp_search_returns_the_raw_stamp():
    found = TIMESTAMP_RE.search("x [2026-12-01 09:00:01,120] INFO y")
    assert found.group() == "2026-12-01 09:00:01,120"
    assert TIMESTAMP_RE.search("no stamp here 12345") is None
