"""A rough speed check: 100,000 lines should group in seconds, not minutes."""

import random
import time

from logboil import PatternMiner

TEMPLATES = [
    ("INFO", "[http] GET /api/users/{n} 200 {ms}ms request_id={hex}"),
    ("INFO", "[http] GET /api/orders/{n}/items 200 {ms}ms request_id={hex}"),
    ("INFO", "[http] POST /api/orders 201 {ms}ms request_id={hex}"),
    ("INFO", "[auth] user {name} logged in from {ip}"),
    ("INFO", "[auth] session {uuid} refreshed for user {name}"),
    ("DEBUG", "[cache] hit key=session:{uuid} ttl={n}s"),
    ("DEBUG", "[cache] miss key=session:{uuid}"),
    ("DEBUG", "[db] query took {ms}ms rows={n}"),
    ("INFO", "[orders] created order {n} for customer {n} total={n}.{ms}"),
    ("INFO", "[queue] job {uuid} started on worker-{n}"),
    ("INFO", "[queue] job {uuid} finished in {ms}ms"),
    ("WARN", "[db] slow query took {ms}ms: SELECT * FROM orders WHERE customer_id = {n}"),
    ("WARN", "[http] rate limit reached for {ip} ({n} requests in 60s)"),
    ("WARN", "[queue] job {uuid} retried (attempt {n})"),
    ("INFO", "[mail] sent receipt to {email}"),
    ("INFO", "[gc] collected {n} objects in {ms}ms"),
    ("DEBUG", "[pool] connection {hex} returned, {n} idle"),
    ("INFO", "[deploy] version v2.{n}.{n} healthy on node-{n}"),
    ("ERROR", "[payments] provider timeout after {ms}ms for order {n} (attempt {n})"),
    ("ERROR", "[db] deadlock detected on table orders, transaction {hex} rolled back"),
]
WEIGHTS = [300, 120, 80, 60, 40, 150, 60, 90, 80, 50, 50, 8, 5, 6, 30, 20, 40, 3, 0.05, 0.02]
NAMES = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"]
LINES = 100_000


def generate(count, seed=11):
    rng = random.Random(seed)
    for i in range(count):
        level, body = rng.choices(TEMPLATES, WEIGHTS)[0]
        text = body
        while "{" in text:
            text = (text
                    .replace("{n}", str(rng.randrange(1, 99999)), 1)
                    .replace("{ms}", str(rng.randrange(1, 3000)), 1)
                    .replace("{hex}", "%08x" % (rng.getrandbits(32) | 0xA0000001), 1)
                    .replace("{uuid}", "%08x-%04x-%04x-%04x-%012x" % (
                        rng.getrandbits(32), rng.getrandbits(16), rng.getrandbits(16),
                        rng.getrandbits(16), rng.getrandbits(48)), 1)
                    .replace("{name}", rng.choice(NAMES), 1)
                    .replace("{ip}", "10.%d.%d.%d" % (rng.randrange(256), rng.randrange(256),
                                                     rng.randrange(1, 255)), 1)
                    .replace("{email}", "%s%d@example.com" % (rng.choice(NAMES), rng.randrange(999)), 1))
        yield "2026-12-01T%02d:%02d:%02d.%03dZ %-5s %s\n" % (
            i // 3600 % 24, i // 60 % 60, i % 60, rng.randrange(1000), level, text)


def test_100k_lines_group_quickly(record_property):
    lines = list(generate(LINES))
    miner = PatternMiner()
    started = time.perf_counter()
    miner.feed(lines)
    patterns = miner.patterns()
    elapsed = time.perf_counter() - started

    record_property("seconds_100k", round(elapsed, 3))
    print("\n100,000 lines -> %d patterns in %.2fs (%.0f lines/s)" % (
        len(patterns), elapsed, LINES / elapsed))

    assert miner.lines == LINES
    assert sum(p.count for p in patterns) == LINES
    assert len(patterns) == len(TEMPLATES), [p.template for p in patterns]
    rarest = patterns[0]
    assert rarest.level == "ERROR" and rarest.count < 200
    assert elapsed < 30, "took %.1fs" % elapsed


def test_ungroupable_input_stays_bounded():
    """Every line unique: the catch-all row keeps time and memory in check."""
    rng = random.Random(5)
    vocabulary = ["".join(rng.choice("klmnopqrstuvwxyz") for _ in range(rng.randrange(3, 9)))
                  for _ in range(3000)]
    lines = [" ".join(rng.choice(vocabulary) for _ in range(rng.randrange(4, 9))) for _ in range(20000)]
    miner = PatternMiner()
    started = time.perf_counter()
    miner.feed(lines)
    patterns = miner.patterns()
    elapsed = time.perf_counter() - started
    print("\n20,000 unique lines -> %d patterns in %.2fs" % (len(patterns), elapsed))
    assert sum(p.count for p in patterns) == len(lines)
    assert elapsed < 60, "took %.1fs" % elapsed
