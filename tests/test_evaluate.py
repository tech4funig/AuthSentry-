from datetime import UTC, datetime, timedelta

from authsentry.evaluate import TESTING, TRAIN_SEED, VALIDATION, _measure, merge, score
from authsentry.models import Alert, Label

T = datetime(2026, 1, 5, tzinfo=UTC)
LABEL = Label("a", "spray", ("203.0.113.9",), T, T)


def alert(sources, detector="rules", reason="x"):
    return Alert(detector, reason, T, T, sources)


def test_matching():
    assert score([alert({"203.0.113.9": 5})], [LABEL]) == (1, {"a"})
    assert score([alert({"192.0.2.1": 5})], [LABEL]) == (0, set())
    # A catch-all alert that is mostly other traffic is a false positive.
    assert score([alert({"203.0.113.9": 1, "192.0.2.1": 9})], [LABEL]) == (0, set())


def test_merge_counts_one_alert():
    (merged,) = merge([alert({"ip": 3}), alert({"ip": 5}, "ml", "y")])
    assert (merged.detector, merged.reason, merged.sources) == ("ml+rules", "x,y", {"ip": 5})


def test_no_seed_is_shared():
    seeds = [s for _, s in VALIDATION] + [s for _, s in TESTING] + [TRAIN_SEED]
    assert len(seeds) == len(set(seeds))


def test_fragments_of_one_attack_count_once():
    label = Label("spray", "spray", ("ip",), T, T + timedelta(hours=1))
    later = T + timedelta(minutes=30)
    parts = [alert({"ip": 3}), Alert("ml", "y", later, later, {"ip": 3})]
    result = _measure([([], [label])], lambda _: parts)
    assert (result["alerts"], result["detected"], result["precision"]) == (2, 1, 1.0)


def test_merge_keeps_evidence_blocks_apart():
    a = Alert("rules", "x", T, T, {"ip": 3}, {"x.threshold": 5})
    b = Alert("ml", "y", T, T, {"ip": 3}, {"y.threshold": 0.6, "y.score": 0.7})
    assert merge([a, b])[0].facts == {**a.facts, **b.facts}
