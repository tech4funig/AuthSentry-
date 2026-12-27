import pytest
from conftest import events, line

from authsentry.rules import RuleConfig, detect


def fail(user="root", ip="203.0.113.9", second=0, port=None):
    msg = f"Failed password for {user} from {ip} port {port or 1000 + second} ssh2"
    return line(msg, second)


def reasons(*lines):
    return {a.reason for a in detect(events(*lines))}


def test_brute_force_threshold_and_evidence():
    assert not reasons(*[fail(second=i) for i in range(9)])
    (alert,) = detect(events(*[fail(second=i) for i in range(10)]))
    assert alert.reason == "brute_force"
    assert alert.facts["brute_force.failures"] == 10 and alert.facts["brute_force.threshold"] == 10


def test_spray_and_distributed():
    assert "password_spray" in reasons(*[fail(f"u{i}", second=i) for i in range(8)])
    assert "distributed" in reasons(*[fail(ip=f"203.0.113.{i}", second=i) for i in range(1, 9)])


def test_success_after_failures():
    ok = line("Accepted password for root from 203.0.113.9 port 9 ssh2", 30)
    assert "success_after_failures" in reasons(*[fail(second=i) for i in range(5)], ok)
    assert not reasons(ok)


def test_config(tmp_path):
    path = tmp_path / "c.json"
    path.write_text('{"brute_failures": 3}')
    assert detect(events(*[fail(second=i) for i in range(3)]), RuleConfig.load(path))
    for bad in ('{"nope": 1}', '{"brute_failures": 0}', "[]"):
        path.write_text(bad)
        with pytest.raises(ValueError):
            RuleConfig.load(path)
