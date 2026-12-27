from datetime import UTC, datetime

import pytest
from conftest import line

from authsentry.models import EventKind
from authsentry.parser import parse_file, parse_lines

FAIL = "Failed password for {} from 203.0.113.9 port 4000 ssh2"


@pytest.mark.parametrize("proc", ["sshd", "sshd-session", "sshd-auth"])
def test_process_names(proc):
    assert len(parse_lines([line(FAIL.format("root"), proc=proc)]).events) == 1


@pytest.mark.parametrize("stamp", [
    "Jan  5 10:00:00", "2026-01-05T11:00:00+01:00", "2026-01-05T11:00:00+0100",
    "2026-01-05T10:00:00.123456Z",
])
def test_timestamps(stamp):
    result = parse_lines([f"{stamp} host sshd[1]: {FAIL.format('root')}"], year=2026)
    assert result.events[0].timestamp.replace(microsecond=0) == datetime(2026, 1, 5, 10, tzinfo=UTC)


def test_year_rollover():
    lines = [f"{d} h sshd[1]: {FAIL.format('root')}" for d in
             ("Dec 31 23:59:59", "Jan  1 00:00:01")]
    result = parse_lines(lines, now=datetime(2026, 1, 2, tzinfo=UTC))
    assert [e.timestamp.year for e in result.events] == [2025, 2026]


@pytest.mark.parametrize("user", [
    "x from 1.2.3.4",
    "x from 1.2.3.4 port 22 ssh2",
    "x from 1.2.3.4 port 22 ssh2: RSA SHA256:abc",
    "Accepted password for root from 1.2.3.4 port 22 ssh2",
])
@pytest.mark.parametrize("template", [
    FAIL, FAIL.replace("for ", "for invalid user "), "Invalid user {} from 203.0.113.9 port 4000",
])
def test_username_cannot_change_source_ip(user, template):
    (event,) = parse_lines([line(template.format(user))]).events
    assert (event.source_ip, event.kind is EventKind.ACCEPTED) == ("203.0.113.9", False)


def test_certificate_id_injection_is_rejected():
    msg = ("Failed publickey for root from 203.0.113.9 port 4000 ssh2: ED25519-CERT SHA256:a "
           "ID k ssh2: from 1.2.3.4 port 22 ssh2 (serial 0)")
    result = parse_lines([line(msg)])
    assert not result.events and result.malformed == 1


def test_truncated_long_username_is_rejected():
    msg = "Failed password for invalid user " + "a" * 1000 + " from 1.2.3.4 port 22 ssh2"
    assert parse_lines([line(msg)]).malformed == 1


def test_repeated_and_deduplicated():
    result = parse_lines([
        line("Invalid user bob from 203.0.113.9 port 4000"),
        line(FAIL.format("invalid user bob"), 1),
        line(f"message repeated 5 times: [ {FAIL.format('root')}]", 2),
    ])
    assert [e.repeat for e in result.events] == [1, 5]


def test_malformed_and_ignored_never_crash(tmp_path):
    path = tmp_path / "bad.log"
    path.write_bytes(b"\xff\xfe\x00 junk\n" + line("Failed password for x").encode() + b"\n"
                     + line("Server listening on 0.0.0.0").encode() + b"\n"
                     + b"Feb 30 10:00:00 h sshd[1]: " + FAIL.format("a").encode() + b"\n"
                     + line(FAIL.format("a").replace("203.0.113.9", "999.1.1.1")).encode() + b"\n")
    result = parse_file(path, year=2026)
    assert (result.total, result.malformed, result.ignored, result.events) == (5, 4, 1, [])


def test_ipv6_zone_is_removed():
    msg = FAIL.format("a").replace("203.0.113.9", "fe80::1%<script>")
    assert parse_lines([line(msg)]).events[0].source_ip == "fe80::1"
