"""Turn auth.log / journalctl text into events.

Every pattern is matched against the whole message, so text inside a username
cannot start a new record. Ambiguous lines are rejected, never guessed.
"""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .models import EventKind, LogEvent, ParseResult

SSHD_PROCESSES = {"sshd", "sshd-session", "sshd-auth"}
MAX_MESSAGE = 900  # longer lines may be truncated, which could cut off the real IP
MAX_REPEAT = 10_000
MONTHS = {
    name: number
    for number, name in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1
    )
}

HEADER = re.compile(
    r"(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?"
    r"|[A-Z][a-z]{2} {1,2}\d{1,2} \d\d:\d\d:\d\d) "
    r"(?P<host>\S+) (?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d{1,10})\])?: (?P<msg>.*)"
)
REPEATED = re.compile(r"message repeated (\d{1,9}) times: \[ ?(.*)\]")
AUTH_START = re.compile(
    r"(?:Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/\w+)?"
    r"|hostbased|gssapi-with-mic|none) for |Invalid user "
)
AUTH = re.compile(
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d{1,5}) ssh2(?P<extra>: .*)?"
)
INVALID = re.compile(r"Invalid user (?P<user>.*) from (?P<ip>\S+) port (?P<port>\d{1,5})")
TAIL = re.compile(r" from \S+ port \d+ ssh2")


def _timestamp(text: str, year: int) -> datetime:
    """Return an aware UTC time. Times without a zone are read as UTC."""
    if text[0].isdigit():
        value = datetime.fromisoformat(text)
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    month, day, clock = text.split()
    hour, minute, second = (int(part) for part in clock.split(":"))
    return datetime(year, MONTHS[month], int(day), hour, minute, second, tzinfo=UTC)


def _event(msg: str) -> dict | None:
    """Parse one sshd message. None means it cannot be trusted."""
    if len(msg) > MAX_MESSAGE:
        return None
    match = AUTH.fullmatch(msg)
    if match:
        method = match["method"]
        if match["extra"] is not None:
            # Only key logins have trailing data, and a certificate ID inside it
            # is attacker-controlled: two "from ... ssh2" parts are ambiguous.
            if method not in ("publickey", "hostbased") or len(TAIL.findall(msg)) != 1:
                return None
        kind = EventKind.FAILED if match["result"] == "Failed" else EventKind.ACCEPTED
        invalid = match["invalid"] is not None
    else:
        match = INVALID.fullmatch(msg)
        if not match:
            return None
        method, kind, invalid = "", EventKind.INVALID_USER, True
    try:
        # Drop an IPv6 "%zone": it may contain arbitrary characters.
        ip = str(ipaddress.ip_address(match["ip"].split("%")[0]))
    except ValueError:
        return None
    port = int(match["port"])
    if port > 65535:
        return None
    return {
        "kind": kind,
        "username": match["user"],
        "source_ip": ip,
        "port": port,
        "method": method,
        "invalid_user": invalid,
    }


def parse_lines(
    lines: Iterable[str], year: int | None = None, now: datetime | None = None
) -> ParseResult:
    """Parse log lines. Never raises on bad content."""
    now = now or datetime.now(UTC)
    result = ParseResult()
    current_year = year or now.year
    previous_month = 0
    yearless: list[int] = []  # indexes of events whose year we had to assume

    for line_no, raw in enumerate(lines, start=1):
        result.total += 1
        line = raw.rstrip("\r\n")
        if not line or line.startswith("-- "):
            result.ignored += 1
            continue
        header = HEADER.fullmatch(line)
        if not header:
            result.malformed += 1
            continue
        if header["proc"] not in SSHD_PROCESSES:
            result.ignored += 1
            continue
        msg, repeat = header["msg"], 1
        repeated = REPEATED.fullmatch(msg)
        if repeated:
            repeat = max(1, min(int(repeated[1]), MAX_REPEAT))
            msg = repeated[2]
        if not AUTH_START.match(msg):
            result.ignored += 1
            continue

        text = header["ts"]
        syslog = not text[0].isdigit()
        try:
            line_year = current_year
            if syslog:
                month = MONTHS[text[:3]]
                if previous_month and month < previous_month - 6:  # Dec -> Jan
                    current_year += 1
                    line_year = current_year
                elif previous_month and month > previous_month + 6:  # late Dec line
                    line_year -= 1
            when = _timestamp(text, line_year)
        except (ValueError, KeyError, OverflowError):
            result.malformed += 1
            continue
        fields = _event(msg)
        if fields is None:
            result.malformed += 1
            continue
        if syslog:
            if line_year == current_year:
                previous_month = when.month
            yearless.append(len(result.events))
        pid = int(header["pid"]) if header["pid"] else None
        result.events.append(
            LogEvent(line_no, when, header["host"], header["proc"], pid, repeat=repeat, **fields)
        )
        result.parsed += 1

    # Without --year, a log must not end in the future: it is from last year.
    limit = now + timedelta(days=1)
    if year is None and any(result.events[i].timestamp > limit for i in yearless):
        for i in yearless:
            old = result.events[i].timestamp
            day = 28 if (old.month, old.day) == (2, 29) else old.day
            result.events[i] = replace(
                result.events[i], timestamp=old.replace(year=old.year - 1, day=day)
            )

    # "Invalid user" followed by "Failed ..." is one attempt, not two.
    failed = {(e.source_ip, e.port) for e in result.events if e.kind is EventKind.FAILED}
    result.events = sorted(
        (
            e
            for e in result.events
            if e.kind is not EventKind.INVALID_USER or (e.source_ip, e.port) not in failed
        ),
        key=lambda e: e.timestamp,
    )
    return result


def parse_file(path: str | Path, year: int | None = None) -> ParseResult:
    with open(path, encoding="utf-8", errors="replace", newline="\n") as handle:
        return parse_lines(handle, year=year)
