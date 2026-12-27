"""Shared data structures."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class EventKind(StrEnum):
    FAILED = "failed"
    ACCEPTED = "accepted"
    INVALID_USER = "invalid_user"


@dataclass(frozen=True)
class LogEvent:
    line_no: int
    timestamp: datetime
    host: str
    process: str
    pid: int | None
    kind: EventKind
    username: str  # attacker-controlled: sanitize before showing
    source_ip: str  # always a validated IP address
    port: int
    method: str = ""
    invalid_user: bool = False
    repeat: int = 1


@dataclass
class ParseResult:
    events: list[LogEvent] = field(default_factory=list)
    total: int = 0
    parsed: int = 0
    ignored: int = 0  # valid lines we do not need
    malformed: int = 0  # lines we could not understand safely


@dataclass(frozen=True)
class Label:
    attack_id: str
    attack_type: str
    source_ips: tuple[str, ...]
    start: datetime
    end: datetime


@dataclass(frozen=True)
class Alert:
    detector: str
    reason: str
    start: datetime
    end: datetime
    sources: dict[str, int]  # source IP -> failed attempts
    facts: dict[str, float] = field(default_factory=dict)  # numbers only
    users: tuple[str, ...] = ()  # attacker-controlled
