"""Events -> numbers per time window, per source IP and across all IPs."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime

from .models import EventKind, LogEvent

NAMES = ("failure_count", "failure_ratio", "distinct_users", "invalid_ratio",
         "mean_gap", "distinct_ips")
WINDOWS = (300, 3600)


@dataclass(frozen=True)
class Window:
    scope: str  # "ip" or "all"
    seconds: int
    start: datetime  # first event in the window
    end: datetime  # last event in the window
    values: tuple[float, ...]  # same order as NAMES
    sources: dict[str, int]
    users: tuple[str, ...]


def windows(events: list[LogEvent]) -> list[Window]:
    """Half-overlapping windows. Only windows with at least one failure are kept."""
    buckets: defaultdict[tuple, list[LogEvent]] = defaultdict(list)
    for e in sorted(events, key=lambda e: e.timestamp):
        for size in WINDOWS:
            index = int(e.timestamp.timestamp()) // (size // 2)
            for i in (index - 1, index):
                buckets["ip", size, i, e.source_ip].append(e)
                buckets["all", size, i, ""].append(e)

    result = []
    for (scope, size, _, _), group in buckets.items():
        sources: Counter[str] = Counter()
        invalid = total = 0
        for e in group:
            total += e.repeat
            if e.kind is not EventKind.ACCEPTED:
                sources[e.source_ip] += e.repeat
                invalid += e.repeat * e.invalid_user
        failures = sum(sources.values())
        if not failures:
            continue
        users = tuple(sorted({e.username for e in group}))
        span = (group[-1].timestamp - group[0].timestamp).total_seconds()
        gap = span / (total - 1) if total > 1 else float(size)
        values = (failures, failures / total, len(users), invalid / total, gap,
                  len({e.source_ip for e in group}))
        result.append(Window(scope, size, group[0].timestamp, group[-1].timestamp,
                             tuple(float(v) for v in values), dict(sources), users))
    return result
