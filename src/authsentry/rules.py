"""Threshold detector. Every alert carries the numbers that triggered it."""

import json
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from datetime import timedelta
from pathlib import Path

from .models import Alert, EventKind, LogEvent


@dataclass(frozen=True)
class RuleConfig:
    """Windows are in seconds."""

    brute_failures: int = 10
    brute_window: int = 300
    spray_users: int = 8
    spray_window: int = 600
    slow_failures: int = 15
    slow_window: int = 21600
    distributed_ips: int = 8
    distributed_window: int = 900
    success_failures: int = 5
    success_window: int = 600

    @classmethod
    def load(cls, path: str | Path) -> "RuleConfig":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or set(data) - set(asdict(cls())):
            raise ValueError("config must be an object with known rule names")
        if any(type(v) is not int or v < 1 for v in data.values()):
            raise ValueError("thresholds must be positive integers")
        return cls(**data)


def _per_ip(events: list[LogEvent]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for e in events:
        counts[e.source_ip] += e.repeat
    return dict(counts)


def _bursts(events: list[LogEvent], window: int,
            over: Callable[[list[LogEvent]], bool]) -> Iterator[list[LogEvent]]:
    """Yield merged runs of events in which some time window crosses a threshold."""
    start, run = 0, None
    for end, event in enumerate(events):
        while event.timestamp - events[start].timestamp > timedelta(seconds=window):
            start += 1
        if over(events[start : end + 1]):
            if run and start <= run[1] + 1:
                run = (run[0], end)
            else:
                if run:
                    yield events[run[0] : run[1] + 1]
                run = (start, end)
    if run:
        yield events[run[0] : run[1] + 1]


def _alert(reason: str, run: list[LogEvent], **facts: float) -> Alert:
    sources = _per_ip(run)
    users = tuple(sorted({e.username for e in run}))
    facts = {"failures": sum(sources.values()), "users": len(users),
             "source_ips": len(sources), **facts}
    facts = {f"{reason}.{k}": v for k, v in facts.items()}
    return Alert("rules", reason, run[0].timestamp, run[-1].timestamp, sources, facts, users)


def detect(events: list[LogEvent], config: RuleConfig | None = None) -> list[Alert]:
    c = config or RuleConfig()
    events = sorted(events, key=lambda e: e.timestamp)
    by_ip: defaultdict[str, list[LogEvent]] = defaultdict(list)
    by_user: defaultdict[str, list[LogEvent]] = defaultdict(list)
    for e in events:
        if e.kind is not EventKind.ACCEPTED:
            by_ip[e.source_ip].append(e)
            by_user[e.username].append(e)

    alerts = []
    for group in by_ip.values():
        checks = (
            ("brute_force", c.brute_window, c.brute_failures,
             lambda w: sum(e.repeat for e in w) >= c.brute_failures),
            ("password_spray", c.spray_window, c.spray_users,
             lambda w: len({e.username for e in w}) >= c.spray_users),
            ("low_and_slow", c.slow_window, c.slow_failures,
             lambda w: sum(e.repeat for e in w) >= c.slow_failures),
        )
        for reason, window, threshold, over in checks:
            alerts += [_alert(reason, run, threshold=threshold, window_s=window)
                       for run in _bursts(group, window, over)]
    for group in by_user.values():
        alerts += [
            _alert("distributed", run, threshold=c.distributed_ips, window_s=c.distributed_window)
            for run in _bursts(group, c.distributed_window,
                               lambda w: len({e.source_ip for e in w}) >= c.distributed_ips)
        ]
    for ok in (e for e in events if e.kind is EventKind.ACCEPTED):
        earliest = ok.timestamp - timedelta(seconds=c.success_window)
        before = [e for e in by_ip.get(ok.source_ip, [])
                  if earliest <= e.timestamp <= ok.timestamp]
        if sum(e.repeat for e in before) >= c.success_failures:
            base = _alert("success_after_failures", before,
                          threshold=c.success_failures, window_s=c.success_window)
            alerts.append(Alert("rules", base.reason, base.start, ok.timestamp,
                                base.sources, base.facts, (ok.username,)))
    return sorted(alerts, key=lambda a: a.start)
