"""Seeded synthetic sshd logs with ground-truth labels. Writes text only."""

import json
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .models import Label

ATTACKS = ("bruteforce", "spray", "slow", "distributed", "success")
SCENARIOS = ("normal", *ATTACKS, "mixed")
BASE = datetime(2026, 1, 5, tzinfo=UTC)
USERS = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi")
TARGETS = ("root", "admin", "test", "oracle", "postgres", "ubuntu", "git", "deploy", "backup",
           "www", "ftp", "guest", "user", "support", "info", "pi") + tuple(
    f"user{i}" for i in range(60)
)


@dataclass(frozen=True)
class Profile:
    """Ranges (min, max) for attack parameters. Times are in seconds."""

    brute_n: tuple[int, int]
    brute_gap: tuple[float, float]
    spray_users: tuple[int, int]
    spray_gap: tuple[float, float]
    slow_n: tuple[int, int]
    slow_gap: tuple[float, float]
    dist_ips: tuple[int, int]
    dist_span: tuple[float, float]
    success_n: tuple[int, int]
    success_gap: tuple[float, float]


TUNE = Profile((20, 150), (0.5, 4), (12, 40), (3, 30), (18, 40), (240, 900), (10, 30),
               (240, 900), (6, 25), (1, 10))
# Wider ranges with weaker attacks, used only for testing.
TEST = Profile((8, 200), (0.3, 8), (6, 60), (2, 120), (10, 50), (300, 1200), (6, 40),
               (300, 1800), (3, 30), (1, 30))


class _Writer:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.entries: list[tuple[datetime, int, str]] = []

    def attempt(self, seconds: float, ip: str, user: str, ok: bool = False,
                invalid: bool = False, method: str = "password") -> datetime:
        when = BASE + timedelta(seconds=int(seconds))
        pid, port = self.rng.randrange(1000, 60000), self.rng.randrange(1024, 65536)
        result = "Accepted" if ok else "Failed"
        prefix = "invalid user " if invalid else ""
        messages = [f"{result} {method} for {prefix}{user} from {ip} port {port} ssh2"]
        if method == "publickey":
            messages[0] += ": ED25519 SHA256:synthetic"
        if invalid:
            messages.insert(0, f"Invalid user {user} from {ip} port {port}")
        for msg in messages:
            self.entries.append((when, pid, msg))
        return when


def _normal(w: _Writer, hours: int) -> None:
    rng, span = w.rng, hours * 3600
    home = {user: f"192.0.2.{10 + i}" for i, user in enumerate(USERS)}
    for _ in range(hours * 12):
        user, t = rng.choice(USERS), rng.uniform(0, span)
        roll = rng.random()
        if roll < 0.12:  # mistyped password
            for _ in range(rng.choice((1, 1, 1, 2, 2, 3, 6))):
                w.attempt(t, home[user], user)
                t += rng.uniform(3, 20)
            if rng.random() < 0.9:
                w.attempt(t, home[user], user, ok=True)
        elif roll < 0.14:  # mistyped user name
            w.attempt(t, home[user], user + "x", invalid=True)
        else:
            method = "publickey" if roll < 0.5 else "password"
            w.attempt(t, home[user], user, ok=True, method=method)
    # Hard negative: a script that keeps retrying an old password.
    for day in range(max(1, hours // 24)):
        if rng.random() < 0.3:
            t = day * 86400 + rng.uniform(0, min(span, 80000))
            for i in range(rng.randint(4, 12)):
                w.attempt(t + 60 * i, "192.0.2.200", "backup")


def _attack(w: _Writer, kind: str, span: int, p: Profile, pool: list[str]) -> Label:
    rng = w.rng
    ips = [pool.pop()]
    times: list[datetime] = []
    if kind == "bruteforce":
        n, gap, user = rng.randint(*p.brute_n), rng.uniform(*p.brute_gap), rng.choice(TARGETS[:8])
        t = rng.uniform(0, max(1, span - n * gap))
        times = [w.attempt(t + i * gap, ips[0], user) for i in range(n)]
    elif kind == "spray":
        users = rng.sample(TARGETS, rng.randint(*p.spray_users))
        gap = rng.uniform(*p.spray_gap)
        t = rng.uniform(0, max(1, span - len(users) * gap))
        times = [w.attempt(t + i * gap, ips[0], u, invalid=u not in ("root", "backup"))
                 for i, u in enumerate(users)]
    elif kind == "slow":
        n, gap = rng.randint(*p.slow_n), rng.uniform(*p.slow_gap)
        t = rng.uniform(0, max(1, span - n * gap))
        times = [w.attempt(t + i * gap * rng.uniform(0.8, 1.2), ips[0], "root") for i in range(n)]
    elif kind == "distributed":
        ips += [pool.pop() for _ in range(rng.randint(*p.dist_ips) - 1)]
        length = rng.uniform(*p.dist_span)
        t = rng.uniform(0, max(1, span - length))
        for ip in ips:
            for _ in range(rng.randint(1, 3)):
                times.append(w.attempt(t + rng.uniform(0, length), ip, "admin", invalid=True))
    else:  # success after many failures
        n, gap, user = rng.randint(*p.success_n), rng.uniform(*p.success_gap), rng.choice(USERS)
        t = rng.uniform(0, max(1, span - n * gap))
        times = [w.attempt(t + i * gap, ips[0], user) for i in range(n)]
        times.append(w.attempt(t + n * gap, ips[0], user, ok=True))
    return Label(kind, kind, tuple(ips), min(times), max(times))


def generate(scenario: str, seed: int, hours: int = 24, profile: Profile = TUNE,
             fmt: str = "iso") -> tuple[list[str], list[Label]]:
    if scenario not in SCENARIOS or hours < 1 or fmt not in ("iso", "syslog"):
        raise ValueError("unknown scenario or format, or hours < 1")
    rng = random.Random(f"{scenario}:{seed}")
    writer = _Writer(rng)
    _normal(writer, hours)
    pool = [f"{net}.{i}" for net in ("198.51.100", "203.0.113") for i in range(1, 255)]
    rng.shuffle(pool)
    kinds = ATTACKS if scenario == "mixed" else () if scenario == "normal" else (scenario,)
    labels = [_attack(writer, kind, hours * 3600, profile, pool) for kind in kinds]

    lines = []
    for when, pid, msg in sorted(writer.entries, key=lambda e: e[0]):
        stamp = when.isoformat() if fmt == "iso" else f"{when:%b} {when.day:2d} {when:%H:%M:%S}"
        lines.append(f"{stamp} server sshd-session[{pid}]: {msg}")
    return lines, labels


def write_dataset(path: str | Path, lines: list[str], labels: list[Label]) -> Path:
    path = Path(path)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    truth = Path(f"{path}.labels.json")
    truth.write_text(
        json.dumps(
            [
                {
                    "attack_id": x.attack_id,
                    "attack_type": x.attack_type,
                    "source_ips": x.source_ips,
                    "start": x.start.isoformat(),
                    "end": x.end.isoformat(),
                }
                for x in labels
            ],
            indent=2,
        ),
        encoding="utf-8",
    )
    return truth
