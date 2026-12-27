"""Compare rules, ML and both. See docs/PLAN.md for the definitions."""

from collections import Counter

from .generator import ATTACKS, TEST, TUNE, Profile, generate
from .ml import detect as ml_detect
from .ml import train
from .models import Alert, Label, LogEvent
from .parser import parse_lines
from .rules import detect as rule_detect

TRAIN_SEED, TRAIN_DAYS = 1, 14
VALIDATION = [("mixed", s) for s in range(100, 105)] + [("normal", s) for s in (110, 111)]
TESTING = [("mixed", s) for s in range(1000, 1010)] + [("normal", s) for s in range(1100, 1105)]
QUANTILES = (0.98, 0.99, 0.995, 0.999, 1.0)


def merge(alerts: list[Alert]) -> list[Alert]:
    """Merge overlapping alerts: single-IP ones per IP, multi-IP ones together."""
    merged: list[Alert] = []
    last: dict[str, int] = {}
    for a in sorted(alerts, key=lambda a: a.start):
        key = next(iter(a.sources)) if len(a.sources) == 1 else "*"
        i = last.get(key)
        if i is None or a.start > merged[i].end:
            last[key] = len(merged)
            merged.append(a)
            continue
        old = merged[i]
        sources = dict(old.sources)
        for ip, n in a.sources.items():
            sources[ip] = max(n, sources.get(ip, 0))
        facts = _combine_facts(old.facts, a.facts)
        merged[i] = Alert(
            "+".join(sorted(set(old.detector.split("+")) | set(a.detector.split("+")))),
            ",".join(sorted(set(old.reason.split(",")) | set(a.reason.split(",")))),
            old.start, max(old.end, a.end), sources, facts,
            tuple(sorted(set(old.users) | set(a.users))),
        )
    return sorted(merged, key=lambda a: a.start)


def _combine_facts(old: dict[str, float], new: dict[str, float]) -> dict[str, float]:
    """Keep each evidence block whole: the one with the higher score or failure count."""
    blocks: dict[str, dict[str, float]] = {}
    for facts in (old, new):
        grouped: dict[str, dict[str, float]] = {}
        for key, value in facts.items():
            grouped.setdefault(key.split(".")[0], {})[key] = value
        for name, block in grouped.items():
            current = blocks.get(name)
            if current is None or _strength(block) > _strength(current):
                blocks[name] = block
    return {k: v for block in blocks.values() for k, v in block.items()}


def _strength(block: dict[str, float]) -> float:
    wanted = ("score", "failures")
    return next((v for n in wanted for k, v in block.items() if k.endswith("." + n)), 0.0)


def _overlaps(alert: Alert, label: Label) -> bool:
    return alert.start <= label.end and label.start <= alert.end


def score(alerts: list[Alert], labels: list[Label]) -> tuple[int, set[str]]:
    """Return (number of true alerts, ids of detected attacks).

    An alert is true if at least half of its failed attempts come from the IPs of
    attacks it overlaps in time. This stops one huge alert from matching everything.
    """
    true_alerts, detected = 0, set()
    for alert in alerts:
        near = [x for x in labels if _overlaps(alert, x)]
        ips = {ip for x in near for ip in x.source_ips}
        inside = sum(n for ip, n in alert.sources.items() if ip in ips)
        if 2 * inside >= sum(alert.sources.values()):
            true_alerts += 1
            detected |= {x.attack_id for x in near if set(x.source_ips) & set(alert.sources)}
    return true_alerts, detected


def _datasets(plan: list[tuple[str, int]], profile: Profile) -> list:
    data = []
    for scenario, seed in plan:
        lines, labels = generate(scenario, seed, profile=profile)
        data.append((parse_lines(lines, year=2026).events, labels))
    return data


def _measure(data: list, detector) -> dict:
    alerts = false = 0
    found: Counter[str] = Counter()
    total: Counter[str] = Counter()
    for events, labels in data:
        output = merge(detector(events))
        good, detected = score(output, labels)
        alerts += len(output)
        false += len(output) - good
        total.update(x.attack_type for x in labels)
        found.update(x.attack_type for x in labels if x.attack_id in detected)
    # One attack counts once, however many alerts it produced.
    hits = sum(found.values())
    precision = hits / (hits + false) if hits + false else 0.0
    recall = hits / sum(total.values()) if total else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"alerts": alerts, "detected": hits, "false_positives": false, "precision": precision,
            "recall": recall, "f1": f1,
            "by_type": {k: (found[k], total[k]) for k in ATTACKS}}


def _training_events() -> list[LogEvent]:
    lines, _ = generate("normal", TRAIN_SEED, hours=24 * TRAIN_DAYS)
    return parse_lines(lines, year=2026).events


def run() -> tuple[float, dict[str, dict]]:
    """Choose the ML threshold on validation data, then test once."""
    events = _training_events()
    validation = _datasets(VALIDATION, TUNE)
    trials = []
    for q in QUANTILES:
        bundle = train(events, q)
        trials.append((_measure(validation, lambda e, b=bundle: ml_detect(e, b))["f1"], q))
    quantile = max(trials)[1]
    bundle = train(events, quantile)
    testing = _datasets(TESTING, TEST)
    return quantile, {
        "rules": _measure(testing, rule_detect),
        "ml": _measure(testing, lambda e: ml_detect(e, bundle)),
        "combined": _measure(testing, lambda e: rule_detect(e) + ml_detect(e, bundle)),
    }


def format_results(quantile: float, results: dict[str, dict]) -> str:
    out = [f"ML threshold quantile chosen on validation data: {quantile}", "",
           "| Method | Alerts | Attacks found | False positives | Precision | Recall | F1 |",
           "|---|---|---|---|---|---|---|"]
    out += [f"| {name} | {r['alerts']} | {r['detected']} | {r['false_positives']} "
            f"| {r['precision']:.2f} "
            f"| {r['recall']:.2f} | {r['f1']:.2f} |" for name, r in results.items()]
    out += ["", "Detected attacks by type (recall):", "",
            "| Attack | " + " | ".join(results) + " |", "|---" * (len(results) + 1) + "|"]
    for kind in ATTACKS:
        cells = ["{}/{}".format(*r["by_type"][kind]) for r in results.values()]
        out.append(f"| {kind} | " + " | ".join(cells) + " |")
    return "\n".join(out)
