"""Command-line interface."""

import argparse
import os
import sys
from http.client import HTTPException
from pathlib import Path

from . import evaluate, explain, generator, ml, report, rules
from .parser import parse_file

MAX_EXPLAINED = 10


def _arguments() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="authsentry", description="Detect SSH attacks in logs.")
    commands = parser.add_subparsers(dest="command", required=True)
    g = commands.add_parser("generate", help="write a synthetic log and its labels")
    g.add_argument("--scenario", choices=generator.SCENARIOS, default="mixed")
    g.add_argument("--out", required=True)
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--hours", type=int, default=24)
    g.add_argument("--format", choices=("iso", "syslog"), default="iso")
    t = commands.add_parser("train", help="train the ML model on a normal log")
    t.add_argument("log")
    t.add_argument("--model", required=True)
    t.add_argument("--year", type=int)
    s = commands.add_parser("scan", help="detect attacks")
    s.add_argument("log")
    s.add_argument("--model", help="a model made by `train` on this machine")
    s.add_argument("--report", help="write an HTML report")
    s.add_argument("--config", help="JSON file with rule thresholds")
    s.add_argument("--year", type=int)
    s.add_argument("--explain", action="store_true")
    s.add_argument("--ollama-model", default="llama3.2")
    s.add_argument("--ollama-url", default=explain.DEFAULT_URL)
    commands.add_parser("eval", help="measure rules, ML and both on synthetic data")
    return parser


def _scan(args: argparse.Namespace) -> None:
    parsed = parse_file(args.log, year=args.year)
    config = rules.RuleConfig.load(args.config) if args.config else None
    alerts = rules.detect(parsed.events, config)
    if args.model:
        alerts += ml.detect(parsed.events, ml.load(args.model))
    alerts = evaluate.merge(alerts)
    notes: dict[int, str] = {}
    if args.explain:
        for i, alert in enumerate(alerts[:MAX_EXPLAINED]):
            try:
                notes[i] = explain.explain(alert, args.ollama_model, args.ollama_url)
            except (OSError, ValueError, HTTPException) as error:
                print(f"warning: no AI explanations ({type(error).__name__}). "
                      "Is Ollama running?", file=sys.stderr)
                break
    if args.report:
        Path(args.report).write_text(report.html_report(parsed, alerts, notes), encoding="utf-8")
        print(f"Report written to {args.report}\n")
    print(report.terminal(parsed, alerts, notes))


def main(argv: list[str] | None = None) -> int:
    args = _arguments().parse_args(argv)
    try:
        if args.command == "generate":
            lines, labels = generator.generate(
                args.scenario, args.seed, args.hours, fmt=args.format
            )
            truth = generator.write_dataset(args.out, lines, labels)
            print(f"Wrote {len(lines)} lines to {args.out} and labels to {truth}")
        elif args.command == "train":
            parsed = parse_file(args.log, year=args.year)
            ml.save(ml.train(parsed.events), args.model)
            print(f"Trained on {parsed.parsed} events. Saved {args.model} and its signature.")
        elif args.command == "scan":
            _scan(args)
        else:
            print(evaluate.format_results(*evaluate.run()))
    except BrokenPipeError:  # output piped into `head` and similar
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0
