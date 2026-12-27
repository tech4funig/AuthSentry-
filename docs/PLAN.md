# Plan

## Data flow
```mermaid
flowchart LR
  L[auth.log / journalctl] --> P[parser] --> E[events]
  E --> R[rules] --> A[alerts]
  E --> F[features] --> M[Isolation Forest] --> A
  A --> O[terminal / HTML report]
  A -. sanitized fields .-> X[local Ollama] -. text only .-> O
```

## File layout
```
src/authsentry/
  models.py     shared data structures
  parser.py     text -> events
  generator.py  synthetic logs + labels
  rules.py      threshold detector
  features.py   events -> time-window numbers
  ml.py         train, sign, load, score
  evaluate.py   matching and metrics
  report.py     terminal + HTML
  sanitize.py   escaping for terminal, HTML, LLM
  explain.py    Ollama client
  cli.py        argparse commands
tests/          one test file per module
```

## Data structures (frozen dataclasses)
| Name | Fields |
|---|---|
| `LogEvent` | line_no, timestamp, host, process, pid, kind, username, source_ip, port, method, invalid_user, repeat |
| `EventKind` | FAILED, ACCEPTED, INVALID_USER |
| `ParseResult` | events, total, parsed, ignored, malformed |
| `Label` | attack_id, attack_type, source_ips, start, end |
| `Window` | scope (one IP or all), start, seconds, the six features |
| `Alert` | detector, reason, source_ips, start, end, evidence |

`ignored` is a valid line we do not need. `malformed` is a line we could not understand.

## Parser rules
- Accept `sshd`, `sshd-session` and `sshd-auth` (OpenSSH 10.0 can log under the last one).
- Anchor the source IP to the **end** of the message, so the username cannot override it.
- Expand "message repeated N times" lines, or brute force is undercounted.
- Count each attempt once (`Invalid user` + `Failed password` is one failure).
- `journalctl`: support the default (`short`) and `-o short-iso` formats.
- Year-less timestamps: `--year` option, with December to January rollover.
  Timestamps without a time zone are read as UTC.

## What counts as one detection
- One labelled attack (episode) is **detected** if at least one alert overlaps it in time
  and shares a source IP. Several alerts on one episode count once.
- Recall = detected episodes / all episodes.
- A false positive is an alert where under half of the failures come from overlapping attacks.
- Precision = detected episodes / (detected episodes + false positives).
- F1 combines both. Overlapping windows are merged into one alert first.
- Per attack type we report **recall only**: a false alert belongs to no attack type.

## ML choices (to be tuned on validation seeds only)
- Windows of 5 minutes and 1 hour (the long one is for low-and-slow).
- Three seed sets: train (normal only), validation (tuning), test (run once).

## Safety decisions
- `train` signs the model (HMAC, key in the user's config folder). `scan` verifies the
  signature before loading. This fails if an attacker can read the key.
- `--explain` talks to a loopback address only.
