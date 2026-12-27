# AuthSentry

Servers that accept SSH logins are constantly probed with guessed passwords, and the evidence
is buried in `auth.log`. AuthSentry is an offline, defensive Linux tool that reads those logs,
flags attacks with threshold rules and an Isolation Forest, and can ask a local LLM to explain
the alerts. It only reads files: it never blocks or connects to other machines.

It is a learning project, tested **only on synthetic data**.

## Quick start
Needs Python 3.11+ (on Ubuntu or Mint also `sudo apt install python3-venv`).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install .
authsentry generate --scenario normal --hours 336 --seed 1 --out normal.log
authsentry train normal.log --model model.joblib
authsentry generate --scenario mixed --out demo.log
authsentry scan demo.log --model model.joblib --report report.html
authsentry eval
```

On your own machine (only logs you are allowed to read):

```bash
sudo journalctl -t sshd -t sshd-session -t sshd-auth -o short-iso > real.log
authsentry scan real.log
```

Do not use a model trained on synthetic data for real logs: train it on your own normal traffic.

`--explain` needs [Ollama](https://ollama.com) running locally (`--ollama-model NAME`).
Everything else works without it. `--config rules.json` changes thresholds, for example
`{"brute_failures": 20}`. The names are the fields of `RuleConfig` in `rules.py`.

**Model files can run code when loaded.** `train` signs each model with a key kept in
`~/.config/authsentry/`, and `scan` refuses a model whose signature does not match.

## Architecture
```mermaid
flowchart LR
  L[auth.log / journalctl] --> P[parser] --> E[events]
  E --> R[rules] --> A[merged alerts]
  E --> F[window features] --> M[Isolation Forest] --> A
  A --> O[terminal / HTML]
  A -. rule names, IPs, numbers .-> X[local Ollama] -. text only .-> O
```

## Evaluation
Output of `authsentry eval`. An attack counts once however many alerts it causes; a false
positive is an alert mostly made of traffic that is not part of an attack (details in
[docs/PLAN.md](docs/PLAN.md)). Training, validation and test use different seeds, and the test
set uses wider, weaker attack parameters.

ML threshold quantile chosen on validation data: 0.995

| Method | Alerts | Attacks found | False positives | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| rules | 100 | 45 | 55 | 0.45 | 0.90 | 0.60 |
| ml | 73 | 42 | 24 | 0.64 | 0.84 | 0.72 |
| combined | 143 | 48 | 74 | 0.39 | 0.96 | 0.56 |

Detected attacks by type (recall):

| Attack | rules | ml | combined |
|---|---|---|---|
| bruteforce | 10/10 | 10/10 | 10/10 |
| spray | 9/10 | 10/10 | 10/10 |
| slow | 6/10 | 7/10 | 8/10 |
| distributed | 10/10 | 10/10 | 10/10 |
| success | 10/10 | 5/10 | 10/10 |

### What these numbers say
- **Rules** find most attacks, but more than half of their alerts are false. On validation data,
  every false rule alert involved `success_after_failures`: simulated users who mistype several
  times and then log in cross its threshold of 5.
- **ML** raises fewer false alarms but finds fewer attacks, and misses half of the
  "success after failures" cases.
- **Combined** finds the most attacks (48 of 50) but has the **worst precision**, because it
  adds both sets of false alarms.
- **Slow brute force** is the hardest attack for every method.

The rule thresholds were fixed in advance and not tuned. Changing them now, after seeing the
test results, would need a fresh test set.

*Correction made during development:* the first evaluation counted each fragment of an attack
as a true positive, which contradicted the definition above and inflated ML precision. The
metric was fixed and the evaluation re-run (which also changed the chosen ML threshold).

## Limitations
- Synthetic data is not real traffic. The attacks and normal users were written by the same
  project that detects them, so real results will differ.
- Times without a time zone are treated as UTC.
- The whole log is held in memory, and there is no live monitoring.
- `--explain` is tested against a fake local server, not yet against a real Ollama model.
- See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for how it can be evaded.

## Future work
Tune rules on validation data and test on a new set; evaluate on real, properly anonymised
logs; stream large files.

## Development
`pip install -e ".[dev]"`, then `ruff check .` and `pytest`. MIT license.
