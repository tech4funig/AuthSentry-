# Threat model

## Detects
Fast brute force, password spraying, slow brute force, many IPs targeting one user, and a
successful login after many failures.

## Misses
- Attempts slower than the thresholds (for example one every 30 minutes from one IP).
- Many IPs each trying a different username once (only the ML global windows may notice).
- A correct stolen password or key on the first try.
- Scanners that disconnect before authentication (those lines are ignored).
- Anything outside sshd.

## Attacks on the tool
| Threat | Defence | What remains |
|---|---|---|
| Username contains `from <fake IP>` | IP is read from the end of the message | Ambiguous key-login lines are dropped |
| Very long username truncates the line | Messages over 900 characters are rejected | Those attempts are **not counted**: watch the malformed total |
| Escape codes or HTML in usernames | Escaped before output, strict CSP in the report | Look-alike letters are not detected |
| Prompt injection | Usernames and raw lines are never sent to the LLM | The LLM can still be wrong |
| Malicious model file | HMAC signature checked before loading | Useless if the attacker can read the key |
| Forged log lines (`logger -t sshd` by a local user) | None | An innocent IP can be framed: never auto-block from this |
| Logs deleted or edited by an attacker with root | None | Ship logs to another machine |
| Attack traffic in training data | Train on reviewed, normal logs | The tool cannot check this |
| Huge log exhausts memory | None | Split large files |
