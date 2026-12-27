"""Terminal summary and a self-contained HTML report."""

from html import escape

from .models import Alert, ParseResult
from .sanitize import clean


def _details(alert: Alert) -> str:
    ips = ", ".join(list(alert.sources)[:5])
    if len(alert.sources) > 5:
        ips += f" and {len(alert.sources) - 5} more"
    users = ", ".join(clean(u, 32) for u in alert.users[:5])
    blocks: dict[str, list[str]] = {}
    for key, value in alert.facts.items():
        name, _, fact = key.partition(".")
        blocks.setdefault(name, []).append(f"{fact}={value:g}")
    lines = [f"from {ips} | at least {sum(alert.sources.values())} failed attempts",
             f"users: {users}"]
    lines += [f"{name}: {', '.join(values)}" for name, values in blocks.items()]
    return "\n".join(lines)


def terminal(parsed: ParseResult, alerts: list[Alert], notes: dict[int, str]) -> str:
    out = [f"Lines: {parsed.total} (parsed {parsed.parsed}, ignored {parsed.ignored}, "
           f"malformed {parsed.malformed})", f"Alerts: {len(alerts)}"]
    for i, a in enumerate(alerts):
        out.append(f"\n[{i + 1}] {a.reason} ({a.detector})  {a.start:%Y-%m-%d %H:%M:%S} "
                   f"to {a.end:%Y-%m-%d %H:%M:%S} UTC")
        out += [f"    {line}" for line in _details(a).split("\n")]
        if i in notes:
            out.append("    AI explanation (may be wrong):")
            out += [f"      {clean(line, 400)}" for line in notes[i].splitlines()[:20]]
    return "\n".join(out)


def html_report(parsed: ParseResult, alerts: list[Alert], notes: dict[int, str]) -> str:
    first = min((a.start for a in alerts), default=None)
    last = max((a.end for a in alerts), default=None)
    span = max((last - first).total_seconds(), 1) if alerts else 1
    rows = []
    for i, a in enumerate(alerts):
        left = (a.start - first).total_seconds() / span * 100
        width = min(max((a.end - a.start).total_seconds() / span * 100, 0.5), 100 - left)
        note = ""
        if i in notes:
            text = "\n".join(clean(line, 400) for line in notes[i].splitlines()[:20])
            note = f"<p><b>AI explanation (may be wrong)</b></p><pre>{escape(text)}</pre>"
        rows.append(
            f"<section><h2>{i + 1}. {escape(a.reason)} <small>{escape(a.detector)}</small></h2>"
            f"<p>{a.start:%Y-%m-%d %H:%M:%S} to {a.end:%Y-%m-%d %H:%M:%S} UTC</p>"
            f'<div class="track"><div style="margin-left:{left:.2f}%;width:{width:.2f}%"></div>'
            f"</div><p>{escape(_details(a))}</p>{note}</section>"
        )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<title>AuthSentry report</title><style>body{font-family:sans-serif;max-width:60em;"
        "margin:auto;padding:1em}.track{background:#ddd;height:12px}"
        ".track div{background:#c0392b;height:12px}pre,p{white-space:pre-wrap;"
        "overflow-wrap:anywhere}</style></head><body><h1>AuthSentry report</h1>"
        f"<p>{parsed.total} lines, {parsed.malformed} malformed, {len(alerts)} alerts</p>"
        + "".join(rows)
        + "</body></html>"
    )
