"""Optional explanations from a local Ollama model. Never changes a verdict.

Only fixed rule names, validated IPs, times and numbers are sent. Usernames and
raw lines are never sent, so log text cannot inject instructions.
"""

import json
import urllib.request
from urllib.parse import urlsplit

from .models import Alert

DEFAULT_URL = "http://127.0.0.1:11434"
SYSTEM = (
    "You explain SSH intrusion alerts to a student in simple English, in under 100 words. "
    "The verdict is already made: do not change it. Say what the pattern means and one "
    "defensive step. Do not invent facts."
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def payload(alert: Alert) -> dict:
    return {
        "detector": alert.detector,
        "reason": alert.reason,
        "start": alert.start.isoformat(),
        "end": alert.end.isoformat(),
        "source_ips": list(alert.sources)[:5],
        "facts": alert.facts,
    }


def explain(alert: Alert, model: str, url: str = DEFAULT_URL, timeout: float = 60) -> str:
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Ollama URL must be http on this machine (loopback)")
    body = {"model": model, "system": SYSTEM, "prompt": json.dumps(payload(alert)),
            "stream": False}
    request = urllib.request.Request(
        url.rstrip("/") + "/api/generate",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    # No proxies and no redirects: the data must stay on this machine.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    with opener.open(request, timeout=timeout) as response:
        answer = json.loads(response.read(100_000))
    if not isinstance(answer, dict) or not isinstance(answer.get("response"), str):
        raise ValueError("unexpected answer from Ollama")
    return answer["response"][:2000]
