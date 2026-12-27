"""Make untrusted text safe to print. HTML output also needs html.escape."""


def clean(text: str, limit: int = 80) -> str:
    """Replace control, escape and bidirectional characters, and cap the length."""
    safe = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text[:limit])
    return safe + ("..." if len(text) > limit else "")
