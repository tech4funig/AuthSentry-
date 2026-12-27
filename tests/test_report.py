from conftest import events, line

from authsentry import report, rules
from authsentry.models import ParseResult
from authsentry.sanitize import clean

HOSTILE = "<script>alert(1)</script>\x1b[2J\x07\u202e"


def alerts():
    lines = [line(f"Failed password for {HOSTILE}{i} from 203.0.113.9 port {i + 1} ssh2", i)
             for i in range(12)]
    return rules.detect(events(*lines))


def test_terminal_has_no_escape_sequences():
    text = report.terminal(ParseResult(), alerts(), {0: "note \x1b]0;pwned\x07"})
    assert all(c.isprintable() or c == "\n" for c in text)


def test_html_is_escaped():
    page = report.html_report(ParseResult(), alerts(), {0: "<img src=x onerror=1>"})
    assert "<script" not in page and "<img" not in page and "\x1b" not in page
    assert "&lt;script&gt;" in page


def test_empty_report_and_truncation():
    assert "0 alerts" in report.html_report(ParseResult(), [], {})
    assert clean("a" * 100, 10) == "a" * 10 + "..."
