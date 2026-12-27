import pytest

from authsentry.parser import parse_lines


@pytest.fixture(autouse=True)
def isolated_key(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))


def line(msg, second=0, proc="sshd", minute=0):
    return f"2026-01-05T00:{minute:02d}:{second:02d}+00:00 host {proc}[100]: {msg}"


def events(*lines):
    return parse_lines(lines, year=2026).events
