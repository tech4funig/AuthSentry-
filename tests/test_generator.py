import ipaddress
import json

import pytest

from authsentry.generator import ATTACKS, SCENARIOS, generate, write_dataset
from authsentry.parser import parse_lines

NETWORKS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("fmt", ["iso", "syslog"])
def test_output_parses_and_uses_documentation_ips(scenario, fmt):
    lines, _ = generate(scenario, seed=3, fmt=fmt)
    result = parse_lines(lines, year=2026)
    assert result.malformed == 0
    for event in result.events:
        assert any(ipaddress.ip_address(event.source_ip) in n for n in NETWORKS)


def test_reproducible_and_labelled(tmp_path):
    assert generate("mixed", 5) == generate("mixed", 5)
    assert generate("mixed", 5) != generate("mixed", 6)
    lines, labels = generate("mixed", 5)
    truth = write_dataset(tmp_path / "a.log", lines, labels)
    assert [x["attack_type"] for x in json.loads(truth.read_text())] == list(ATTACKS)
    assert generate("normal", 5)[1] == []


def test_bad_arguments():
    with pytest.raises(ValueError):
        generate("nope", 1)
