import pytest

from authsentry import ml
from authsentry.features import windows
from authsentry.generator import generate
from authsentry.parser import parse_lines


def data(scenario, seed, hours=24):
    return parse_lines(generate(scenario, seed, hours)[0], year=2026).events


def test_features_are_bounded():
    for w in windows(data("mixed", 2)):
        failures, ratio, users, invalid, gap, ips = w.values
        assert failures >= 1 and 0 < ratio <= 1 and 0 <= invalid <= 1
        assert users >= 1 and gap >= 0 and ips >= 1


def test_train_detect_and_signed_round_trip(tmp_path):
    bundle = ml.train(data("normal", 1, 24 * 7))
    path = tmp_path / "m.joblib"
    ml.save(bundle, path)
    attack = data("bruteforce", 9)
    assert ml.detect(attack, ml.load(path)) == ml.detect(attack, bundle)
    assert ml.detect(attack, bundle)


def test_tampered_or_unsigned_model_is_not_loaded(tmp_path, monkeypatch):
    path = tmp_path / "m.joblib"
    ml.save({"models": {}}, path)
    path.write_bytes(path.read_bytes() + b"x")
    monkeypatch.setattr(ml.joblib, "load", lambda *_: pytest.fail("must not load"))
    with pytest.raises(ValueError):
        ml.load(path)
    (tmp_path / "m.joblib.sig").write_text("é")
    with pytest.raises(ValueError):
        ml.load(path)


def test_too_little_training_data():
    with pytest.raises(ValueError):
        ml.train([])
