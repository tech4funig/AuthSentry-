from authsentry.cli import main


def test_full_workflow_without_ollama(tmp_path, capsys):
    normal, demo = str(tmp_path / "normal.log"), str(tmp_path / "demo.log")
    model, page = str(tmp_path / "model.joblib"), tmp_path / "report.html"
    assert main(["generate", "--scenario", "normal", "--hours", "168", "--out", normal]) == 0
    assert main(["generate", "--out", demo]) == 0
    assert main(["train", normal, "--model", model]) == 0
    assert main(["scan", demo, "--model", model, "--report", str(page), "--explain",
                 "--ollama-url", "http://127.0.0.1:1"]) == 0
    captured = capsys.readouterr()
    assert "Alerts:" in captured.out and "no AI explanations" in captured.err
    assert page.read_text().startswith("<!doctype html>")


def test_missing_file(capsys):
    assert main(["scan", "does-not-exist.log"]) == 2
    assert "error:" in capsys.readouterr().err
