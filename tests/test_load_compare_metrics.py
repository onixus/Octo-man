"""Unit tests for load-test metrics comparison."""

from __future__ import annotations

import json
from pathlib import Path

from tests.load.compare_metrics import build_report, find_baseline, format_markdown


def _baseline_doc() -> dict:
    return json.loads(
        (Path(__file__).resolve().parents[1] / "tests/load/baselines/octo-man.json").read_text(
            encoding="utf-8"
        )
    )


def test_find_baseline_matches_host_count_and_resume() -> None:
    entries = _baseline_doc()["entries"]
    metrics = {"host_count": 32, "resume_test": True}
    baseline = find_baseline(entries, metrics)
    assert baseline is not None
    assert baseline["id"] == "heavy-32-resume"


def test_compare_passes_when_within_tolerance(tmp_path: Path) -> None:
    metrics = {
        "passed": True,
        "host_count": 32,
        "target_count": 32,
        "resume_test": False,
        "duration_sec": 48.0,
        "alive_hosts": 32,
        "open_port_matches": 32,
    }
    metrics_path = tmp_path / "metrics.json"
    metrics_path.write_text(json.dumps(metrics), encoding="utf-8")
    baselines = Path(__file__).resolve().parents[1] / "tests/load/baselines/octo-man.json"
    report = build_report(metrics_path, baselines, tolerance_sec=15.0, tolerance_pct=0.25)
    assert report["comparison"] is not None
    assert report["comparison"]["passed"] is True
    assert "PASS" in format_markdown(report)


def test_compare_fails_on_slow_run(tmp_path: Path) -> None:
    metrics = {
        "passed": True,
        "host_count": 32,
        "target_count": 32,
        "resume_test": False,
        "duration_sec": 120.0,
        "alive_hosts": 32,
        "open_port_matches": 32,
    }
    metrics_path = tmp_path / "metrics.json"
    metrics_path.write_text(json.dumps(metrics), encoding="utf-8")
    baselines = Path(__file__).resolve().parents[1] / "tests/load/baselines/octo-man.json"
    report = build_report(metrics_path, baselines, tolerance_sec=15.0, tolerance_pct=0.25)
    assert report["comparison"] is not None
    assert report["comparison"]["passed"] is False
