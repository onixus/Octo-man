#!/usr/bin/env python3
"""Compare load-test metrics JSON against Octo-man baselines."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

DEFAULT_BASELINES = Path(__file__).resolve().parent / "baselines" / "octo-man.json"


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def find_baseline(entries: list[dict[str, Any]], metrics: dict[str, Any]) -> dict[str, Any] | None:
    host_count = int(metrics.get("host_count", metrics.get("target_count", 0)))
    resume = bool(metrics.get("resume_test", False))
    matches = [
        entry
        for entry in entries
        if int(entry["host_count"]) == host_count and bool(entry["resume_test"]) == resume
    ]
    if not matches:
        return None
    if len(matches) == 1:
        return matches[0]
    return min(matches, key=lambda entry: abs(int(entry["host_count"]) - host_count))


def compare_run(
    metrics: dict[str, Any],
    baseline: dict[str, Any],
    *,
    tolerance_sec: float,
    tolerance_pct: float,
) -> dict[str, Any]:
    current_duration = float(metrics["duration_sec"])
    baseline_duration = float(baseline["duration_sec"])
    max_duration = baseline_duration * (1.0 + tolerance_pct) + tolerance_sec
    duration_delta = current_duration - baseline_duration
    duration_ok = current_duration <= max_duration

    target_count = int(metrics.get("target_count", 0))
    alive = int(metrics.get("alive_hosts") or 0)
    ports = int(metrics.get("open_port_matches") or 0)
    baseline_alive = int(baseline["alive_hosts"])
    baseline_ports = int(baseline["open_port_matches"])

    quality_ok = (
        bool(metrics.get("passed", False))
        and alive >= baseline_alive
        and ports >= baseline_ports
        and target_count == int(baseline["target_count"])
    )

    return {
        "baseline_id": baseline["id"],
        "baseline_label": baseline["label"],
        "baseline_source": f"{baseline['source_repo']}#{baseline['source_run']}",
        "host_count": int(baseline["host_count"]),
        "resume_test": bool(baseline["resume_test"]),
        "baseline_duration_sec": baseline_duration,
        "current_duration_sec": current_duration,
        "duration_delta_sec": round(duration_delta, 1),
        "max_allowed_duration_sec": round(max_duration, 1),
        "duration_ok": duration_ok,
        "baseline_alive": baseline_alive,
        "current_alive": alive,
        "baseline_ports": baseline_ports,
        "current_ports": ports,
        "quality_ok": quality_ok,
        "passed": duration_ok and quality_ok,
    }


def format_markdown(report: dict[str, Any]) -> str:
    comparison = report["comparison"]
    if comparison is None:
        return (
            "# Load test comparison\n\n"
            f"No Octo-man baseline for host_count={report['metrics']['host_count']} "
            f"resume_test={report['metrics']['resume_test']}.\n"
        )

    status = "PASS" if comparison["passed"] else "FAIL"
    lines = [
        "# Load test comparison vs Octo-man",
        "",
        f"**Status:** {status}",
        "",
        "| Metric | Octo-man baseline | This run | Delta | OK |",
        "|--------|-------------------|----------|-------|-----|",
        (
            f"| Scan time | {comparison['baseline_duration_sec']:.0f}s "
            f"({comparison['baseline_source']}) | "
            f"{comparison['current_duration_sec']:.0f}s | "
            f"{comparison['duration_delta_sec']:+.0f}s | "
            f"{'yes' if comparison['duration_ok'] else 'no'} |"
        ),
        (
            f"| Alive hosts | {comparison['baseline_alive']}/{comparison['host_count']} | "
            f"{comparison['current_alive']}/{comparison['host_count']} | — | "
            f"{'yes' if comparison['quality_ok'] else 'no'} |"
        ),
        (
            f"| Open ports | {comparison['baseline_ports']}/{comparison['host_count']} | "
            f"{comparison['current_ports']}/{comparison['host_count']} | — | "
            f"{'yes' if comparison['quality_ok'] else 'no'} |"
        ),
        "",
        f"Allowed scan time: ≤ {comparison['max_allowed_duration_sec']:.0f}s "
        f"(baseline + {report['tolerance_pct']:.0%} + {report['tolerance_sec']:.0f}s).",
        "",
        f"Baseline profile: **{comparison['baseline_label']}** (`{comparison['baseline_id']}`).",
    ]
    return "\n".join(lines) + "\n"


def build_report(
    metrics_path: Path,
    baselines_path: Path,
    *,
    tolerance_sec: float,
    tolerance_pct: float,
) -> dict[str, Any]:
    metrics = _load_json(metrics_path)
    baseline_doc = _load_json(baselines_path)
    baseline = find_baseline(baseline_doc.get("entries", []), metrics)
    comparison = (
        compare_run(metrics, baseline, tolerance_sec=tolerance_sec, tolerance_pct=tolerance_pct)
        if baseline is not None
        else None
    )
    return {
        "metrics_file": str(metrics_path),
        "baselines_file": str(baselines_path),
        "tolerance_sec": tolerance_sec,
        "tolerance_pct": tolerance_pct,
        "metrics": metrics,
        "comparison": comparison,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metrics", type=Path, help="Path to load-test metrics JSON")
    parser.add_argument(
        "--baselines",
        type=Path,
        default=DEFAULT_BASELINES,
        help=f"Baseline manifest (default: {DEFAULT_BASELINES})",
    )
    parser.add_argument(
        "--tolerance-sec",
        type=float,
        default=15.0,
        help="Absolute seconds added to allowed duration (default: 15)",
    )
    parser.add_argument(
        "--tolerance-pct",
        type=float,
        default=0.25,
        help="Relative duration slack vs baseline (default: 0.25 = 25%%)",
    )
    parser.add_argument("--output", type=Path, help="Write JSON comparison report")
    parser.add_argument("--markdown", type=Path, help="Write Markdown summary")
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit 1 when duration or quality regresses vs baseline",
    )
    args = parser.parse_args(argv)

    report = build_report(
        args.metrics,
        args.baselines,
        tolerance_sec=args.tolerance_sec,
        tolerance_pct=args.tolerance_pct,
    )
    markdown = format_markdown(report)
    print(markdown)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(markdown, encoding="utf-8")

    comparison = report["comparison"]
    if comparison is None:
        print(
            f"[compare] no baseline for host_count={report['metrics'].get('host_count')} "
            f"resume_test={report['metrics'].get('resume_test')}",
            file=sys.stderr,
        )
        return 0

    if args.fail_on_regression and not comparison["passed"]:
        print("[compare] regression vs Octo-man baseline", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
