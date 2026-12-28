#!/usr/bin/env python3
"""Phase 0 benchmark harness: statically scan local/cloned public Agent & MCP repos."""

from __future__ import annotations

import argparse
import csv
import io
import time
from pathlib import Path

from taintseal.scanner import analyze_profiles, discover_host_configs, scan_python_repo, scan_ts_js_repo


def benchmark_repo(repo_path: Path, *, include_tests: bool = False) -> dict[str, object]:
    t0 = time.perf_counter()
    host_profiles = discover_host_configs(repo_path, include_user_configs=False, include_tests=include_tests)
    py_profiles, py_warnings = scan_python_repo(repo_path, include_tests=include_tests)
    ts_profiles, ts_warnings = scan_ts_js_repo(repo_path, include_tests=include_tests)
    warnings = [*py_warnings, *ts_warnings]
    report = analyze_profiles([*host_profiles, *py_profiles, *ts_profiles])
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "repo": repo_path.name,
        "profiles": len(report.profiles),
        "findings": len(report.findings),
        "critical": sum(1 for f in report.findings if f.severity == "critical"),
        "high": sum(1 for f in report.findings if f.severity == "high"),
        "medium": sum(1 for f in report.findings if f.severity == "medium"),
        "warnings": len(warnings),
        "scan_ms": round(elapsed_ms, 2),
    }


def render_rows(rows: list[dict[str, object]], fmt: str) -> str:
    cols = ["repo", "profiles", "findings", "critical", "high", "medium", "warnings", "scan_ms"]
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)
        return buf.getvalue()
    lines = [
        "| Repo | Profiles | Findings | Critical | High | Medium | Warnings | Scan (ms) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        lines.append(
            f"| `{r['repo']}` | {r['profiles']} | {r['findings']} | {r['critical']} | "
            f"{r['high']} | {r['medium']} | {r['warnings']} | {r['scan_ms']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark TaintSeal across local Agent/MCP repositories.")
    parser.add_argument("repos", nargs="+", type=Path, help="Paths to repositories to benchmark.")
    parser.add_argument("--format", choices=["markdown", "csv"], default="markdown")
    parser.add_argument("--include-tests", action="store_true", help="Include tests/, templates/, and test_*.py files.")
    args = parser.parse_args(argv)

    rows = [benchmark_repo(p.resolve(strict=False), include_tests=args.include_tests) for p in args.repos]
    print(render_rows(rows, args.format), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
