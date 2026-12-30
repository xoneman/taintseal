"""Static base-vs-head PR blast-radius diff and Markdown comment renderer."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from taintseal.models import Lockfile, StaticPin
from taintseal.policy import load_lockfile
from taintseal.scanner import (
    Finding,
    ScanReport,
    analyze_profiles,
    discover_host_configs,
    extract_static_pins,
    render_mermaid,
    scan_python_repo,
    scan_ts_js_repo,
)


@dataclass
class PinDrift:
    key: str
    old_ref: str
    new_ref: str
    old_sha256: str
    new_sha256: str


@dataclass
class PRDiffSummary:
    new_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)
    static_pin_drifts: list[PinDrift] = field(default_factory=list)
    new_unpinned_servers: list[StaticPin] = field(default_factory=list)
    blast_radius_deltas: dict[str, tuple[int, int]] = field(default_factory=dict)
    mermaid_graph: str = ""


def _finding_key(f: Finding) -> tuple[str, str, tuple[str, ...]]:
    return (f.rule_id, f.profile, tuple(f.path_nodes))


def diff_reports(
    base_report: ScanReport,
    head_report: ScanReport,
    lockfile: Lockfile | None,
    head_static_pins: dict[str, StaticPin],
) -> PRDiffSummary:
    """Compute new/resolved Toxic Flows, static pin drifts, and unpinned MCP additions."""
    base_keys = {_finding_key(f) for f in base_report.findings}
    head_keys = {_finding_key(f) for f in head_report.findings}

    new_findings = [f for f in head_report.findings if _finding_key(f) not in base_keys]
    resolved_findings = [f for f in base_report.findings if _finding_key(f) not in head_keys]

    pin_drifts: list[PinDrift] = []
    new_unpinned: list[StaticPin] = []
    base_pins = lockfile.static_pins if lockfile is not None else {}

    for key, head_pin in head_static_pins.items():
        if key in base_pins:
            base_pin = base_pins[key]
            if base_pin.sha256 != head_pin.sha256:
                pin_drifts.append(
                    PinDrift(
                        key=key,
                        old_ref=base_pin.ref,
                        new_ref=head_pin.ref,
                        old_sha256=base_pin.sha256[:12],
                        new_sha256=head_pin.sha256[:12],
                    )
                )
        elif head_pin.kind == "mcp_server" and not head_pin.pinned:
            new_unpinned.append(head_pin)

    deltas: dict[str, tuple[int, int]] = {}
    all_profiles = set(base_report.blast_radius_scores) | set(head_report.blast_radius_scores)
    for prof in sorted(all_profiles):
        b = base_report.blast_radius_scores.get(prof, 0)
        h = head_report.blast_radius_scores.get(prof, 0)
        if b != h:
            deltas[prof] = (b, h)

    return PRDiffSummary(
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        static_pin_drifts=pin_drifts,
        new_unpinned_servers=new_unpinned,
        blast_radius_deltas=deltas,
        mermaid_graph=render_mermaid(head_report) if new_findings else "",
    )


def _esc_md_cell(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").replace("`", "\\`")


def _esc_md_code(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").replace("`", "'")


def render_pr_comment_markdown(diff: PRDiffSummary) -> str:
    """Render a concise GitHub PR comment summarizing blast-radius changes."""
    lines = ["## TaintSeal Static PR Security Report", ""]

    if not diff.new_findings and not diff.static_pin_drifts and not diff.new_unpinned_servers:
        lines.append("No new toxic flows or static lockfile drifts detected in this PR.")
        if diff.resolved_findings:
            lines.append(f"\nResolved findings: **{len(diff.resolved_findings)}**.")
        return "\n".join(lines)

    if diff.new_findings:
        lines.extend(
            [
                f"### New Toxic Flows ({len(diff.new_findings)})",
                "",
                "| Rule | Severity | Profile | Finding |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in diff.new_findings:
            lines.append(
                f"| `{_esc_md_code(f.rule_id)}` | **{_esc_md_cell(f.severity)}** | "
                f"`{_esc_md_code(f.profile)}` | {_esc_md_cell(f.message)} |"
            )
        lines.append("")

    if diff.static_pin_drifts:
        lines.extend(
            [
                f"### Static Lockfile Drift ({len(diff.static_pin_drifts)})",
                "",
                "| Pin Key | Lockfile Spec | PR Spec | Hash |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for d in diff.static_pin_drifts:
            lines.append(
                f"| `{_esc_md_code(d.key)}` | `{_esc_md_code(d.old_ref)}` | "
                f"`{_esc_md_code(d.new_ref)}` | `{_esc_md_code(d.old_sha256)}` -> `{_esc_md_code(d.new_sha256)}` |"
            )
        lines.append("")

    if diff.new_unpinned_servers:
        lines.extend(
            [
                f"### Unpinned MCP Servers ({len(diff.new_unpinned_servers)})",
                "",
            ]
        )
        for srv in diff.new_unpinned_servers:
            lines.append(f"- `{_esc_md_code(srv.ref)}` (pin an explicit package version)")
        lines.append("")

    if diff.blast_radius_deltas:
        lines.extend(["### Blast-Radius Score Changes", ""])
        for prof, (b, h) in diff.blast_radius_deltas.items():
            lines.append(f"- `{_esc_md_code(prof)}`: {b} -> {h}")
        lines.append("")

    if diff.mermaid_graph:
        safe_graph = diff.mermaid_graph.replace("```", "'''")
        lines.extend(["<details><summary>Capability Graph</summary>", "", "```mermaid", safe_graph, "```", "</details>", ""])

    return "\n".join(lines)


def _scan_dir(root: Path) -> tuple[ScanReport, dict[str, StaticPin]]:
    host_profiles = discover_host_configs(root, include_user_configs=False)
    py_profiles, _ = scan_python_repo(root)
    ts_profiles, _ = scan_ts_js_repo(root)
    profiles = [*host_profiles, *py_profiles, *ts_profiles]
    return analyze_profiles(profiles), extract_static_pins(root, profiles)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render static TaintSeal PR diff comment.")
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--head", type=Path, required=True)
    parser.add_argument("--lockfile", type=Path, default=None)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    base_report, _ = _scan_dir(args.base.resolve(strict=False))
    head_report, head_pins = _scan_dir(args.head.resolve(strict=False))
    lockfile = load_lockfile(args.lockfile) if (args.lockfile and args.lockfile.exists()) else None
    diff = diff_reports(base_report, head_report, lockfile, head_pins)
    md = render_pr_comment_markdown(diff)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(md + "\n", encoding="utf-8")
    if args.json_out is not None:
        args.json_out.write_text(
            json.dumps(
                {
                    "new_findings": len(diff.new_findings),
                    "static_pin_drifts": len(diff.static_pin_drifts),
                    "new_unpinned_servers": len(diff.new_unpinned_servers),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
