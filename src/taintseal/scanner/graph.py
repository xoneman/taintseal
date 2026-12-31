"""Per-profile capability graph, Lethal Trifecta analysis, static pins, Mermaid & SARIF 2.1.0."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from taintseal import __version__
from taintseal.models import StaticPin
from taintseal.policy import canonical_json_bytes
from taintseal.remote_proxy import sanitize_url
from taintseal.scanner.mcp_config import DiscoveredProfile


@dataclass
class Finding:
    rule_id: str  # TS001 | TS002 | TS003
    severity: str  # critical | high | medium
    sarif_level: str  # error | warning | note
    profile: str
    message: str
    file: str = ""
    line: int = 1
    path_nodes: list[str] = field(default_factory=list)


@dataclass
class ScanReport:
    profiles: list[DiscoveredProfile] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    blast_radius_scores: dict[str, int] = field(default_factory=dict)

    def findings_for_profile(self, profile_name: str) -> list[Finding]:
        return [f for f in self.findings if f.profile == profile_name]


def analyze_profiles(profiles: list[DiscoveredProfile]) -> ScanReport:
    """Enumerate Toxic Flows per isolated trust-domain profile and compute blast-radius scores."""
    report = ScanReport(profiles=profiles)

    for prof in profiles:
        sources = [t for t in prof.tools if "source:untrusted" in t.tags]
        secrets_or_conf = [t for t in prof.tools if "read:secret" in t.tags or "read:confidential" in t.tags]
        egress = [t for t in prof.tools if "sink:external_egress" in t.tags]
        priv_write = [t for t in prof.tools if "sink:privileged_write" in t.tags]
        persist_mem = [t for t in prof.tools if "sink:persistent_memory" in t.tags]

        score = 0
        # TS001: Lethal Trifecta — emit one finding per distinct sink so PR diffs catch new sinks.
        seen_sinks: set[tuple[str, str]] = set()
        sinks = []
        for t in (*egress, *priv_write):
            sk = (t.server, t.name)
            if sk not in seen_sinks:
                seen_sinks.add(sk)
                sinks.append(t)
        if sources and secrets_or_conf and sinks:
            src = sources[0]
            sens = secrets_or_conf[0]
            for sink in sinks[:20]:
                report.findings.append(
                    Finding(
                        rule_id="TS001",
                        severity="critical",
                        sarif_level="error",
                        profile=prof.name,
                        message=(
                            f"Lethal Trifecta in profile '{prof.name}': "
                            f"untrusted source '{src.name}' + sensitive read '{sens.name}' + sink '{sink.name}'."
                        ),
                        file=sink.source_file or src.source_file,
                        line=sink.line or 1,
                        path_nodes=[src.name, sens.name, sink.name],
                    )
                )
            score += 60

        # TS002: Persistent Memory Poisoning — emit per distinct persistent-memory sink.
        if sources and persist_mem:
            src = sources[0]
            for mem in persist_mem[:20]:
                report.findings.append(
                    Finding(
                        rule_id="TS002",
                        severity="high",
                        sarif_level="error",
                        profile=prof.name,
                        message=(
                            f"Persistent memory poisoning risk in profile '{prof.name}': "
                            f"untrusted source '{src.name}' can flow into '{mem.name}'."
                        ),
                        file=mem.source_file or src.source_file,
                        line=mem.line or 1,
                        path_nodes=[src.name, mem.name],
                    )
                )
            score += 25

        # TS003: Unpinned MCP Server Version / Remote Unpinned Endpoint
        for srv in prof.servers:
            if not srv.pinned:
                if srv.transport != "stdio" and srv.url:
                    msg = (
                        f"Remote unpinned MCP server '{srv.name}' ({srv.transport}): {sanitize_url(srv.url)} "
                        f"(remote MCP endpoints can drift without version/digest pinning)."
                    )
                else:
                    msg = (
                        f"Unpinned MCP server '{srv.name}' launch spec: "
                        f"{' '.join(srv.command)} (pin an explicit version to prevent supply-chain drift)."
                    )
                report.findings.append(
                    Finding(
                        rule_id="TS003",
                        severity="medium",
                        sarif_level="warning",
                        profile=prof.name,
                        message=msg,
                        file=srv.source_file,
                        line=1,
                        path_nodes=[srv.name],
                    )
                )
                score += 15

        report.blast_radius_scores[prof.name] = min(100, score)

    return report


def extract_static_pins(root: Path, profiles: list[DiscoveredProfile]) -> dict[str, StaticPin]:
    """Compute CI-safe static pins for MCP launch specs and Python tool signatures/docstrings/sinks."""
    pins: dict[str, StaticPin] = {}
    root_res = root.resolve(strict=False)

    # Count server names across profiles to avoid silent pin collisions.
    srv_name_counts: dict[str, int] = {}
    for prof in profiles:
        for srv in prof.servers:
            srv_name_counts[srv.name] = srv_name_counts.get(srv.name, 0) + 1

    for prof in profiles:
        for srv in prof.servers:
            safe_cmd = [srv.transport, sanitize_url(srv.url)] if (srv.transport != "stdio" and srv.url) else srv.command
            ref = " ".join(safe_cmd)
            digest = hashlib.sha256(canonical_json_bytes({"command": safe_cmd, "name": srv.name})).hexdigest()
            key = f"mcp:{prof.name}:{srv.name}" if srv_name_counts.get(srv.name, 0) > 1 else f"mcp:{srv.name}"
            pins[key] = StaticPin(
                kind="mcp_server",
                ref=ref,
                pinned=srv.pinned,
                sha256=digest,
                version=srv.version,
            )
        for tool in prof.tools:
            if tool.server not in ("python", "ts"):
                continue
            rel = tool.source_file
            try:
                rel = Path(tool.source_file).resolve(strict=False).relative_to(root_res).as_posix()
            except ValueError:
                pass
            payload = {
                "name": tool.name,
                "signature": tool.signature_text,
                "docstring": tool.docstring,
                "sinks": sorted(tool.sinks),
            }
            digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
            prefix = "py" if tool.server == "python" else "ts"
            pin_kind: Literal["python_tool", "ts_tool"] = "python_tool" if tool.server == "python" else "ts_tool"
            pins[f"{prefix}:{rel}:{tool.name}"] = StaticPin(
                kind=pin_kind,
                ref=f"{rel}:{tool.name}",
                pinned=True,
                sha256=digest,
                sinks=sorted(tool.sinks),
            )
    return pins


def _esc_mermaid(label: str) -> str:
    return (
        label.replace("\r", " ")
        .replace("\n", " ")
        .replace('"', "'")
        .replace("[", "(")
        .replace("]", ")")
        .replace("`", "'")
    )


def render_mermaid(report: ScanReport) -> str:
    """Render a Mermaid flowchart of discovered profiles and Toxic Flow paths."""
    lines = ["flowchart LR"]
    for i, prof in enumerate(report.profiles):
        safe_prof = f"P{i}"
        lines.append(
            f'    subgraph {safe_prof}["{_esc_mermaid(prof.name)} (score: {report.blast_radius_scores.get(prof.name, 0)})"]'
        )
        for j, tool in enumerate(prof.tools):
            nid = f"{safe_prof}_T{j}"
            tag_label = ", ".join(tool.tags) if tool.tags else "neutral"
            lines.append(f'        {nid}["{_esc_mermaid(tool.name)}<br/>{_esc_mermaid(tag_label)}"]')
        for f in report.findings_for_profile(prof.name):
            if len(f.path_nodes) >= 2:
                name_to_id = {t.name: f"{safe_prof}_T{j}" for j, t in enumerate(prof.tools)}
                for a, b in zip(f.path_nodes, f.path_nodes[1:], strict=False):
                    if a in name_to_id and b in name_to_id:
                        lines.append(f"        {name_to_id[a]} -->|{_esc_mermaid(f.rule_id)}| {name_to_id[b]}")
        lines.append("    end")
    return "\n".join(lines)


def render_sarif(report: ScanReport, root: Path | None = None) -> dict[str, Any]:
    """Render findings as a valid SARIF 2.1.0 dictionary for GitHub Code Scanning."""
    rules_meta = {
        "TS001": {
            "id": "TS001",
            "name": "LethalTrifecta",
            "shortDescription": {"text": "Agent profile combines untrusted input, sensitive read, and privileged/egress sink."},
        },
        "TS002": {
            "id": "TS002",
            "name": "PersistentMemoryPoisoning",
            "shortDescription": {"text": "Untrusted input can flow into persistent memory or agent configuration files."},
        },
        "TS003": {
            "id": "TS003",
            "name": "UnpinnedMCPServer",
            "shortDescription": {"text": "MCP server launch command does not pin an explicit package version."},
        },
    }
    root_res = root.resolve(strict=False) if root is not None else None
    results = []
    for f in report.findings:
        uri = f.file or f.profile
        if root_res is not None and f.file:
            try:
                uri = Path(f.file).resolve(strict=False).relative_to(root_res).as_posix()
            except ValueError:
                uri = Path(f.file).as_posix()
        elif f.file:
            uri = Path(f.file).as_posix()
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.sarif_level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {"profile": f.profile, "severity": f.severity},
            }
        )
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TaintSeal",
                        "version": __version__,
                        "rules": list(rules_meta.values()),
                    }
                },
                "results": results,
            }
        ],
    }
