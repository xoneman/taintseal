# AGENTS.md — TaintSeal Workspace Guide

## 1. Overview, Hard Constraints & Product Boundary
**TaintSeal** is a deterministic **Information-Flow Control (IFC)** security toolkit for AI agents and MCP tooling: static Toxic-Flow scanner (`TS001`–`TS003`, SARIF/Mermaid), argument-conditional IFC engine (`R1`–`R4` + hard-deny `R3-VALUE`), SQLite WAL cross-process taint store (`0600`), one-time HITL tokens (`ts_*`), SHA-256 hash-chained `audit.jsonl`, async MCP `stdio` proxy, Claude Code hooks, Python SDK, and pure-static GitHub Action.
- **Hard constraints**: zero daemon, zero LLM in the hot path (`<5ms` p99 local); runtime dependencies strictly `pydantic`, `pyyaml`, `typer`, `rich`, and stdlib; `action/action.yml` and CI never invoke `--introspect` or execute untrusted target code.
- **Scope boundary (explicit refusal rule)**: stay sharp and narrow on deterministic tool-layer IFC. Explicitly refuse expansion into generic DLP/PII suites, ML/NER detectors, LLM chat/HTTP gateways, response redaction/de-masking, or general IAM/PAM platforms.

## 2. Start-of-Session Onboarding
1. Read `docs/STATUS.md` and run `git log -n 10 --oneline`.
2. Read `README.md`, `CHANGELOG.md`, and `CONTRIBUTING.md` for public contracts and workflow.

## 3. Engineering & Quality Governance
- **Automate Over Prose**: When a post-mortem uncovers a checkable oversight, add an automated test or CI check (e.g., `tests/test_github_action.py`, `.github/workflows/ci.yml`) rather than expanding `AGENTS.md`. Keep this guide concise.
- **Two-Gate Review, Lean Execution**: Every feature/security iteration requires (1) numbered, quantitative **Acceptance Criteria (Definition of Done)** before coding, and (2) at least one **whole-branch adversarial review** before merging to `main` (fail-closed edges, failure-path atomicity, paired positive counterparts, no weakened assertions). Sequential single-thread TDD is fine in between; pure doc/typo edits skip whole-branch review.
- **Strict TDD & CI Parity**: Follow `RED -> GREEN -> REFACTOR`. Run both `.venv/bin/python -m pytest -v` and bare `.venv/bin/pytest -v`; avoid `uv sync` unless deps change. Keep the `tests/conftest.py` default-`~/.taintseal` tripwire active and test changed entry points (e.g., `CliRunner`). Fix newly discovered defects immediately and re-run affected verification.
- **Privileged & Failure-Path Discipline**: State-mutating/privileged CLI commands must expose `--db`/`--log`, write `audit.jsonl`, and fail closed with zero partial state mutations, consumed tokens, or stray files.
- **No Silent Test/Threshold Weakening**: Never delete, skip, or relax assertions, broaden allowlists, or raise latency thresholds to force green CI. If adjustment is genuinely required, explain why and obtain maintainer confirmation while preserving strict local/core gates.
- **Paired Positive Counterpart for Security Allowlists**: On `engine.py`, `classifiers.py`, `parsers.py`, `value_taint.py`, `scanner/*`, `proxy.py`, and `hooks/*`, any allowlist/suppression/relaxation added for a false positive MUST be paired in the same commit with an adjacent positive attack test proving malicious variants stay fail-closed.
- **Strict Change-Scope & Doc Sync**: Change only what was requested (report unrelated gaps instead of expanding scope). Sync bilingual `README.md` on user-facing changes and `docs/STATUS.md` on milestones.

## 4. Language, Release & Hygiene Gate
- **Language**: Code, tests, CLI output, PR comments, and commits strictly **English**; explanatory repo Markdown (`README.md`, `docs/*.md`, `examples/**/README.md`) **bilingual (English + Chinese)** with `[English](#english) | [中文](#中文)`; chat matches user language (default Chinese). Never mention specific regional or commercial security vendors.
- **Pre-Push / Pre-Release Gate**: Full dual-mode pytest green, live demo verified (`examples/cross_server_trifecta_demo/run_demo.py`), user-perspective smoke (`--version`, `python -m taintseal`, wheel contents), remote GitHub settings matching docs (e.g., Private Vulnerability Reporting via API), and zero personal paths, private notes, proxy configs, broken README links, or stale identifiers.
- **Remote**: `https://github.com/xoneman/taintseal` (public).
