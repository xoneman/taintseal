# AGENTS.md — TaintSeal Workspace Guide

## Project Overview
**TaintSeal** is a deterministic **Information-Flow Control (IFC)** security toolkit for AI agents and MCP tooling. It includes:
- Static multi-profile capability & Toxic-Flow scanner (`TS001` Lethal Trifecta, `TS002` Persistent Memory Poisoning, `TS003` Unpinned / Remote MCP Servers) with SARIF 2.1.0 & Mermaid output
- Argument-conditional deterministic policy engine (`R1`–`R4`) with SQLite WAL cross-process taint state, one-time HITL approval tokens, and SHA-256 hash-chained `audit.jsonl`
- Transparent async MCP `stdio` JSON-RPC 2.0 proxy (`tools/list` schema pinning + `prompts/get` canonical hash verification)
- Claude Code native hook adapter (`SessionStart` / `PreToolUse` / `PostToolUse`) sharing taint state with the MCP proxy
- In-process Python runtime SDK (`TaintSession`, `@guard_tool`, `wrap_tool_callable`)
- Pure-static GitHub Action + PR blast-radius diff (`action/action.yml`, `action/pr_comment.py`, never runs `--introspect` in CI)

### Hard Architecture Constraints
- **Zero daemon, zero LLM in the hot path** (`<5ms` p99 local evaluation latency).
- Runtime dependencies strictly limited to `pydantic`, `pyyaml`, `typer`, `rich`, and the Python stdlib.
- Keep `action/action.yml` pure static (never invoke `--introspect` or execute untrusted target code in CI).

### Product Positioning & Boundary Guardrail
- **Sharp, Focused Scope — Explicit Refusal Rule**: TaintSeal must stay **sharp, narrow, and deeply focused** on solving concrete, high-impact pain points in deterministic AI agent & MCP **Information-Flow Control (IFC)** (tool-layer capability analysis, taint tracking, deterministic policy enforcement, and tamper-evident audit). Never let TaintSeal expand into a bloated all-in-one or generic security platform (e.g., generic DLP/PII suites, LLM chat/HTTP gateways, general IAM/PAM platforms, or heavy ML/NLP detectors). **At any time, if any proposed feature, extension, or direction conflicts with this product positioning or blurs its boundary, explicitly refuse it with clear reasoning—never compromise into an all-in-one product.**

## Start-of-Session Onboarding
When starting a new conversation in this workspace:
1. Read `docs/STATUS.md` and run `git log -n 10 --oneline` to inspect current progress.
2. Read `README.md`, `CHANGELOG.md`, and `CONTRIBUTING.md` for public CLI contracts, release history, and contribution workflow.

## Development & Testing Rules
- **Run tests** strictly with the local virtualenv:
  ```bash
  .venv/bin/python -m pytest -v
  ```
- **CI Command Parity**: Whenever modifying `.github/workflows/*.yml` or pytest/packaging config in `pyproject.toml`, reproduce the exact CI commands locally (including bare `.venv/bin/pytest -v` in addition to `.venv/bin/python -m pytest -v`) so console-script `sys.path` differences are caught before pushing.
- Avoid running `uv sync` unless `pyproject.toml` dependencies change (on macOS, `uv` may fail inside sandboxed shells due to SystemConfiguration access).
- Follow strict **TDD** (RED -> GREEN -> REFACTOR) and verify the full pytest suite passes before every commit.
- Privileged or state-mutating CLI commands must write an `audit.jsonl` entry and expose explicit `--db`/`--log` flags.
- Adding a new default filesystem or environment side effect to an existing command or API requires grepping and updating all existing tests and callers in the same commit.
- Bugfixes and security-review fixes must include tests at the changed entry point (e.g., `CliRunner` for CLI changes, not only lower-level unit tests).
- Keep the `tests/conftest.py` default-`~/.taintseal` tripwire active; do not add `@pytest.mark.allow_default_home` unless a test explicitly verifies default home resolution.
- Design and implementation plans for privileged or state-mutating commands/APIs must explicitly specify failure-path behavior (no partial state mutations, consumed tokens, or stray files on rejection unless an explicit `DENY` audit record is specified).
- **Mandatory Quantitative Acceptance Criteria in Every Spec & Plan**: Every design specification and implementation plan MUST include an explicit, numbered **Acceptance Criteria (Definition of Done)** section with objective, measurable pass/fail thresholds (functional recall, false-positive/regression bounds, security invariants, performance budgets, backward compatibility/failure paths, and documentation sync) before sign-off. A loose "verification strategy" list is never a substitute, and every spec/plan review (including Builder Check) must explicitly audit Acceptance Criteria completeness.
- **No Silent Test/Threshold Weakening**: When existing tests, security assertions, or latency gates fail, fix the implementation—never silently delete, skip, or relax assertions, broaden allowlists, or raise thresholds to force green CI. If a legacy test or shared-runner budget genuinely needs adjustment, explain why and get explicit maintainer confirmation first while preserving strict local/core gates.
- **Paired Positive Counterpart for Security Allowlists**: On security-decision, parsing, or scanning paths (`engine.py`, `classifiers.py`, `parsers.py`, `value_taint.py`, `scanner/*`, `proxy.py`, `hooks/*`), any new allowlist, suppression, or relaxation added to eliminate a false positive MUST be paired in the same commit with at least one adjacent positive attack counterpart test proving malicious variants remain fail-closed.
- **Two-Gate Review, Lean Execution**: Feature and security iterations must pass two mandatory gates—(1) quantitative Acceptance Criteria before coding, and (2) at least one whole-branch adversarial review before merging into `main` (checking fail-closed edges, paired counterparts, AC evidence, and whether existing tests/thresholds were weakened). Sequential single-thread TDD is allowed in between without mandatory per-task multi-round review subagents; pure doc/typo edits are exempt from whole-branch review.
- **Post-Mortem & Continuous Guardrail Evolution**: Whenever a mistake, oversight, or regression is discovered, conduct a thorough root-cause analysis, summarize concrete lessons and enforceable rules (adding automated test guardrails where feasible), and update `AGENTS.md` to prevent the same or more severe classes of errors from recurring.
- **Immediate Fix-and-Retest Loop**: Whenever testing, benchmarking, or re-verification uncovers a new defect, precision issue, or recall gap, fix it immediately (with TDD regression coverage) and re-run the affected verification/benchmark until every discovered issue is confirmed resolved—never merely defer newly surfaced gaps to a future backlog.
- **README Sync for User-Facing Changes**: Whenever adding or modifying user-facing CLI commands, flags, presets, or core capabilities, update `README.md` (both English and Chinese sections) in the same commit—never update only `docs/STATUS.md`.
- **Strict Change-Scope Discipline**: When performing a translation, formatting, or narrowly scoped edit, modify only what was requested; if surrounding docs or code are outdated or incomplete, report the gap and ask for confirmation rather than silently expanding scope inside an unrelated commit.
- Keep `docs/STATUS.md` updated whenever a milestone completes.

## Language & Content Rules
- **Repository code, tests, CLI output, PR comments, and commit messages**: strictly **English**.
- **All `README.md` and explanatory/documentation Markdown files** (`README.md`, `examples/**/README.md`, `docs/*.md`, specs/plans): **must be bilingual (English + Chinese)** with top quick-jump links (`[English](#english) | [中文](#中文)`).
- **User-facing chat replies**: match the user's language (default Chinese for maintainer sessions).
- Never mention specific regional or third-party commercial security vendors in market/product analyses or docs.

## Git & GitHub Remote Rules
- **Strict Pre-Push Test Gate**: Never push to any remote until the full test suite (`.venv/bin/python -m pytest -v`) has been executed against the exact final state/commit and passes 100% with 0 failures.
- **Strict Pre-Push Documentation Audit**: Before pushing to any remote, strictly audit `README.md` and all explanatory/status documentation (`examples/**/README.md`, `docs/STATUS.md`, etc.) to ensure they are complete, accurate, bilingual (English + Chinese), and synchronized with the latest CLI commands/flags, config snippets, preset lists, demo behavior, test counts, and project milestones. Re-run runnable demos/examples (e.g., `examples/cross_server_trifecta_demo/run_demo.py`) before pushing and verify that documented rule IDs and side-by-side tables match live code and runtime output—never rely on loose substring assertions alone.
- **Public-Launch Privacy & Hygiene Gate**: Before pushing to a public repository, audit all tracked files (including `AGENTS.md`) and commit history for personal absolute home paths (macOS/Linux user-home prefixes), private note references, local proxy configs, broken relative links in `README.md`, and stale pre-release identifiers; enforce these checks automatically in `tests/test_github_action.py`.
- Remote repository: `https://github.com/xoneman/taintseal` (public).
