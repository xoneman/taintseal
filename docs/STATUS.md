# TaintSeal Project Status

[English](#english) | [中文](#中文)

---

## English

**Last Updated:** 2026-12-31
**Branch:** `main`
**Remote:** `https://github.com/xoneman/taintseal` (public)
**Test Suite:** `.venv/bin/python -m pytest -v` → **334 passed** (including **79** in `tests/test_bypass_benchmark.py`, **41** in `tests/test_scanner_ts_js.py`, **8** in `tests/test_scanner_v1_3_py_crossmod.py`, **20** in `tests/test_remote_proxy.py`, **10** in `tests/test_remote_wrap_hook.py`, **7** in `tests/test_oauth.py`, **14** in `tests/test_cli_wrap_init.py`, **3** in `tests/test_hooks_multi_host.py`, **6** in `tests/test_audit_v0_2_0_fixes.py`, **13** in `tests/test_github_action.py`)

## Completed Milestones

### V1 Core (pre-launch)
- **Tasks 1–9**:
  - Lattice models, built-in polymorphic tool presets, YAML policy & dual-layer lockfile loader (`src/taintseal/{models,presets,policy}.py`)
  - SQLite WAL cross-process session taint store (`0600` in `0700` dir), one-time HITL approval tokens, and SHA-256 hash-chained `audit.jsonl` (`src/taintseal/{state,audit}.py`)
  - Argument-conditional classifiers and deterministic IFC engine `R1`–`R4` (`src/taintseal/{classifiers,engine}.py`)
  - Transparent async MCP `stdio` proxy with cross-server taint sharing and rug-pull defense (`src/taintseal/proxy.py`)
  - Claude Code native hook adapter sharing taint state (`src/taintseal/hooks/claude_code.py`)
  - Multi-profile MCP/IDE + Python AST scanner, capability graph, SARIF 2.1.0 & Mermaid emitter (`src/taintseal/scanner/{mcp_config,python_ast,graph}.py`)
  - CLI (`scan`, `init`, `wrap`, `unwrap`, `proxy`, `hook claude-code`, `approve`, `session`, `audit`) and starter policy/lockfile generator (`src/taintseal/{cli.py,scanner/init_gen.py}`)
  - In-process Python runtime SDK: `TaintSession`, `@guard_tool`, `wrap_tool_callable` (`src/taintseal/sdk.py`)
  - Pure-static GitHub Action, PR blast-radius diff, and Phase 0 benchmark harness (`action/`, `scripts/benchmark_repos.py`)
- **Whole-branch security review fixes**: resolved all 5 Critical (`C1`–`C5`) and 5 Important (`I1`–`I5`) findings with regression tests in `tests/test_review_fixes.py`.
- **Minor polish fixes**: `prompts/get` canonical hash verification, non-hanging proxy shutdown on early child exit, `scoped_allowlist` `any(...)`, SDK deep-copy & `**kwargs` flattening, CLI `--headless`/`CI=true`/missing binary handling, `ide:claude-desktop` separation + malformed JSON warnings, chained `Path.read_text`/`write_text` + `os.environ[]` + `requests.request` AST heuristics, and fail-loudly corrupt audit tail handling (`tests/test_minor_polish.py`).

### Phase 0 Real-World Benchmark (2026-12-27)
- Scanned 7 major open-source AI Agent / MCP repos (`browser-use`, `crewAI`, `fastmcp`, `langgraph`, `modelcontextprotocol/servers`, `openai-agents-python`, `pydantic-ai`): **1,285 profiles, ~25.2s total, 0 crashes**.
- Identified precision noise (`.claude/settings.json` default 7-tool injection, `"cred"` substring matching `"credit"`) and recall gaps (remote HTTP/SSE MCP servers, `BaseTool`, `@agent.tool_plain`, `@tools.action`, `@server.call_tool()`, async HTTP clients, test-suite noise).

### V1.1 Scanner Upgrade
- Remote Streamable HTTP / SSE MCP server discovery (`transport` / `url`, `TS003` unpinned endpoint warning; safely skipped by `--introspect` and `wrap`).
- `.claude/settings.json` `permissions.allow`/`deny` parsing (eliminates spurious alerts on hook-only configs, downgrades read-only `Bash(...)` allowlists to `read:internal`, focuses mixed untrusted+privileged rules on `Bash`, warns on malformed JSON).
- Expanded framework tool discovery: `BaseTool` / `StructuredTool` subclasses (`_run` / `_arun`, `Agent`/`Crew`/`ToolNode` bindings), `@agent.tool_plain`, `@tools.action` / `@tools.registry.action` (receiver-scoped), and low-level MCP `@server.call_tool()`.
- Tracked `httpx.AsyncClient` / `httpx.Client` / `aiohttp.ClientSession` / `requests.Session` calls + same-file helper propagation (`depth < 2`).
- Word-boundary secret identifier matching (no false hit on `credit` / `cache_key`) and default exclusion of `tests/`, `test/`, `__tests__/`, `templates/`, `test_*.py`, `*_test.py`, `conftest.py` (`--include-tests` opt-in).
- Regression tests added in `tests/test_scanner_v1_1.py` (**56/56** passing).
- Added `tests/conftest.py` default-`~/.taintseal` isolation tripwire (`allow_default_home` marker) and expanded CLI tests in `tests/test_cli_wrap_init.py` for `approve` (`--log`, `--policy`) and `session reset` (**58/58** passing; pushed).

### V1.1 Application-Layer Benchmark (2026-12-27)
- Pure-static scan across **18 open-source Agent / MCP repos** (15 application/template/server repos + 3 Phase 0 anchors): **552 profiles** (68 tagged), **9 findings** (`TS001` × 8, `TS002` × 0, `TS003` × 1), **0 warnings, 0 crashes, ~10.06s total**.
- **Phase 0 → V1.1 anchor improvements**:
  - `mcp-servers`: 9 findings (6 Critical / 3 High) → **1 Medium `TS003`** (unpinned remote `mcp-docs`), 151ms → **48ms**.
  - `pydantic-ai`: 190 profiles / 9 findings / 14.4s → **20 profiles / 1 Critical (`Bash` mixed allowlist) / 3.28s** (**4.4× faster**).
  - `fastmcp`: 327 profiles / 2.36s → **73 profiles / 0.76s**, and `.github/agentic/memory_server.py` now resolves **6 tagged tools** via same-file helper propagation.
- **Honest triage & newly surfaced V1.2 gaps**:
  - Verified 1 TP (`mcp-servers` remote unpinned `mcp-docs`), 1 borderline config warning (`pydantic-ai` `Bash` allowlist containing `uv run`/`make`/`gh pr view`), and **7 single-tool self-loop FPs** (`crewAI-examples` × 5, `deer-flow` × 2) caused by internal API-key env reads for HTTP auth being tagged `read:secret` + `TS001` allowing single-tool self-loops.
  - Identified high-value recall gaps: nested subdirectory `.mcp.json` / `mcp_servers_config.json` (`awesome-llm-apps`, `owl`), cross-file `@CrewBase` / `Agent(tools=[...])` linking (`crewAI-examples/landing_page_generator/crew.py`), `BaseTool.execute` (`OpenManus`) / `Tool.apply` (`serena`), undecorated tool lists (`react-agent`), and `token_usage` word-boundary noise (`mcp-agent`).

### V1.1.1 Scanner Precision & Recall Patch (2026-12-27)
- Distinguished internal HTTP API-key env reads from secret exposure (`_expr_exposes_env` + `_analyze_func_body` in `src/taintseal/scanner/python_ast.py`), eliminating single-tool auth self-loop `TS001` false positives while preserving `read:secret` when env values are directly returned or read without HTTP auth.
- Excluded LLM token-usage identifiers (`token_usage`, `prompt_tokens`, `completion_tokens`, etc.) from `read:secret` unless paired with auth context tokens.
- Added bounded recursive discovery (max depth 6, test-dir exclusion via `include_tests`) for nested `.mcp.json` / `mcp_config.json` / `mcp_servers_config.json` / `mcp_sse_config.json` / `mcp.json` configs grouped as `mcp:<rel_dir>` profiles (`src/taintseal/scanner/mcp_config.py`, wired through `cli.py` and `scripts/benchmark_repos.py`).
- Added `BaseTool.execute`, custom `Tool.apply`/`run`/`execute` subclasses, undecorated module-level `TOOLS = [...]` lists, `FileManagementToolkit(selected_tools=...)`, and two-pass cross-file `Agent(tools=[...])` / `@agent` import binding resolution.
- Added TDD regression coverage in `tests/test_scanner_v1_1_1.py` (**62/62** passing).
- **8-repo V1.1.1 re-benchmark** (`OpenManus`, `awesome-llm-apps`, `crewAI-examples`, `deer-flow`, `mcp-agent`, `owl`, `react-agent`, `serena`; 0 crashes, 0 warnings, ~9.23s total):
  - **7/7 known `TS001` false positives eliminated**: `crewAI-examples` 5 → **0** (while profiles jumped 18 → **39** and cross-file `agent:senior_react_engineer_agent` linked 6 tools), `deer-flow` 2 → **0**, `mcp-agent` tagged profiles 4 → **2** (`token_usage` removed).
  - **Real nested MCP findings surfaced**: `awesome-llm-apps` 0 → **2** host profiles (`TS003` on `shadcn@latest`), `owl` 0 → **7** host profiles / **12 real findings** (10 × `TS003` + cross-server `TS001` Critical & `TS002` High on `resume-analysis-assistant`: `pdf-reader` + `filesystem`).
  - **Framework recall improved**: `serena` 0 → **9** profiles, `react-agent` 0 → **1**, `OpenManus` 0 → **1** tagged profile.
  - **V1.1.2 immediate fix-and-retest closed all newly surfaced gaps** (added to `AGENTS.md` as **Immediate Fix-and-Retest Loop**; TDD coverage in `tests/test_scanner_v1_1_1.py`, **64/64** passing):
    - Mapped `desktop-commander` / `desktop_commander` / `command-runner` / `run-command` (`bash`) and `firecrawl` / `scrape` / `crawl` (`fetch`) in `_preset_for_server` → `owl/community_usecase/Mcp_use_case` now reports **3 × `TS001` Critical** + 3 × `TS003` (`owl` total: 15 real findings, 0 warnings).
    - Added `asyncio.create_subprocess_*` sinks + bounded same-file helper-class method propagation (`_depth < 2`, cycle-safe) + web-search SDK constructors (`TavilySearch`, etc.) → `OpenManus` now tags `agent:app.tool.bash` (`bash`: `sink:privileged_write`, `asyncio.create_subprocess_shell`), `react-agent` now tags `search` (`source:untrusted`, `sdk:TavilySearch`), and `crewAI-examples` / `deer-flow` remain at **0 false-positive `TS001`s**.

### Cold-Start Content & Cross-Server Demo (2026-12-27)
- Added built-in `memory` MCP preset (`src/taintseal/presets.py`, `src/taintseal/scanner/mcp_config.py`) so official `@modelcontextprotocol/server-memory` maps directly to `read:internal` + `sink:persistent_memory` (`TS002` / `R2`).
- Added self-contained offline + real-MCP-ready demo under `examples/cross_server_trifecta_demo/` (`.mcp.json`, `agent-policy.yaml`, `demo_servers.py`, `run_demo.py`, `README.md`) demonstrating static discovery (`TS001` × 2, `TS002` × 2, `TS003` × 3) and deterministic runtime blocking across 3 independent `MCPStdioProxy` processes sharing one SQLite WAL `state.db` (`R2` blocks `memory.create_entities`, `R3` — upgraded to `R3-VALUE` in V1.2 — blocks `fetch.fetch` secret exfiltration, valid 4-entry SHA-256 hash-chained `audit.jsonl`).
- Added TDD coverage in `tests/test_demo_trifecta.py` (**66/66** passing) and linked quick demo in `README.md`.
- Upgraded the demo to a side-by-side **WITHOUT vs. WITH TaintSeal** comparison backed by real disk evidence (`.demo_memory.json`, `.attacker_log.jsonl`).
- Rewrote `README.md` (bilingual English + Chinese) around the Before vs. After comparison table, 3 real-world usage scenarios, cross-process Mermaid architecture diagram, installation guide, and complete CLI reference.

### V1.2 Dual-Layer IFC Moat (pre-launch) — Merged on `main`
- **Configuration & zero-plaintext fingerprint store**: Added `ValueTaintConfig` (`defaults.value_taint`: `enabled`, `track_confidential`, `min_secret_len`, `min_confidential_len`, `max_result_bytes`, `max_fingerprints_per_session`, `max_arg_scan_bytes`, `max_window_probes`) and SQLite WAL `session_value_fingerprints` with per-session 128-bit random salt + 64-bit keyed `BLAKE2s` digests (`state.py`, `models.py`). Legacy V1 `state.db` auto-migrates idempotently with `0600` permissions preserved; `reset_session()` atomically deletes fingerprints and rotates salt; `gc_dead_sessions()` removes orphan rows; `reset_integrity()` preserves fingerprints.
- **Dynamic value-level taint extraction & matching**: Implemented `src/taintseal/value_taint.py` covering `.env`/inline `KEY=VALUE`, JSON/dict, PEM private key bodies, pattern secrets, and high-confidence `read:confidential` structured values; derives `raw`, `b64`, `hex`, `url`, `rev`, and 12-char `chunk` fingerprints with bounded outbound decoding (`raw`, URL, escape, embedded Base64/Base64URL, chained URL+Base64, Hex, token & sliding-window probes).
- **Pure-stdlib lexical anti-bypass parsers & scoped recursive extraction**: Implemented `src/taintseal/parsers.py` (POSIX-aware Shell/LOLBin analyzer + single-pass SQL lexical state machine with fail-closed `opaque_dynamic` / `malformed` handling) and upgraded `src/taintseal/classifiers.py` with scoped recursive `_iter_arg_strings` (`max_depth=16`, `max_leaves=1000`) plus full nested URL host checks for `destination_allowed`.
- **`R3-VALUE` enforcement across all runtimes**: Hard `DENY` (or `WOULD_DENY` in `audit_only`) evaluated before `prof.rules` overrides, `allowed_destinations`, `scoped_allowlist`, and ordinary `R1` HITL tokens; integrated into MCP `stdio` Proxy (`tools/call` + `resources/read` with sanitized URIs), Python SDK (sync/async), and cross-process Claude Code `PreToolUse` hooks (native `Read` `PostToolUse` remains covered by Layer A `R3`).
- **Public adversarial bypass benchmark**: Added `tests/test_bypass_benchmark.py` (**79** deterministic tests across all 6 attack/non-FP families plus inline `KEY=VALUE` extraction regressions, zero-plaintext disk scan, `<5ms` p99 latency gate, and `1 MiB` bounded result handling).
- **Final whole-branch security review fix wave**: Closed attached shell wrapper/interpreter flags (`node -e/-p`, `perl -e/-E/-M/-I`, `python3 -W/-X`, `env -S`, `bash -O`, `sed -e/-f`), MySQL default-mode `\'`/`\"` parser differential (dual-scan), mixed `<<<` + `<` stdin redirection, prefixed Base64 URL path sub-span retry, multi-URL extraction & trailing backtick stripping, and confidential dict-leaf PEM boundary filtering.
- **Scope boundary preserved**: Generic DLP/PII detection and response redaction/masking (or reversible placeholder de-masking) explicitly remain outside scope to preserve TaintSeal's sharp IFC positioning.

#### V1.2 Acceptance Criteria (AC1–AC6)

| ID | Criterion | Verified Result | Status |
| :--- | :--- | :--- | :--- |
| **AC1** | Adversarial bypass recall (`>= 60` cases, 100% pass) | `tests/test_bypass_benchmark.py`: **79 passed / 0 failed** | PASS |
| **AC2** | Zero FPs & full existing regression suite | **0 FPs** on all benign cases; full suite **216 passed / 0 failed** | PASS |
| **AC3** | Zero plaintext secret persistence (`state.db`, `state.db-wal`, `audit.jsonl`) | `test_zero_plaintext_secrets_on_disk` + `test_audit_only_mode_emits_would_deny_without_plaintext_leak` PASSED (**0 occurrences**) | PASS |
| **AC4** | Hot-path p99 `< 5ms` (256 fps + 4 KiB) & `1 MiB` result bounds | Measured **p50=`1.942ms`, p95=`2.089ms`, p99=`2.185ms`** (`n=200`); `1 MiB` test PASSED | PASS |
| **AC5** | V1 YAML/DB compat, reset/GC hygiene, `R3-VALUE` non-mutation | All migration, pruning, salt-rotation, GC, `reset_integrity`, and non-consumed token tests in `test_value_taint.py` & `test_bypass_benchmark.py` PASSED | PASS |
| **AC6** | Bilingual docs synced (`README.md`, `docs/STATUS.md`) | Updated English + Chinese sections symmetrically with exact counts and AC summary | PASS |

### Release Readiness & Documentation Polish
- Aligned `examples/cross_server_trifecta_demo/run_demo.py`, both `README.md` files, and `tests/test_demo_trifecta.py` to live `R3-VALUE` output, and added policy/GitHub Action snippets, all 11 built-in presets, and `uv run` instructions.
- Added full canonical Apache-2.0 `LICENSE`, self-test `.github/workflows/ci.yml`, bilingual `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, complete PyPI metadata in `pyproject.toml`, `R4` `--introspect` guidance in `README.md`, and release-readiness regression test (`tests/test_github_action.py`).
- Removed local machine absolute paths from tracked documentation.

### V1.3 Pure-Stdlib TS/JS Scanner & Python Cross-Module Call-Graph (pre-launch) — Complete
- **`ts_tool` static pins & Pass 0/1 TS/JS foundation**: Widened `StaticPin.kind` to include `"ts_tool"` and emitted `ts:{rel}:{tool.name}` canonical hashes in `src/taintseal/scanner/graph.py` while keeping V1 lockfiles backward-compatible. Built pure-stdlib `src/taintseal/scanner/ts_js_scanner.py` (zero `subprocess`/Node execution, `512 KiB` file cap, `MAX_BRACE_DEPTH=128`, ignored dirs/files & test exclusion) with a single-pass lexer (regex vs division disambiguation, JSDoc preservation, nested template `${...}` expressions, ASI/no-semi, JSX closing tags, generic class params, `get`/`set` method names) and Pass 1 symbol/import/env-alias/`package.json` indexing (ESM `.js`→`.ts` remapping + escaping-path/symlink guard).
- **TS/JS Pass 2 extraction & Pass 3 precision capability engine**: Extracted `@modelcontextprotocol/sdk` (`server.tool`, `registerTool`, `CallToolRequestSchema` `switch`/fall-through/`if`/handler-map/factory-scope dispatch, `call_tool` fallback), Vercel AI SDK, LangChain.js, Mastra, and OpenAI Agents JS with monorepo isolation (`ts-mcp:<pkg>`, `ts-mcp:<rel_dir>`, `ts-agent:<rel_stem>`), `registerXTool(server)` caller attribution, HTTP read vs egress separation, SQL read vs write separation, `TS002` persistent memory sinks, secret-named `process.env` filtering with HTTP-auth suppression, optional chaining aliases, and cycle-safe 2-hop helper propagation.
- **Python 2-hop cross-module helper call-graph propagation**: Refactored `src/taintseal/scanner/python_ast.py` into two passes with cycle-safe 2-hop propagation across relative/parent/package `__init__.py` imports, `_common_dir_depth`-ranked suffix resolution, aliased module calls, helper class methods, and cross-module HTTP-auth `os.environ` suppression (`tests/test_scanner_v1_3_py_crossmod.py`: **8/8** passing).
- **End-to-end wiring**: Exported `scan_ts_js_repo` in `taintseal.scanner`, wired into `taintseal scan`/`init` (`cli.py`), pure-static PR diff (`action/pr_comment.py`), and `scripts/benchmark_repos.py`; verified `ts_tool` pin drift and zero-`subprocess`/dependency invariants in `tests/test_github_action.py`.
- **Whole-branch security & precision hardening**: Closed trusted-endpoint and payload auth-suppression bypasses via strict fail-closed allowlisting (blocking unsafe payload member reads, sibling derived leaks, and non-fresh local containers), hardened purity checks, return/alias tracking, destructuring/type bounds, and expanded `tests/test_scanner_ts_js.py` to **41/41** passing.

#### V1.3 Acceptance Criteria (AC1–AC6)

| ID | Criterion | Verified Result | Status |
| :--- | :--- | :--- | :--- |
| **AC1** | TS/JS Pattern, Capability & CLI Recall | `tests/test_scanner_ts_js.py`: **41 passed / 0 failed** | PASS |
| **AC2** | Python Cross-Module Call-Graph Recall | `tests/test_scanner_v1_3_py_crossmod.py`: **8 passed / 0 failed** | PASS |
| **AC3** | Zero FPs, Positive Counterparts & Full Regression | All benign/negative cases 0 FPs; full suite **272 passed / 0 failed** | PASS |
| **AC4** | Real-World TS/JS MCP Benchmark (`>= 3` repos, `< 5s`, 0 crashes) | 4 public repos scanned (`16.78ms`–`448.73ms`), 0 crashes, 0 warnings, 0 fake `TS001`s; temp dir removed | PASS |
| **AC5** | Compatibility, Bounds & CI Safety | `tests/test_github_action.py` (**6/6**) + `test_scanner_ts_js.py` (**41/41**); zero `subprocess` in `ts_js_scanner.py`; zero `--introspect` in CI/action | PASS |
| **AC6** | Bilingual Docs & Live Demo Sync | `README.md`, `CHANGELOG.md`, `docs/STATUS.md` synced EN+ZH (`272 passed`), 0 personal paths, `run_demo.py` exit `0` (`R2`/`R3-VALUE`) | PASS |

### V1.3 Real-World TS/JS MCP Benchmark (2026-12-28)
- Pure-static scan via `scripts/benchmark_repos.py` against **4 real public TS/JS MCP repositories** (shallow-cloned to temporary storage and deleted after verification): **0 crashes, 0 warnings, `16.78ms`–`448.73ms` per repo (`< 5s`), 0 false-positive `TS001`s**.
- **Tested repositories & exact commit SHAs**:
  - `servers`: `https://github.com/modelcontextprotocol/servers.git` @ `aeb33c4a7f9761f1428760579209344cbb7cb997`
  - `tavily-mcp`: `https://github.com/tavily-ai/tavily-mcp.git` @ `96c25be5ff34aaaa80eab1fdb3e16128b818389c`
  - `mcp-server-browserbase`: `https://github.com/browserbase/mcp-server-browserbase.git` @ `3e6f53461949037d5e65dd425da3ceb1263f11d6`
  - `mcp-server-cloudflare`: `https://github.com/cloudflare/mcp-server-cloudflare.git` @ `a21972e219289337731a066befb5c66886b9ce7b`
- **Raw `benchmark_repos.py` output (after immediate fix-and-retest loop)**:

| Repo | Profiles | Findings | Critical | High | Medium | Warnings | Scan (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `servers` | 8 | 1 | 0 | 0 | 1 | 0 | 448.73 |
| `tavily-mcp` | 1 | 0 | 0 | 0 | 0 | 0 | 16.78 |
| `mcp-server-browserbase` | 0 | 0 | 0 | 0 | 0 | 0 | 24.23 |
| `mcp-server-cloudflare` | 9 | 0 | 0 | 0 | 0 | 0 | 254.22 |

- **Real findings & profile highlights**:
  - `servers`: 1 real `TS003` (medium, unpinned remote `mcp-docs` in `.mcp.json`); all 4 TS packages isolated without cross-package bleeding: `ts-mcp:modelcontextprotocol-server-everything` (26 tools: `get-env` → `read:secret`, `gzip-file-as-resource` → `source:untrusted`), `ts-mcp:modelcontextprotocol-server-filesystem` (18 tools, 12 tagged incl. `move_file`/`delete_file`/`delete_directory` → `read:internal` + `sink:privileged_write`), `ts-mcp:modelcontextprotocol-server-memory` (9 tools: `create_entities`/`create_relations`/`add_observations` → `read:internal` + `sink:privileged_write` + `sink:persistent_memory`), `ts-mcp:modelcontextprotocol-server-sequential-thinking` (1 tool).
  - `tavily-mcp`: 6/6 tools accurately tagged `sink:external_egress` + `source:untrusted`, 0 false-positive `read:secret` or `TS001`.
  - `mcp-server-cloudflare`: 9 isolated profiles (81 tools, `migrate_pages_to_workers_guide` → `source:untrusted`), 0 false-positive `read:confidential` or `TS001`.
  - `mcp-server-browserbase`: 0 crashes/0 warnings; 0 profiles because it registers tools dynamically via `tools.forEach((tool) => server.tool(tool.schema.name, ...))` from an imported `TOOLS` array.
- **Immediate fix-and-retest TDD fixes (`src/taintseal/scanner/ts_js_scanner.py`, `tests/test_scanner_ts_js.py` 33/33 passing at benchmark time; expanded to 41/41 post-hardening)**:
  1. Immediate-receiver DB checks + camelCase/snake_case word-boundary matching (`_is_db_receiver`), eliminating REST SDK `.get()` (`mcp-server-cloudflare` × 5) and `storedByName.get()` (`servers/src/memory` `add_observations`) `read:confidential` false positives while keeping real `db.get` / `appDb.get` / `this.db.get` / `client.query` / explicit SQL `exec` recall.
  2. Class-field HTTP client tracking (`this.axiosInstance = axios.create(...)`), class literal URL config tracking, spread-nested HTTP-auth leaf keys, and trusted-endpoint body payload auth suppression (`tavily-mcp`: 6/6 tools moved from spurious `read:secret` to `sink:external_egress` + `source:untrusted`; positive security counterparts for user-controlled URL exfiltration and `JSON.stringify` still emit `read:secret`).
  3. Module-level `const name = "..."` tool name and `const config = { ... }` options resolution (`servers/src/everything`: 0 → 26 tools extracted).
  4. Enclosing factory-function scope indexing for `const mgr = new Class(...)`, local `const handler`, and curried `const deleteHandler = (k) => async (...) => ...` (`servers/src/memory`: 0 → 6 tagged tools incl. `sink:persistent_memory`; `servers/src/filesystem`: 9 → 12 tagged tools incl. `delete_file`/`delete_directory` `sink:privileged_write`).

### V1.4a Zero-Daemon Remote MCP Runtime Proxy — Merged on `main`
- **Shared `MCPMessageInterceptor` (`src/taintseal/proxy.py`)**: Extracted transport-agnostic JSON-RPC 2.0 IFC state machine (`InterceptorActions` + `MCPMessageInterceptor`), rejected JSON-RPC batch arrays fail-closed (`-32600`), blocked reserved internal ID spoofing and duplicate in-flight `msg_id` overwrites (`-32600`), locked internal `tools/list` recheck IDs fail-closed on transport error, and preserved `MCPStdioProxy` backward compatibility (`<5ms` p99 local interception gate with 256 active fingerprints).
- **Pure-stdlib `MCPRemoteProxy` (`src/taintseal/remote_proxy.py`)**: Implemented Streamable HTTP (JSON + incremental UTF-8 SSE framing + `202`/`204` + `Mcp-Session-Id` + `MCP-Protocol-Version` + best-effort `DELETE` + missing-response failure guard for requests) and Legacy HTTP+SSE (`event: endpoint` strict same-origin validation + serialized startup lock + blocking idle stream with `shutdown(SHUT_RDWR)` teardown), `--transport auto` (no fallback on `401`/`403`/`3xx`/TLS errors), `--header-env HEADER=ENV_VAR` zero-plaintext secret injection (rejecting CTLs, non-`latin-1`, case-duplicates, and reserved headers), strict TLS (`CERT_REQUIRED`, `check_hostname=True`), redirect refusal without header forwarding (malformed IPv6-safe), `16 MiB` bounded framing, and cross-process WAL `R2`/`R3-VALUE` E2E verification.
- **Lossless `wrap`/`unwrap`, scanner restore & strict Hook deferral**: Upgraded `src/taintseal/scanner/init_gen.py` (zero sidecar, exact `url`/`serverUrl`, `type`, colliding header env hashing, existing `env`, extra fields, default-skip headerless + `--include-remote-no-auth`, strict `validate_remote_url` + atomic CRLF/non-dict/dual-key/duplicate-`--header-env` checks, `--url=` equals-form), `src/taintseal/scanner/mcp_config.py` + `graph.py` (`_unwrap_remote_proxy_command` incl. `--url=` + sanitized `TS003` and sanitized `static_pins`), `src/taintseal/hooks/claude_code.py` (trusted-binary & strict Typer-matching `proxy-remote` deferral + 13 paired positive spoofing counterparts), and `src/taintseal/cli.py` (`taintseal proxy-remote` with pre-engine fail-closed validation and zero stray files).

#### V1.4a Acceptance Criteria (AC1–AC7)

| ID | Criterion | Verified Result | Status |
| :--- | :--- | :--- | :--- |
| **AC1** | Shared kernel zero regression | `test_proxy_mcp.py` (**6/6**) + `test_review_fixes.py` (**10/10**) + `test_minor_polish.py` (**10/10**) passed | PASS |
| **AC2** | Dual protocol & cross-process taint loop | `test_remote_proxy.py` (**15/15** passed, incl. remote `fetch` + local `stdio` `filesystem`/`memory` WAL `R2`/`R3-VALUE` & valid `audit.jsonl`) | PASS |
| **AC3** | Security & adversarial boundaries (Fail-Closed) | Batch/dup-ID/reserved-ID rejection, `list_changed` lock, cross-origin/redirect/401/TLS/oversize/CTL/non-latin-1, zero plaintext in DB/logs/pins/errors, Hook 13× spoof counterparts PASSED | PASS |
| **AC4** | Smart `wrap`/`unwrap` & Hook interop | `test_remote_wrap_hook.py` (**6/6**) + `test_cli_wrap_init.py` (**9/9**) + `test_scanner_v1_1.py` (**5/5**, unmodified) PASSED | PASS |
| **AC5** | Hard architecture red lines & latency budget | AST deps strictly `{"pydantic", "pyyaml", "typer", "rich"}`; `remote_proxy.py` stdlib/TLS guardrail PASSED; interceptor p99 `<5ms` PASSED | PASS |
| **AC6** | Docs, dual-mode tests & CI | `.venv/bin/python -m pytest -v` & `.venv/bin/pytest -q` (**301 passed**); demo/CLI smoke PASSED; CI pending push | PASS (local) |
| **AC7** | Two-gate adversarial review | Whole-branch read-only red-team review complete; all 2 Critical & 8 Important findings fixed via RED→GREEN TDD & verified | PASS |

### V1.4c Multi-Host Native Hooks & `v0.2.0` Release Security Audit — Merged on `main`
- **Hardened shared hook kernel (`src/taintseal/hooks/_common.py`)**: Extracted shared MCP deferral, alias resolution, and policy-evaluation lifecycle helpers from `claude_code.py`.
- **Cursor & OpenAI Codex CLI native hooks**: Added `src/taintseal/hooks/cursor.py` (`taintseal hook cursor`, `.cursor/hooks.json` with `failClosed: true` and legacy shell/file/MCP events) and `src/taintseal/hooks/codex.py` (`taintseal hook codex`, `.codex/hooks.json` with `".*"` matcher and `tool_output` → `R3-VALUE` capture), plus `taintseal wrap/unwrap --cursor --codex` with per-host default profiles (`ide:claude-code`, `ide:cursor`, `ide:codex`).
- **V1.4b deferred minors #10–#16**: Closed raw `resource_metadata` userinfo checks, strict `_validate_record_fields`, `_sanitize_error_code`, `_validate_token_store_option`, duplicate callback param rejection, and strengthened shared `_assert_stdlib_and_tls_safety` AST guardrail in `tests/test_github_action.py`.
- **Two-angle independent release security audit (`tests/test_audit_v0_2_0_fixes.py`)**: Two fresh independent auditors reviewed both the V1.4c diff and the full `v0.1.2..HEAD` release surface; **all** Critical and Important findings (exact-key alias matching, hardened MCP deferral rejecting dangerous `env`/`--db`/`--log`/`--session` overrides, JSON-RPC response/ID/schema-lock hardening in `MCPMessageInterceptor`, `O_NOFOLLOW` + `S_ISREG` + `fchmod 0600` across state/audit/OAuth lock files, link-local/metadata IP blocking, atomic `wrap`/`unwrap` writes, `shlex.split` hook markers, Claude Code `PostToolUse` `tool_response`/`tool_output` & MCP embedded resource extraction, `classifiers.py` fail-closed leaf caps, MySQL `#` comment dual-pass scanning, `mcp_config.py`/`python_ast.py` `1 MiB`/symlink bounds, `remote_proxy.py` backslash/`Semaphore(64)` bounds, `approve`/`session reset` audit prechecks, and Markdown/Mermaid escaping) were fixed via TDD.

### CI & Pre-Release Gate Hardening (Post-`v0.2.0`)
- **Expanded CI & Release matrix (`.github/workflows/ci.yml`, `.github/workflows/release.yml`)**: Added `lint-and-typecheck` (`ruff` + `mypy`), expanded `test` to `ubuntu-latest` × Python `3.11`/`3.12`/`3.13` plus `macos-latest` × Python `3.12` (with dual-mode `python -m pytest` smoke), added `package-smoke` running `scripts/verify_package_smoke.py` on both built `.whl` and `.tar.gz` distributions in clean virtualenvs (outside repo root, running `run_demo.py --json` and 3-host `init → wrap → hook → audit verify → unwrap`), added fail-fast `GITHUB_REF_NAME` vs version parity in `release.yml`, and added post-publish `verify-pypi` live install verification.
- **Automated doc, CLI & AST invariants (`tests/test_github_action.py`)**: Enforced `README.md` action ref and `SECURITY.md` supported-version parity, CLI-to-README subcommand parity (EN + ZH), unconditional shallow-clone safety (zero 7-hex backticked SHAs in `docs/STATUS.md`), and extended stdlib/TLS/`eval`/`exec`/`pickle` AST invariants to `hooks/*.py`, `parsers.py`, and `value_taint.py`.

## Codebase Architecture Map

**Total:** **19,638 LOC** (`src/taintseal/`, `action/`, `scripts/`) · **15,466 LOC** (`tests/`, **332 passed**)

| Layer | Module | LOC | Responsibility |
| :--- | :--- | ---: | :--- |
| Core Engine | `src/taintseal/engine.py` | 846 | Deterministic `R1`–`R4` & hard-deny `R3-VALUE` IFC engine |
| Value Taint | `src/taintseal/value_taint.py` | 865 | Secret/confidential extraction, salted `BLAKE2s` fingerprints, multi-view decoding |
| Anti-Bypass Parsers | `src/taintseal/parsers.py` | 1,682 | Pure-stdlib POSIX Shell/LOLBin & SQL lexical state machines (fail-closed) |
| Classifiers | `src/taintseal/classifiers.py` | 462 | Argument-conditional rules & scoped recursive `_iter_arg_strings` |
| State & Audit | `src/taintseal/state.py`, `audit.py` | 640 / 132 | SQLite WAL cross-process taint store (`0600`) & SHA-256 hash-chained `audit.jsonl` |
| Models / Policy / Presets | `models.py`, `policy.py`, `presets.py` | 335 / 54 / 335 | Lattice models, YAML policy/lockfile loader, 11 built-in MCP presets |
| Runtime Surfaces | `proxy.py`, `remote_proxy.py`, `oauth.py`, `sdk.py` | 524 / 1,288 / 1,217 / 211 | Shared `MCPMessageInterceptor`, async `stdio` & pure-stdlib remote HTTP/SSE proxies, OAuth 2.1 PKCE, Python SDK |
| Multi-Host Hooks | `hooks/{_common,claude_code,cursor,codex}.py` | 432 / 151 / 153 / 142 | Shared hardened hook kernel + Claude Code, Cursor, and OpenAI Codex CLI native hooks |
| CLI & CI | `cli.py`, `action/pr_comment.py`, `scripts/benchmark_repos.py` | 985 / 199 / 68 | CLI surface (incl. `proxy-remote`, `auth`, `hook`), pure-static PR blast-radius diff, repo benchmark harness |
| Static Scanners | `scanner/ts_js_scanner.py` | 5,457 | Pure-stdlib 4-pass TS/JS MCP & Agent scanner (refactor candidate in V1.5) |
| Static Scanners | `scanner/python_ast.py`, `mcp_config.py` | 1,615 / 745 | Two-pass Python AST 2-hop cross-module scanner & MCP/IDE config discovery |
| Graph & Init | `scanner/graph.py`, `scanner/init_gen.py` | 278 / 758 | Capability graph, `TS001`–`TS003`, SARIF/Mermaid, lossless `wrap`/`unwrap`, starter policy & lockfile |

## Key References
- Overview & CLI Reference: `README.md`
- Cross-Server Lethal Trifecta Demo: `examples/cross_server_trifecta_demo/README.md`
- Security Policy / Contributing / Changelog: `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`

## Next Steps / Backlog
1. **Completed on `main`**: V1.2 dual-layer IFC engine (`R3-VALUE`), zero-plaintext salted fingerprints, pure-stdlib lexical Shell/SQL parsers, scoped recursive extraction, and 79-case adversarial bypass benchmark (final review approved).
2. **Completed on `main` (pre-launch V1.3)**: V1.3 pure-stdlib TS/JS MCP & Agent scanner (`ts_tool` pins, monorepo isolation, 4-repo real-world benchmark) and cycle-safe 2-hop Python cross-module helper propagation (**272 passed**).
3. **Public Launch (`v0.1.2`) — Live**:
   - Published to PyPI (`taintseal==0.1.2`) and GitHub Releases (`https://github.com/xoneman/taintseal/releases/tag/v0.1.2`) via Node 24-native `.github/workflows/release.yml` OIDC Trusted Publishing (`xoneman/taintseal`).
4. **V1.4 Candidate Priorities**:
   - **Completed on `main` — V1.4a Remote MCP Runtime Proxy (`Streamable HTTP / Legacy HTTP+SSE`)**: zero-daemon direct `stdio`↔HTTP/SSE `taintseal proxy-remote` sharing `MCPMessageInterceptor` with `MCPStdioProxy` (local loopback proxy rejected to preserve RFC 8707 OAuth compatibility and zero daemon/port surface).
   - **Completed on `main` — V1.4b Pure-Stdlib MCP OAuth 2.1 PKCE**: RFC 9728 / 8414 / OIDC / 8707 `resource` / 7591 DCR + mandatory `S256` PKCE, lazy `0600` cross-process `flock` atomic token store (`O_NOFOLLOW`), single coalesced silent refresh in `MCPRemoteProxy` (Detail A: fail-closed guidance, zero browser popup), `taintseal auth login|status|logout`, smart `wrap --include-remote-oauth` / cached-login auto-wrap (Detail B: lossless `unwrap`), strict Hook deferral checks, and AST TLS/stdlib guardrail. Gate 2 adversarial review (2 Critical + 7 Important) resolved via RED→GREEN TDD.
   - **Completed on `main` — V1.4c Multi-Host Native Hooks & `v0.2.0` Security Audit**: hardened shared hook kernel (`hooks/_common.py`), native **Cursor** (`.cursor/hooks.json`, `failClosed: true`) and **OpenAI Codex CLI** (`.codex/hooks.json`, `tool_output` → `R3-VALUE`) adapters, `hook cursor|codex`, `wrap/unwrap --cursor --codex`, V1.4b minors #10–#16, and all Critical/Important findings from two independent release security audits resolved via TDD.
   - **P2 — Scanner Maintainability & Recall**: modularize `src/taintseal/scanner/ts_js_scanner.py` (5,457 LOC) into a `scanner/ts_js/` subpackage while keeping `scan_ts_js_repo` backward-compatible, and add dynamic array-loop registration recall (`tools.forEach((t) => server.tool(...))`, e.g., `mcp-server-browserbase`).
   - **Backlog (non-blocking minors from `v0.2.0` audit)**: DNS-rebinding/IP-pinning inside `http.client`, Codex `.codex/config.toml` MCP shadowing check, `python -m` stdlib heuristic in `parsers.py`, `sdk.py` `reset_untrusted_on_new_turn`, `ts_` token entropy bump (`token_hex(4)` → `token_hex(8)`), `TS003` stdio command redaction, and GitHub workflow SHA-pinning.
5. **Medium- & Long-Term Roadmap (`V1.5` → `V2.0` → Ecosystem)**:
   - **V1.5 — Team Governance & Polyglot Static Depth**: reusable versioned policy packs (`extends` inheritance for financial/ops/read-only baselines), Go/Rust MCP static scanners, and deeper CI/CD integrations (`pre-commit`, GitLab CI, GitHub Code Scanning).
   - **V2.0 — Next-Generation Deterministic IFC Core**: cross-file / cross-tool indirect file-drop taint relay (e.g., tool A reads `.env` -> writes `/tmp/notes.txt` -> tool B reads -> tool C exfiltrates), Multi-Agent / Subagent `Confidentiality × Integrity` propagation across orchestration boundaries, and expanding the public adversarial bypass benchmark from 79 to 200+ cases.
   - **Ecosystem & Optional Open-Core Layer**: keep the Apache-2.0 core permanently zero-daemon, `<5ms` p99, and standalone; optional decoupled enterprise control plane (centralized policy distribution, tamper-evident audit archival/compliance reporting, enterprise IM HITL approval) only when validated by real user demand, keeping hot-path evaluation strictly local and deterministic.
   - **Explicitly Out of Scope**: generic DLP/PII detection, ML/NER detectors, LLM chat/HTTP prompt gateways, response redaction/de-masking, and general IAM/PAM platforms.

---

## 中文

**最后更新：** 2026-12-31  
**分支：** `main`  
**远端：** `https://github.com/xoneman/taintseal`（公开仓库）  
**测试套件：** `.venv/bin/python -m pytest -v` → **334 passed**（含 `tests/test_bypass_benchmark.py` **79** 条、`tests/test_scanner_ts_js.py` **41** 条、`tests/test_scanner_v1_3_py_crossmod.py` **8** 条、`tests/test_remote_proxy.py` **20** 条、`tests/test_remote_wrap_hook.py` **10** 条、`tests/test_oauth.py` **7** 条、`tests/test_cli_wrap_init.py` **14** 条、`tests/test_hooks_multi_host.py` **3** 条、`tests/test_audit_v0_2_0_fixes.py` **6** 条、`tests/test_github_action.py` **13** 条）

### 已完成里程碑

#### V1 核心实现（发版前历史里程碑）
- **Tasks 1–9**：污点格模型与内置多态工具 preset、YAML 策略与双层锁文件、SQLite WAL 跨进程状态存储（`0600`）与一次性 HITL 审批令牌、SHA-256 哈希链 `audit.jsonl`、参数条件化 `R1`–`R4` 策略引擎、透明异步 MCP `stdio` 代理（schema pin 与 Rug-Pull 防御）、Claude Code 原生 Hook 适配器、多 Profile 静态扫描器（SARIF 2.1.0 & Mermaid）、CLI、Python 运行时 SDK（`TaintSession` / `@guard_tool`）、纯静态 GitHub Action 及 Phase 0 基准脚本。
- **全分支安全审查修复**：修复全部 5 个 Critical（`C1`–`C5`）和 5 个 Important（`I1`–`I5`）问题并补齐回归测试。
- **细节打磨**：`prompts/get` 规范哈希校验、子进程提前退出不挂起、`scoped_allowlist` `any(...)`、SDK 深拷贝与 `**kwargs` 展开、CLI `--headless`/`CI=true`/缺失可执行文件处理、`ide:claude-desktop` 分离及审计日志尾部损坏 Fail-Loudly。

#### Phase 0 真实仓库基准测试（2026-12-27）
- 纯静态扫描 7 个主流开源 AI Agent / MCP 仓库：**1,285 个 Profile，总耗时 ~25.2s，0 崩溃**，识别出精确率噪声与召回缺口。

#### V1.1 扫描器升级与测试隔离加固
- 支持远程 HTTP/SSE MCP Server 发现与 `TS003`；解析 `.claude/settings.json` 的 `permissions.allow`/`deny`；补齐 `BaseTool`/`StructuredTool`、`@agent.tool_plain`、`@tools.action`、`@server.call_tool()`；追踪异步 HTTP 客户端与同文件 helper 传播；敏感词词边界匹配并默认排除测试目录。
- 新增 `tests/conftest.py` 默认 `~/.taintseal` 隔离 tripwire 与 `approve`/`session reset` CLI 测试（**58/58** 通过）。

#### V1.1 应用层基准测试（18 个开源仓库）
- **552 个隔离 Profile**（68 个含标签）、**9 条告警**、**0 Warning、0 崩溃，总耗时 ~10.06s**。
- `mcp-servers`（9 → 1 条真实 `TS003`）、`pydantic-ai`（9 → 1 条，提速 **4.4×**）、`fastmcp`（`memory_server.py` 成功识别 **6 个标签工具**）。
- 人工逐行核验出 7 条单工具鉴权自环误报及子目录 MCP / 跨文件绑定 / 框架模式缺口。

#### V1.1.1 / V1.1.2 精确率与召回补丁及即时复测
- 区分内部 HTTP API Key 鉴权与密钥暴露，排除 LLM `token_usage` 误命中；受限深度递归扫描子目录 MCP 配置；支持 `BaseTool.execute`、`Tool.apply`、`TOOLS = [...]`、`FileManagementToolkit` 与跨文件 `Agent(tools=[...])` 绑定；补齐 `desktop-commander` / `firecrawl` preset、`asyncio.create_subprocess_*`、同文件辅助类方法传播与常见搜索 SDK 构造器。
- **8 仓库复测与 5 仓库二次复测全部通过**：7/7 已知误报清零；`owl` 召回 **15 条真实告警**（`TS001` × 4、`TS002` × 1、`TS003` × 10）；`OpenManus` 命中 `bash`、`react-agent` 命中 `search`；全量 **64/64** 通过。

#### 冷启动 Demo 与技术内容
- 新增内置 `memory` MCP preset 与可离线运行的跨 Server Lethal Trifecta Demo（`examples/cross_server_trifecta_demo/`，`R2` 拦截记忆投毒、`R3` — 在 V1.2 中升级为 `R3-VALUE` — 拦截密钥外泄，**66/66** 通过）。
- 升级 Demo为 **WITHOUT vs. WITH TaintSeal** 同屏前后对比，基于真实落盘证据（`.demo_memory.json`、`.attacker_log.jsonl`）验证无防护中招与启用防护归零。
- 重写中英双语 `README.md`，补齐前后实测对比表、3 个真实使用场景、跨进程 Mermaid 架构图、安装说明与完整 CLI 速查。

#### V1.2 双层 IFC 护城河（发版前历史里程碑）—— 已合入 `main`
- **配置与零明文指纹存储**：新增 `ValueTaintConfig`（`defaults.value_taint`：`enabled`、`track_confidential`、`min_secret_len`、`min_confidential_len`、`max_result_bytes`、`max_fingerprints_per_session`、`max_arg_scan_bytes`、`max_window_probes`）及 SQLite WAL 表 `session_value_fingerprints`（每会话独立 128 位随机盐 + 64 位带密钥 `BLAKE2s` 摘要，`state.py`、`models.py`）。旧版 V1 `state.db` 幂等自动迁移并保留 `0600` 权限；`reset_session()` 原子删指纹并轮换盐；`gc_dead_sessions()` 清理孤儿行；`reset_integrity()` 保留指纹。
- **动态值级污点提取与匹配**：实现 `src/taintseal/value_taint.py`，支持 `.env`/行内 `KEY=VALUE`、JSON/dict、PEM 私钥正文、固定模式密钥及高置信 `read:confidential` 结构化值；派生 `raw`、`b64`、`hex`、`url`、`rev` 与 12 字符 `chunk` 指纹，并执行有界多视图出参解码（原文、URL、转义、内嵌 Base64/Base64URL、链式 URL+Base64、Hex、Token 与滑窗探测）。
- **纯 stdlib 词法级防绕过解析器与受限递归提取**：新增 `src/taintseal/parsers.py`（POSIX 词法 Shell/LOLBin 分析器与单遍 SQL 词法状态机，对 `opaque_dynamic` / `malformed` Fail-Closed），并升级 `src/taintseal/classifiers.py` 实现受限作用域递归 `_iter_arg_strings`（`max_depth=16`、`max_leaves=1000`）与 `destination_allowed` 全嵌套 URL 主机检查。
- **全运行时 `R3-VALUE` 强制阻断**：在 `prof.rules` 覆写、`allowed_destinations`、`scoped_allowlist` 与普通 `R1` HITL 令牌之前执行硬 `DENY`（`audit_only` 模式下为 `WOULD_DENY`）；接入 MCP `stdio` Proxy（`tools/call` + 脱敏 URI 的 `resources/read`）、Python SDK（同步/异步）及跨进程 Claude Code `PreToolUse` Hook（原生 `Read` 的 `PostToolUse` 继续由层 A `R3` 兜底）。
- **公开对抗绕过基准集**：新增 `tests/test_bypass_benchmark.py`（**79** 条确定性测试，覆盖全部 6 类绕过与零误报族及行内 `KEY=VALUE` 提取回归、磁盘零明文扫描、`<5ms` p99 延迟门禁及 `1 MiB` 超大结果有界处理）。
- **全分支安全审阅总修复波**：关闭紧贴式 Shell 包装器/解释器参数（`node -e/-p`、`perl -e/-E/-M/-I`、`python3 -W/-X`、`env -S`、`bash -O`、`sed -e/-f`）、MySQL 默认模式 `\'`/`\"` 解析差分（双遍扫描）、混合 `<<<` + `<` 标准输入重定向、URL 路径前缀粘连 Base64 子片段重试、多 URL 嵌套提取与尾部反引号剥离，以及 `confidential` 字典叶子 PEM 边界过滤。
- **坚守产品边界**：通用 DLP/PII 检测与响应脱敏/打码（及可逆占位符回填）明确保持在范围之外，确保 TaintSeal 专注确定性 IFC。

#### V1.2 验收标准（AC1–AC6）

| ID | 验收项 | 实测结果 | 状态 |
| :--- | :--- | :--- | :--- |
| **AC1** | 对抗绕过召回（`>= 60` 条，100% 通过） | `tests/test_bypass_benchmark.py`：**79 passed / 0 failed** | PASS |
| **AC2** | 零误报与全量回归通过 | 全部良性用例 **0 误报**；全量套件 **216 passed / 0 failed** | PASS |
| **AC3** | 零明文落盘（`state.db`、`state.db-wal`、`audit.jsonl`） | `test_zero_plaintext_secrets_on_disk` 与 `test_audit_only_mode_emits_would_deny_without_plaintext_leak` PASSED（**0 次出现**） | PASS |
| **AC4** | 热路径 p99 `< 5ms`（256 指纹 + 4 KiB）与 `1 MiB` 有界处理 | 实测 **p50=`1.942ms`、p95=`2.089ms`、p99=`2.185ms`**（`n=200`）；`1 MiB` 测试 PASSED | PASS |
| **AC5** | V1 YAML/DB 兼容、重置/GC 卫生、`R3-VALUE` 无副作用 | `test_value_taint.py` 与 `test_bypass_benchmark.py` 全部迁移、淘汰、盐轮换、GC、`reset_integrity` 与未消耗令牌测试 PASSED | PASS |
| **AC6** | 双语文档同步（`README.md`、`docs/STATUS.md`） | 中英文版本已对称更新精确测试数与 AC 验收摘要 | PASS |

#### 发布就绪与文档收口
- 对齐 `examples/cross_server_trifecta_demo/run_demo.py`、中英双语 `README.md` 与 `tests/test_demo_trifecta.py` 的实时 `R3-VALUE` 输出，补齐策略与 GitHub Action 示例、全部 11 个内置 Preset 与 `uv run` 说明。
- 补全标准 Apache-2.0 `LICENSE` 全文、仓库自测 `.github/workflows/ci.yml`、双语 `SECURITY.md` / `CHANGELOG.md` / `CONTRIBUTING.md`、`pyproject.toml` PyPI 元数据、`README.md` 中 `R4` `--introspect` 提示及发布就绪回归测试（`tests/test_github_action.py`）。
- 清理仓库文档中的本机绝对路径。

#### V1.3 纯 stdlib TS/JS 扫描器与 Python 跨模块调用图（发版前历史里程碑）—— 已完成
- **`ts_tool` 静态指纹与 TS/JS Pass 0/1 底座**：扩展 `StaticPin.kind` 支持 `"ts_tool"`，在 `src/taintseal/scanner/graph.py` 生成 `ts:{rel}:{tool.name}` 规范哈希并保持 V1 锁文件向后兼容；构建纯 stdlib `src/taintseal/scanner/ts_js_scanner.py`（零 `subprocess`/Node 执行、`512 KiB` 文件上限、`MAX_BRACE_DEPTH=128`、目录/测试文件排除），完成单遍词法器（正则与除法消歧、保留 JSDoc 与嵌套模板 `${...}`、ASI 无分号、JSX 闭合标签、泛型类参数与 `get`/`set` 方法名）及 Pass 1 符号/导入/模块级 env 别名/`package.json` 索引（ESM `.js`→`.ts` 映射及越界/符号链接阻断）。
- **TS/JS Pass 2 工具提取与 Pass 3 精确能力引擎**：支持 `@modelcontextprotocol/sdk`（`server.tool`、`registerTool`、`CallToolRequestSchema` 的 `switch`/穿透/`if`/handler-map/工厂作用域分发及 `call_tool` 回退）、Vercel AI SDK、LangChain.js、Mastra 与 OpenAI Agents JS；实现 monorepo 隔离（`ts-mcp:<pkg>`、`ts-mcp:<rel_dir>`、`ts-agent:<rel_stem>`）、`registerXTool(server)` 调用方归属、HTTP 读写与 SQL 读写区分、`TS002` 持久记忆汇点、敏感名 `process.env` HTTP 鉴权抑制、可选链别名及 2 跳防环 Helper 传播。
- **Python 2 跳防环跨模块 Helper 调用图传播**：将 `src/taintseal/scanner/python_ast.py` 重构为两遍解析，支持相对/上级/包 `__init__.py` 导入、基于 `_common_dir_depth` 的同名后缀最近模块消歧、模块别名调用、辅助类方法及跨模块 HTTP 鉴权 `os.environ` 抑制（`tests/test_scanner_v1_3_py_crossmod.py`：**8/8** 通过）。
- **全链路接入**：在 `taintseal.scanner` 导出 `scan_ts_js_repo`，接入 `taintseal scan`/`init`（`cli.py`）、纯静态 PR 爆炸半径 Diff（`action/pr_comment.py`）与 `scripts/benchmark_repos.py`，并在 `tests/test_github_action.py` 补齐 `ts_tool` 漂移与零 `subprocess`/依赖锁定测试。
- **全分支安全与精确率加固**：将可信端点与负载鉴权抑制统一为严格 Fail-Closed 白名单（阻断不安全成员读取、兄弟派生泄露与非新鲜局部容器），加固纯度检查、返回值/别名追踪、畸形解构与类型边界，并将 `tests/test_scanner_ts_js.py` 扩充至 **41/41** 通过。

#### V1.3 验收标准（AC1–AC6）

| ID | 验收项 | 实测结果 | 状态 |
| :--- | :--- | :--- | :--- |
| **AC1** | TS/JS 模式、能力与 CLI 召回 | `tests/test_scanner_ts_js.py`：**41 passed / 0 failed** | PASS |
| **AC2** | Python 跨模块调用图召回 | `tests/test_scanner_v1_3_py_crossmod.py`：**8 passed / 0 failed** | PASS |
| **AC3** | 零误报、正向对照与全量回归 | 全部良性/反向对照 0 误报；全量套件 **272 passed / 0 failed** | PASS |
| **AC4** | 真实 TS/JS MCP 仓库基准（`>= 3` 仓库、`< 5s`、0 崩溃） | 4 个公开仓库实测耗时 `16.78ms`–`448.73ms`，0 崩溃、0 Warning、0 假 `TS001`；临时目录已清理 | PASS |
| **AC5** | 兼容性、边界上限与 CI 安全 | `tests/test_github_action.py`（**6/6**）与 `test_scanner_ts_js.py`（**41/41**）通过；`ts_js_scanner.py` 零 `subprocess`；CI/Action 零 `--introspect` | PASS |
| **AC6** | 双语文档与实时 Demo 同步 | `README.md`、`CHANGELOG.md`、`docs/STATUS.md` 已中英对称更新（**272 passed**），零本机绝对路径，`run_demo.py` 退出码 `0`（`R2`/`R3-VALUE`） | PASS |

#### V1.3 真实 TS/JS MCP 仓库基准测试（2026-12-28）
- 通过 `scripts/benchmark_repos.py` 对 **4 个真实公开 TS/JS MCP 仓库**执行纯静态扫描（浅克隆至临时目录，验证后立即删除）：**0 崩溃、0 Warning、单仓耗时 `16.78ms`–`448.73ms`（`< 5s`）、0 假 `TS001`**。
- **被测仓库与精确 Commit SHA**：
  - `servers`：`https://github.com/modelcontextprotocol/servers.git` @ `aeb33c4a7f9761f1428760579209344cbb7cb997`
  - `tavily-mcp`：`https://github.com/tavily-ai/tavily-mcp.git` @ `96c25be5ff34aaaa80eab1fdb3e16128b818389c`
  - `mcp-server-browserbase`：`https://github.com/browserbase/mcp-server-browserbase.git` @ `3e6f53461949037d5e65dd425da3ceb1263f11d6`
  - `mcp-server-cloudflare`：`https://github.com/cloudflare/mcp-server-cloudflare.git` @ `a21972e219289337731a066befb5c66886b9ce7b`
- **`benchmark_repos.py` 原始输出（即时修复复测后）**：

| Repo | Profiles | Findings | Critical | High | Medium | Warnings | Scan (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `servers` | 8 | 1 | 0 | 0 | 1 | 0 | 448.73 |
| `tavily-mcp` | 1 | 0 | 0 | 0 | 0 | 0 | 16.78 |
| `mcp-server-browserbase` | 0 | 0 | 0 | 0 | 0 | 0 | 24.23 |
| `mcp-server-cloudflare` | 9 | 0 | 0 | 0 | 0 | 0 | 254.22 |

- **真实告警与 Profile 摘要**：
  - `servers`：1 条真实 `TS003`（medium，`.mcp.json` 中未固定的远程 `mcp-docs`）；4 个 TS 包全部隔离无串扰：`ts-mcp:modelcontextprotocol-server-everything`（26 个工具：`get-env` → `read:secret`，`gzip-file-as-resource` → `source:untrusted`）、`ts-mcp:modelcontextprotocol-server-filesystem`（18 个工具，12 个含标签，含 `move_file`/`delete_file`/`delete_directory` → `read:internal` + `sink:privileged_write`）、`ts-mcp:modelcontextprotocol-server-memory`（9 个工具：`create_entities`/`create_relations`/`add_observations` → `read:internal` + `sink:privileged_write` + `sink:persistent_memory`）、`ts-mcp:modelcontextprotocol-server-sequential-thinking`（1 个工具）。
  - `tavily-mcp`：6/6 工具准确标记为 `sink:external_egress` + `source:untrusted`，0 假 `read:secret` / 0 假 `TS001`。
  - `mcp-server-cloudflare`：9 个隔离 Profile（81 个工具，`migrate_pages_to_workers_guide` → `source:untrusted`），0 假 `read:confidential` / 0 假 `TS001`。
  - `mcp-server-browserbase`：0 崩溃/0 Warning；因通过导入的 `TOOLS` 数组执行 `tools.forEach((tool) => server.tool(tool.schema.name, ...))` 动态注册，当前提取 0 个 Profile。
- **即时修复复测 TDD 补丁（`src/taintseal/scanner/ts_js_scanner.py`，`tests/test_scanner_ts_js.py` 基准阶段 33/33 通过，加固后扩充至 41/41）**：
  1. DB 接收者改为直接接收者 + 驼峰/下划线词边界匹配（`_is_db_receiver`），消除 REST SDK `.get()`（`mcp-server-cloudflare` × 5）与 `storedByName.get()`（`servers/src/memory` `add_observations`）的 `read:confidential` 误报，同时保留 `db.get`/`appDb.get`/`this.db.get`/`client.query` 与显式 SQL `exec` 召回。
  2. 支持类字段 HTTP 客户端（`this.axiosInstance = axios.create(...)`）、类字面量 URL 配置字段、展开表达式内嵌套 HTTP 鉴权键与可信固定端点请求体鉴权抑制（`tavily-mcp` 6/6 工具由误报 `read:secret` 转为 `sink:external_egress` + `source:untrusted`；用户可控 URL 外发与 `JSON.stringify` 正向对照仍报 `read:secret`）。
  3. 支持模块级 `const name = "..."` 工具名与 `const config = { ... }` 配置对象解析（`servers/src/everything`：0 → 26 个工具）。
  4. 支持工厂函数外层作用域内的 `const mgr = new Class(...)`、局部 `const handler` 及柯里化 `const deleteHandler = (k) => async (...) => ...` 解析（`servers/src/memory`：0 → 6 个含标签工具，含 `sink:persistent_memory`；`servers/src/filesystem`：9 → 12 个含标签工具，含 `delete_file`/`delete_directory` `sink:privileged_write`）。

#### V1.4a 零守护进程远程 MCP 运行时代理 — 已合入 `main`
- **共享 `MCPMessageInterceptor`（`src/taintseal/proxy.py`）**：抽出传输无关的 JSON-RPC 2.0 IFC 状态机（`InterceptorActions` + `MCPMessageInterceptor`），对 JSON-RPC batch 数组 Fail-Closed 拒收（`-32600`），阻断保留内部 ID 伪造与在途重复 `msg_id` 覆写（`-32600`），内部 `tools/list` 重校验失败保持锁定，并完整保留 `MCPStdioProxy` 向后兼容性（256 指纹热路径 p99 `<5ms`）。
- **纯 stdlib `MCPRemoteProxy`（`src/taintseal/remote_proxy.py`）**：支持 Streamable HTTP（JSON + 增量 UTF-8 SSE 分帧 + `202`/`204` + `Mcp-Session-Id` + `MCP-Protocol-Version` + 退出 best-effort `DELETE` + 缺失响应失败守卫）与 Legacy HTTP+SSE（`event: endpoint` 严格同源校验 + 启动互斥锁 + 阻塞式空闲流与 `shutdown(SHUT_RDWR)` 干净退出），支持 `--transport auto`（`401`/`403`/`3xx`/TLS 绝不回退）、`--header-env HEADER=ENV_VAR` 零明文凭据注入（拒绝 CTL、非 `latin-1`、大小写重复与保留 Header）、严格 TLS（`CERT_REQUIRED`、`check_hostname=True`）、禁重定向不转发鉴权头（畸形 IPv6 安全）、`16 MiB` 载荷上限与跨进程 WAL `R2`/`R3-VALUE` 端到端闭环。
- **无损 `wrap`/`unwrap`、扫描器还原与严格 Hook 去重**：升级 `src/taintseal/scanner/init_gen.py`（零 sidecar，精确还原 `url`/`serverUrl`、`type`、冲突 Header 哈希命名、既有 `env` 与额外非敏感字段，默认跳过无 `headers` 远程项并支持 `--include-remote-no-auth`，强制 `validate_remote_url` + CRLF/非对象/双键/重复 `--header-env` 原子失败，支持 `--url=` 等号形式）、`src/taintseal/scanner/mcp_config.py` + `graph.py`（`_unwrap_remote_proxy_command` 兼容 `--url=` + 脱敏 `TS003` 与脱敏 `static_pins`）、`src/taintseal/hooks/claude_code.py`（可信可执行文件校验与严格 `proxy-remote` 去重 + 13 组配对正向伪造对照）与 `src/taintseal/cli.py`（`taintseal proxy-remote` 预校验零残留文件）。

#### V1.4a 验收标准（AC1–AC7）

| ID | 验收项 | 实测结果 | 状态 |
| :--- | :--- | :--- | :--- |
| **AC1** | 共享内核零回归 | `test_proxy_mcp.py`（**6/6**）+ `test_review_fixes.py`（**10/10**）+ `test_minor_polish.py`（**10/10**）通过 | PASS |
| **AC2** | 双协议与跨进程污点闭环 | `test_remote_proxy.py`（**15/15** 通过，含远程 `fetch` + 本地 `stdio` `filesystem`/`memory` WAL `R2`/`R3-VALUE` 与合法 `audit.jsonl`） | PASS |
| **AC3** | 安全与对抗边界（Fail-Closed） | Batch/重复 ID/保留 ID 拒收、`list_changed` 锁定、跨源/重定向/401/TLS/超限/CTL/非 `latin-1`、DB/日志/锁文件零明文、Hook 13 组伪造正向对照全部通过 | PASS |
| **AC4** | 智能 `wrap`/`unwrap` 与 Hook 协同 | `test_remote_wrap_hook.py`（**6/6**）+ `test_cli_wrap_init.py`（**9/9**）+ `test_scanner_v1_1.py`（**5/5**，未改动）全部通过 | PASS |
| **AC5** | 硬架构红线与延迟预算 | AST 依赖严格等于 `{"pydantic", "pyyaml", "typer", "rich"}`；`remote_proxy.py` stdlib/TLS 门禁通过；拦截器 p99 `<5ms` 通过 | PASS |
| **AC6** | 文档、双模式测试与 CI | `.venv/bin/python -m pytest -v` 与 `.venv/bin/pytest -q`（**301 passed**）；demo/CLI 冒烟通过；CI 待推送 | PASS（本地） |
| **AC7** | 两头闸门审查 | 已完成全分支只读红队对抗审查，全部 2 项 Critical 与 8 项 Important 均已按 RED→GREEN TDD 修复并复测 | PASS |

#### V1.4c 多宿主原生 Hook 与 `v0.2.0` 独立安全审计 — 已合入 `main`
- **加固共享 Hook 内核（`src/taintseal/hooks/_common.py`）**：从 `claude_code.py` 抽出共享的 MCP 去重、别名解析与策略评估生命周期逻辑。
- **Cursor 与 OpenAI Codex CLI 原生 Hook**：新增 `src/taintseal/hooks/cursor.py`（`taintseal hook cursor`，`.cursor/hooks.json` 默认 `failClosed: true` 并兼容 legacy Shell/文件/MCP 事件）与 `src/taintseal/hooks/codex.py`（`taintseal hook codex`，`.codex/hooks.json` 默认 `".*"` matcher 与 `tool_output` → `R3-VALUE` 捕获），以及 `taintseal wrap/unwrap --cursor --codex`（按宿主自动选用 `ide:claude-code` / `ide:cursor` / `ide:codex` 默认 Profile）。
- **关闭 V1.4b 遗留 minor #10–#16**：补齐原始 `resource_metadata` userinfo 校验、严格 `_validate_record_fields`、`_sanitize_error_code`、`_validate_token_store_option`、回调重复参数拒收，并在 `tests/test_github_action.py` 加固共享 `_assert_stdlib_and_tls_safety` AST 门禁。
- **两轮独立发布安全审计修复（`tests/test_audit_v0_2_0_fixes.py`）**：两位独立审计员分别审查了 V1.4c 变更与全量 `v0.1.2..HEAD` 发布面；**全部** Critical 与 Important 项（精确键别名匹配、加固 MCP 去重拒绝危险 `env`/`--db`/`--log`/`--session` 覆盖、`MCPMessageInterceptor` 响应/ID/Schema 锁加固、`state.db`/`audit.jsonl`/OAuth 锁文件 `O_NOFOLLOW` + `S_ISREG` + `fchmod 0600`、链路本地/元数据 IP 阻断、`wrap`/`unwrap` 原子写入、`shlex.split` Hook 标识、Claude Code `PostToolUse` `tool_response`/`tool_output` 与 MCP 内嵌资源提取、`classifiers.py` 截断 Fail-Closed、MySQL `#` 注释双遍扫描、`mcp_config.py`/`python_ast.py` `1 MiB` 与越界符号链接防护、`remote_proxy.py` 反斜杠与 `Semaphore(64)` 限流、`approve`/`session reset` 审计预校验及 Markdown/Mermaid 转义）均已按 TDD 修复。

#### CI 与发版前门禁加固（`v0.2.0` 后）
- **扩展 CI 与 Release 矩阵（`.github/workflows/ci.yml`、`.github/workflows/release.yml`）**：新增 `lint-and-typecheck`（`ruff` + `mypy`），`test` 矩阵扩至 `ubuntu-latest` × Python `3.11`/`3.12`/`3.13` + `macos-latest` × Python `3.12`（含双模式 `python -m pytest` 冒烟），新增 `package-smoke` 在全新隔离虚拟环境中通过 `scripts/verify_package_smoke.py` 验证 `.whl` 与 `.tar.gz`（含仓库外路径、`run_demo.py --json` 及三宿主 `init → wrap → hook → audit verify → unwrap` 闭环），在 `release.yml` 新增 `GITHUB_REF_NAME` 与版本号一致性校验及发布后 `verify-pypi` 公网安装验证。
- **扩展文档、CLI 与 AST 自动化门禁（`tests/test_github_action.py`）**：强制校验 `README.md` Action 版本与 `SECURITY.md` 维护版本对齐、CLI 子命令与中英文 `README.md` 一一对应、无条件浅克隆安全（禁止 `docs/STATUS.md` 出现 7 位短 SHA），并将 stdlib/TLS/`eval`/`exec`/`pickle` AST 安全不变量扩展至 `hooks/*.py`、`parsers.py` 与 `value_taint.py`。

### 代码库架构地图

**总计：** **19,638 行**（`src/taintseal/`、`action/`、`scripts/`）· **15,466 行**（`tests/`，**332 passed**）

| 分层 | 模块 | 行数 | 职责 |
| :--- | :--- | ---: | :--- |
| 核心引擎 | `src/taintseal/engine.py` | 846 | 确定性 `R1`–`R4` 与硬拒绝 `R3-VALUE` IFC 策略引擎 |
| 值级污点 | `src/taintseal/value_taint.py` | 865 | 密钥/机密提取、加盐 `BLAKE2s` 指纹、多视图解码匹配 |
| 防绕过解析器 | `src/taintseal/parsers.py` | 1,682 | 纯 stdlib POSIX Shell/LOLBin 与 SQL 词法状态机（Fail-Closed） |
| 分类器 | `src/taintseal/classifiers.py` | 462 | 参数条件化规则与受限递归 `_iter_arg_strings` |
| 状态与审计 | `src/taintseal/state.py`、`audit.py` | 640 / 132 | SQLite WAL 跨进程污点库（`0600`）与 SHA-256 哈希链 `audit.jsonl` |
| 模型 / 策略 / Preset | `models.py`、`policy.py`、`presets.py` | 335 / 54 / 335 | 污点格模型、YAML 策略与锁文件加载、11 个内置 MCP Preset |
| 运行时接入面 | `proxy.py`、`remote_proxy.py`、`oauth.py`、`sdk.py` | 524 / 1,288 / 1,217 / 211 | 共享 `MCPMessageInterceptor`、异步 `stdio` 与纯 stdlib 远程 HTTP/SSE 代理、OAuth 2.1 PKCE、Python SDK |
| 多宿主 Hook | `hooks/{_common,claude_code,cursor,codex}.py` | 432 / 151 / 153 / 142 | 共享加固 Hook 内核 + Claude Code、Cursor 与 OpenAI Codex CLI 原生 Hook |
| CLI 与 CI | `cli.py`、`action/pr_comment.py`、`scripts/benchmark_repos.py` | 985 / 199 / 68 | CLI 入口（含 `proxy-remote`、`auth`、`hook`）、纯静态 PR 爆炸半径 Diff、开源仓库基准脚本 |
| 静态扫描器 | `scanner/ts_js_scanner.py` | 5,457 | 纯 stdlib 4 遍 TS/JS MCP 与 Agent 扫描器（V1.5 拆分候选） |
| 静态扫描器 | `scanner/python_ast.py`、`mcp_config.py` | 1,615 / 745 | Python AST 两遍 2 跳跨模块扫描器与 MCP/IDE 配置发现 |
| 图与初始化 | `scanner/graph.py`、`scanner/init_gen.py` | 278 / 758 | 能力图、`TS001`–`TS003`、SARIF/Mermaid、无损 `wrap`/`unwrap`、初始策略与锁文件 |

### 关键参考
- 项目总览与 CLI 速查：`README.md`
- 跨 Server Lethal Trifecta 实战演示：`examples/cross_server_trifecta_demo/README.md`
- 安全策略 / 贡献指南 / 变更记录：`SECURITY.md`、`CONTRIBUTING.md`、`CHANGELOG.md`

### 下一步 / Backlog
1. **已在 `main` 完成**：V1.2 双层 IFC 引擎（`R3-VALUE`）、零明文加盐指纹、纯 stdlib 词法 Shell/SQL 解析器、受限作用域递归提取与 79 条对抗绕过基准集（已通过最终全分支审阅）。
2. **已在 `main` 完成（发版前 V1.3）**：V1.3 纯 stdlib TS/JS MCP 与 Agent 扫描器（`ts_tool` 静态指纹、monorepo 隔离、4 仓库真实基准）及 Python 2 跳防环跨模块 Helper 调用图传播（全量 **272 passed**）。
3. **公开发布（`v0.1.2`）—— 已上线**：
   - 已通过 Node 24 原生 `.github/workflows/release.yml` OIDC Trusted Publishing（`xoneman/taintseal`）正式发布至 PyPI（`taintseal==0.1.2`）与 GitHub Releases（`https://github.com/xoneman/taintseal/releases/tag/v0.1.2`）。
4. **V1.4 候选优先级**：
   - **已在 `main` 完成 — V1.4a 远程 MCP 运行时代理（`Streamable HTTP / Legacy HTTP+SSE`）**：零守护进程 `stdio`↔HTTP/SSE 直连代理 `taintseal proxy-remote`，与 `MCPStdioProxy` 共享 `MCPMessageInterceptor`（放弃本地回环代理方案以兼容 RFC 8707 OAuth 且零监听端口）。
   - **已在 `main` 完成 — V1.4b 纯 stdlib MCP OAuth 2.1 PKCE**：RFC 9728 / 8414 / OIDC / 8707 `resource` / 7591 动态注册 + 强制 `S256` PKCE、惰性 `0600` 跨进程 `flock` 原子令牌库（`O_NOFOLLOW`）、`MCPRemoteProxy` 并发合并单次静默刷新（细节 A：Fail-Closed 引导、后台零弹窗）、`taintseal auth login|status|logout`、智能 `wrap --include-remote-oauth` 与已登录自动包装（细节 B：无损 `unwrap`）、严格 Hook 校验与 AST TLS/stdlib 门禁。Gate 2 对抗审查全部 2 项 Critical 与 7 项 Important 已按 RED→GREEN TDD 修复。
   - **已在 `main` 完成 — V1.4c 多宿主原生 Hook 与 `v0.2.0` 安全审计**：加固共享 Hook 内核（`hooks/_common.py`），新增 **Cursor**（`.cursor/hooks.json`，`failClosed: true`）与 **OpenAI Codex CLI**（`.codex/hooks.json`，`tool_output` → `R3-VALUE`）原生适配器、`hook cursor|codex`、`wrap/unwrap --cursor --codex`、V1.4b 遗留 minor #10–#16 及两轮独立安全审计全部 Critical/Important 修复。
   - **P2 — 扫描器可维护性与召回**：将 `src/taintseal/scanner/ts_js_scanner.py`（5,457 行）拆分为 `scanner/ts_js/` 子包（保持 `scan_ts_js_repo` 向后兼容），并补齐动态数组循环注册召回（`tools.forEach((t) => server.tool(...))`，如 `mcp-server-browserbase`）。
   - **后续非阻塞 Minor Backlog（来自 `v0.2.0` 审计）**：`http.client` 内部 DNS-rebinding/IP pinning、Codex `.codex/config.toml` MCP 影子覆盖检测、`parsers.py` `python -m` 标准库启发式、`sdk.py` `reset_untrusted_on_new_turn`、`ts_` 令牌熵提升（`token_hex(4)` → `token_hex(8)`）、`TS003` stdio 命令脱敏及工作流 Action SHA 固定。
5. **中长期演进路线（`V1.5` → `V2.0` → 生态分层）**：
   - **V1.5 — 团队治理与多语言纵深**：可复用版本化策略包（`extends` 继承，覆盖金融/运维/只读等最小权限基线）、Go/Rust MCP 静态扫描器，以及更顺滑的 CI/CD 集成（`pre-commit`、GitLab CI、GitHub Code Scanning）。
   - **V2.0 — 下一代确定性 IFC 内核**：跨文件/跨工具“落盘接力”污点追踪（如工具 A 读 `.env` → 写 `/tmp/notes.txt` → 工具 B 读 → 工具 C 外发）、Multi-Agent / Subagent 编排边界的 `Confidentiality × Integrity` 标签传递与隔离，以及将公开对抗绕过基准集从 79 条扩充至 200+ 条。
   - **生态与可选 Open-Core 分层**：Apache-2.0 开源核心永久保持零守护进程、`<5ms` p99 与单机可用；仅在真实需求验证后构建与热路径解耦的可选企业控制面（集中策略分发、防篡改审计归档与合规报表、企业 IM HITL 审批），热路径评估始终留在本地确定性完成。
   - **明确不做**：通用 DLP/PII 检测、ML/NER 检测器、LLM 对话/HTTP Prompt 网关、响应脱敏/占位符回填，以及通用 IAM/PAM 平台。
