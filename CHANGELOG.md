# Changelog

[English](#english) | [中文](#中文)

---

## English

All notable changes to TaintSeal are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

### [0.2.0] - 2026-12-31

#### Added
- Shared transport-agnostic `MCPMessageInterceptor` and `InterceptorActions` extracted from `src/taintseal/proxy.py` with fail-closed JSON-RPC batch array rejection (`-32600`) and internal `tools/list` recheck failure locking.
- Pure-stdlib, zero-daemon remote MCP runtime proxy (`src/taintseal/remote_proxy.py`, CLI `taintseal proxy-remote`) supporting Streamable HTTP (JSON, incremental UTF-8 SSE framing, `202`/`204`, `Mcp-Session-Id`, `MCP-Protocol-Version`, best-effort shutdown `DELETE`) and Legacy HTTP+SSE (`event: endpoint` same-origin validation, blocking idle reader with clean `shutdown(SHUT_RDWR)` teardown), with `--transport auto` (never falling back on `401`/`403`/`3xx`/TLS errors), `--header-env HEADER=ENV_VAR` (zero plaintext CLI/`ps` credentials), strict TLS verification, redirect refusal without header forwarding, `16 MiB` bounded framing, and sanitized URL/auth error guidance.
- Lossless, idempotent remote MCP `wrap`/`unwrap` (`src/taintseal/scanner/init_gen.py`): stores sensitive `headers` in server `env` (`TAINTSEAL_HDR_*`) without sidecar files, preserves `url`/`serverUrl`, `type`, existing `env`, and extra non-sensitive fields, skips headerless remote entries by default (opt-in via `taintseal wrap --include-remote-no-auth`), restores remote servers with sanitized `TS003` URLs during `taintseal scan`, and adds strict `proxy-remote` deferral checks in `src/taintseal/hooks/_common.py`.
- Pure-stdlib **MCP OAuth 2.1 PKCE (`S256`)** core and lazy atomic `0600` token store (`src/taintseal/oauth.py`): RFC 9728 Protected Resource Metadata discovery (same-origin `resource_metadata` + path-scoped/root well-known), RFC 8414 / OIDC AS metadata discovery (issuer match + mandatory `S256`), RFC 8707 `resource` binding on authorization/token/refresh requests, RFC 7591 Dynamic Client Registration plus `--client-id` / `--client-secret-env`, ephemeral `127.0.0.1:0` loopback callback with `hmac.compare_digest` `state` validation and immediate teardown, strict HTTPS / anti-loopback-SSRF / no-redirect / `1 MiB` response caps, and secret-redacting `__repr__` / `safe_summary()`.
- `MCPRemoteProxy` OAuth 2.1 integration (`--auth auto|oauth|none`, `--token-store`): Bearer injection via `_request_headers()`, proactive refresh within 60s skew and thread-safe coalesced single reactive `401` retry across Streamable HTTP and Legacy HTTP+SSE (`403` never loops), non-blocking fail-closed `taintseal auth login --url <sanitized>` guidance (zero browser popups inside background proxy), and zero plaintext token persistence in `state.db`, `audit.jsonl`, `stderr`, or CLI args.
- Privileged `taintseal auth login|status|logout` CLI (exposing `--token-store` and `--log` with SHA-256 hash-chained `audit.jsonl` entries and atomic zero-stray-file failure), smart `taintseal wrap --include-remote-oauth` / cached-login auto-wrap (without baking `--token-store` into repo `.mcp.json`, 100% lossless `unwrap`), and strict `--auth`/`--token-store` validation with paired positive spoofing tests.
- Multi-host native hook adapters sharing the hardened kernel `src/taintseal/hooks/_common.py` and the same SQLite WAL taint store: **Cursor** (`src/taintseal/hooks/cursor.py`, `taintseal hook cursor`, `.cursor/hooks.json` with `failClosed: true` and legacy shell/file/MCP events) and **OpenAI Codex CLI** (`src/taintseal/hooks/codex.py`, `taintseal hook codex`, `.codex/hooks.json` with `".*"` matcher and `tool_output` → `R3-VALUE` capture), plus `taintseal wrap/unwrap --cursor --codex` with per-host default profiles (`ide:claude-code`, `ide:cursor`, `ide:codex`).
- Automated AST safety guardrails in `tests/test_github_action.py` (`test_remote_proxy_stdlib_and_tls_safety_invariants`, `test_oauth_module_stdlib_and_tls_safety_invariants`) enforcing zero `subprocess`, `urllib.request`, `CERT_NONE`, or `check_hostname = False`, plus expanded release wheel smoke checks (`--version`, `python -m taintseal --version`, `auth --help`, `hook --help`).

#### Security & Hardening
- Resolved all Critical and Important findings from two independent release security audits (V1.4c hook audit and full `v0.1.2..HEAD` audit), plus V1.4b deferred minors #10–#16 (`tests/test_audit_v0_2_0_fixes.py`):
  - Exact-key-only `resolve_native_tool_alias` (no wildcard bypass); hardened MCP deferral rejecting dangerous `env` overrides (`PATH`, `HOME`, `PYTHON*`, `VIRTUAL_ENV`, `LD_*`, `DYLD_*`, `TAINTSEAL_*` except `TAINTSEAL_HDR_*`), `--db`/`--log`/`--session` overrides, and mismatched `expected_policy`/`expected_profile`.
  - Fail-closed handling for non-dict `tool_input`, dangling symlinks, explicit `null` `mcpServers`, duplicate booleans/env vars, missing/dir `--policy` on hooks (exit code `2` with empty stdout), and `MCPMessageInterceptor` response/ID/schema-lock spoofing (`-32600` on `msg_id is None`).
  - Atomic `_write_json_atomic` + pre-validation in `wrap`/`unwrap`, `shlex.split` hook command markers (no substring matching), preservation of co-located user hooks on `uninstall_codex_hooks`, JSON validation before `.bak` backups, and `O_NOFOLLOW` + `S_ISREG` + `fchmod 0600` checks across `state.db`, `audit.jsonl`, and `.oauth_tokens.json.lock` (only `chmod 0700` newly created or hardcoded `~/.taintseal`).
  - Hardened `oauth.py` validation (raw `resource_metadata` userinfo & duplicate-param rejection, link-local/metadata IP blocking `169.254.169.254`/`fe80::/10`/`fd00:ec2::254`, strict `_validate_record_fields`, `_sanitize_error_code`, duplicate callback param check, `done_event.is_set()` guard, Rich/CTL sanitization).
  - Extracted Claude Code `PostToolUse` `tool_response`/`tool_output` and MCP embedded `resource` text/bounded base64 `blob` for `R3-VALUE`; prioritized direct strings and fail-closed `saw_malformed` leaf caps in `classifiers.py`; added MySQL `#` comment dual-pass scanning in `parsers.py`.
  - Enforced `is_relative_to`, `S_ISREG`, and `1 MiB` caps in `mcp_config.py`/`python_ast.py`, skipped empty profiles from escaping symlinks, rejected `\` before `?`/`#` and bounded concurrency (`asyncio.Semaphore(64)`) in `remote_proxy.py`, prechecked `audit.jsonl` in `cmd_approve`/`cmd_session_reset`, and escaped Markdown/code-span/Mermaid output in `action/pr_comment.py` and `scanner/graph.py`.

### [0.1.2] - 2026-12-29

#### Added
- `taintseal --version` / `-V` CLI flag, `python -m taintseal` entrypoint (`src/taintseal/__main__.py`), and PEP 561 `src/taintseal/py.typed` marker.
- Permanent automated guardrails in `tests/test_github_action.py` (AST check ensuring runtime imports match `pyproject.toml`, CLI/`__main__`/`py.typed` contract, preset/placeholder/token-prefix single-source-of-truth, and valid `docs/STATUS.md` commit SHAs) plus a live `action-smoke` job in `.github/workflows/ci.yml` executing `uses: ./action` end-to-end.

#### Changed
- Renamed newly minted HITL approval token prefix from `tg_` to `ts_` (`src/taintseal/state.py`, `src/taintseal/cli.py`); legacy `tg_*` tokens in migrated databases remain supported.
- Streamlined `AGENTS.md` into a lean engineering constitution emphasizing automated test guardrails over prose checklists.
- Enabled GitHub Private Vulnerability Reporting and Dependabot alerts/security fixes to match `SECURITY.md`.

#### Fixed
- Replaced undeclared `typing_extensions.Annotated` import in `src/taintseal/models.py` with stdlib `typing.Annotated` (Python `>=3.11`).
- Made `taintseal unwrap` fail with exit code `1` when neither `--mcp` nor `--claude-code` is provided, and made `taintseal approve --policy <missing>` fail closed with exit code `1` without mutating state, consuming tokens, or writing `audit.jsonl`.
- Corrected the built-in preset list in `CHANGELOG.md` (`0.1.0`) to match `get_builtin_presets()`, removed pre-launch wording from `README.md`, replaced dangling pre-launch private commit SHAs in `docs/STATUS.md`, and isolated cyclic GC inside `test_hot_path_latency_with_256_fingerprints` (keeping the strict `<5ms` local p99 gate).

### [0.1.1] - 2026-12-28

#### Changed
- Updated package repository, homepage, issues, and changelog metadata URLs plus GitHub Action examples to `https://github.com/xoneman/taintseal`.
- Upgraded GitHub Actions workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`) and composite action (`action/action.yml`) to Node 24-native major versions (`actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `softprops/action-gh-release@v3`, `github/codeql-action/upload-sarif@v4`), clearing all Node 20 runner deprecation warnings.

### [0.1.0] - 2026-12-28

Inaugural public release of **TaintSeal** (deterministic Information-Flow Control for AI agents and MCP toolchains).

#### Added
- **Dual-Layer Deterministic IFC Runtime Engine (`R1`–`R4` + `R3-VALUE`)**:
  - Monotonic `Confidentiality × Integrity` lattice with argument-conditional classifiers and built-in MCP tool presets (`filesystem`, `filesystem_write`, `bash`, `git`, `sql`, `fetch`, `web_search`, `github`, `slack`, `gmail`, `memory`).
  - Per-session 128-bit random salt and zero-plaintext `session_value_fingerprints` table (64-bit keyed `BLAKE2s` digests) in SQLite WAL (`0600` in `0700` dir), supporting `raw`, `b64`, `hex`, `url`, `rev`, and 12-char `chunk` matching plus chained URL→Base64 decoding.
  - Hard-deny `R3-VALUE` gate enforced before `prof.rules` overrides, `allowed_destinations`, `scoped_allowlist`, and ordinary `R1` one-time HITL approval tokens.
  - Pure-stdlib POSIX-aware Shell/LOLBin analyzer and single-pass SQL lexical state machine (`src/taintseal/parsers.py`), plus scoped recursive argument extraction (`max_depth=16`, `max_leaves=1000`).
  - SHA-256 hash-chained `audit.jsonl` with tamper verification and zero plaintext secret persistence (including URI userinfo/query/fragment stripping).
- **Pure-Stdlib Static Scanners (`TS001`–`TS003`) & Dual-Layer Lockfile**:
  - Python AST two-pass scanner (`src/taintseal/scanner/python_ast.py`) with cycle-safe 2-hop cross-module helper propagation, `_common_dir_depth`-ranked suffix resolution, cross-module HTTP-auth `os.environ` suppression, and multi-framework tool discovery.
  - TypeScript/JavaScript 4-pass pure-stdlib scanner (`src/taintseal/scanner/ts_js_scanner.py`, zero `subprocess`/Node execution, `512 KiB` file cap, `MAX_BRACE_DEPTH=128`) covering `@modelcontextprotocol/sdk` (`server.tool`, `registerTool`, `CallToolRequestSchema` `switch`/fall-through/`if`/handler-map/factory-scope dispatch), Vercel AI SDK, LangChain.js, Mastra, and OpenAI Agents JS, with monorepo isolation and strict fail-closed HTTP-auth payload suppression.
  - Remote HTTP/SSE MCP discovery (`TS003`), `.claude/settings.json` permission parsing, nested MCP config discovery, `python_tool` and `ts_tool` canonical static pins, SARIF 2.1.0, and Mermaid capability graph output.
- **Runtime Integrations, CLI & Pure-Static CI**:
  - Transparent async MCP `stdio` proxy (`tools/list` schema pinning + `prompts/get` canonical hash checks), Claude Code native hooks (`SessionStart`/`PreToolUse`/`PostToolUse`) sharing taint state, and in-process Python SDK (`TaintSession`, `@guard_tool`, `wrap_tool_callable`).
  - CLI (`taintseal scan/init/wrap/unwrap/proxy/hook/approve/session/audit`), pure-static GitHub Action (`action/action.yml`, never invokes `--introspect`) with PR blast-radius diff comments, and release automation (`.github/workflows/release.yml`).
  - Offline 60-second side-by-side demo (`examples/cross_server_trifecta_demo/`) showing **WITHOUT vs. WITH TaintSeal**.
- **Tests, Benchmarks & Open-Source Hygiene**:
  - **267** passing pytest checks (`79` adversarial bypass benchmark tests, `41` TS/JS scanner tests, `8` Python cross-module tests, `<5ms` p99 local hot-path gate), validated across real public Python and TS/JS MCP repositories (`modelcontextprotocol/servers`, `tavily-mcp`, `mcp-server-browserbase`, `mcp-server-cloudflare`).
  - Canonical Apache-2.0 `LICENSE`, bilingual `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

---

## 中文

本文档记录 TaintSeal 的所有重要变更。格式遵循 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) 与 [语义化版本](https://semver.org/lang/zh-CN/)。

### [0.2.0] - 2026-12-31

#### 新增
- 从 `src/taintseal/proxy.py` 抽出共享、传输无关的 `MCPMessageInterceptor` 与 `InterceptorActions`，新增 JSON-RPC batch 数组 Fail-Closed 拒收（`-32600`）与内部 `tools/list` 重校验失败保持锁定机制。
- 新增纯 stdlib、零守护进程远程 MCP 运行时代理（`src/taintseal/remote_proxy.py`，CLI `taintseal proxy-remote`）：支持 Streamable HTTP（JSON、增量 UTF-8 SSE 分帧、`202`/`204`、`Mcp-Session-Id`、`MCP-Protocol-Version`、退出时 best-effort `DELETE`）与 Legacy HTTP+SSE（`event: endpoint` 同源校验、阻塞式空闲读取与 `shutdown(SHUT_RDWR)` 干净退出），支持 `--transport auto`（遇 `401`/`403`/`3xx`/TLS 错误绝不回退）、`--header-env HEADER=ENV_VAR`（CLI/`ps` 零明文凭据）、严格 TLS 校验、禁重定向不转发鉴权头、`16 MiB` 载荷上限与脱敏 URL/鉴权引导。
- 升级智能、幂等、100% 无损的远程 MCP `wrap`/`unwrap`（`src/taintseal/scanner/init_gen.py`）：零 sidecar 将敏感 `headers` 移入 `env`（`TAINTSEAL_HDR_*`），精确还原 `url`/`serverUrl`、`type`、既有 `env` 与额外非敏感字段，默认跳过无 `headers` 的远程项（支持 `--include-remote-no-auth` 显式接管），`taintseal scan` 可还原远程条目并输出脱敏 `TS003`，并在 `src/taintseal/hooks/_common.py` 增加严格的 `proxy-remote` 去重校验。
- 新增纯 stdlib **MCP OAuth 2.1 PKCE（`S256`）** 核心模块与惰性 `0600` 原子令牌库（`src/taintseal/oauth.py`）：支持 RFC 9728 受保护资源元数据发现（同源 `resource_metadata` + 带路径/根 well-known）、RFC 8414 / OIDC 授权服务器发现（issuer 校验 + 强制 `S256`）、RFC 8707 `resource` 全程绑定、RFC 7591 动态客户端注册及 `--client-id` / `--client-secret-env`、临时 `127.0.0.1:0` 回调（`hmac.compare_digest` 校验 `state`、忽略 `/favicon.ico`、退出即关）、严格 HTTPS / 反回环 SSRF / 禁重定向 / `1 MiB` 上限与 `__repr__`/`safe_summary()` 脱敏。
- `MCPRemoteProxy` 集成 OAuth 2.1（`--auth auto|oauth|none`、`--token-store`）：经由 `_request_headers()` 注入 Bearer，60 秒内提前主动刷新及并发 `401` 合并单次静默刷新（覆盖 Streamable HTTP 与 Legacy HTTP+SSE，`403` 不重试），后台代理绝不弹浏览器并立即 Fail-Closed 提示 `taintseal auth login --url <sanitized>`，确保 `state.db`、`audit.jsonl`、`stderr` 与 CLI 参数零明文令牌落盘。
- 新增特权命令 `taintseal auth login|status|logout`（暴露 `--token-store` 与 `--log`，写入 SHA-256 哈希链 `audit.jsonl`，非法参数原子失败零残留文件）、智能 `taintseal wrap --include-remote-oauth` 与已登录缓存自动包装（绝不把个人 `--token-store` 写入 `.mcp.json`，`unwrap` 100% 无损）及严格 `--auth`/`--token-store` 校验与配对伪造对照测试。
- 新增共享加固 Hook 内核 `src/taintseal/hooks/_common.py` 与多宿主原生 Hook 适配器（共享同一份 SQLite WAL 污点存储与策略引擎）：**Cursor**（`src/taintseal/hooks/cursor.py`、`taintseal hook cursor`、`.cursor/hooks.json` 默认 `failClosed: true` 并兼容 legacy Shell/文件/MCP 事件）与 **OpenAI Codex CLI**（`src/taintseal/hooks/codex.py`、`taintseal hook codex`、`.codex/hooks.json` 默认 `".*"` matcher 与 `tool_output` → `R3-VALUE` 捕获），以及 `taintseal wrap/unwrap --cursor --codex`（自动按宿主选用 `ide:claude-code` / `ide:cursor` / `ide:codex` 默认 Profile）。
- 在 `tests/test_github_action.py` 新增自动化 AST 门禁（`test_remote_proxy_stdlib_and_tls_safety_invariants`、`test_oauth_module_stdlib_and_tls_safety_invariants`），校验零 `subprocess`、零 `urllib.request`、零 `CERT_NONE` 与零 `check_hostname = False`，并扩展 wheel 发布冒烟校验（`--version`、`python -m taintseal --version`、`auth --help`、`hook --help`）。

#### 安全与加固
- 关闭两轮独立发布安全审计（V1.4c Hook 审计与全量 `v0.1.2..HEAD` 审计）中的全部 Critical / Important 项，以及 V1.4b 遗留 minor #10–#16（回归测试见 `tests/test_audit_v0_2_0_fixes.py`）：
  - `resolve_native_tool_alias` 改为严格精确键匹配（禁止通配符绕过）；加固 MCP 去重校验，拒绝危险 `env`（`PATH`、`HOME`、`PYTHON*`、`VIRTUAL_ENV`、`LD_*`、`DYLD_*` 与除 `TAINTSEAL_HDR_*` 外的 `TAINTSEAL_*`）、`--db`/`--log`/`--session` 覆盖以及不匹配的 `expected_policy`/`expected_profile`。
  - 对非 dict `tool_input`、悬空符号链接、显式 `null` `mcpServers`、重复布尔参数/环境变量、Hook 缺失或目录型 `--policy`（退出码 `2`、空 stdout）以及 `MCPMessageInterceptor` 响应/ID/Schema 锁伪造（`msg_id is None` 返回 `-32600`）全部 Fail-Closed。
  - `wrap`/`unwrap` 采用 `_write_json_atomic` 原子写入与预校验；Hook 命令标识改为 `shlex.split` 严格匹配（拒绝子串匹配）；`uninstall_codex_hooks` 保留共存用户 Hook；`.bak` 备份前校验 JSON 合法性；对 `state.db`、`audit.jsonl`、`.oauth_tokens.json.lock` 执行 `O_NOFOLLOW` + `S_ISREG` + `fchmod 0600`（仅对新建或硬编码 `~/.taintseal` 执行 `chmod 0700`）。
  - 加固 `oauth.py` 校验（原始 `resource_metadata` userinfo 与重复参数拒收、阻断 `169.254.169.254`/`fe80::/10`/`fd00:ec2::254` 等链路本地/元数据地址、严格 `_validate_record_fields`、`_sanitize_error_code`、回调重复参数拒收、`done_event.is_set()` 保护及 Rich/CTL 清洗）。
  - 补齐 Claude Code `PostToolUse` `tool_response`/`tool_output` 与 MCP 内嵌 `resource` 文本/有界 Base64 `blob` 的 `R3-VALUE` 提取；`classifiers.py` 优先访问直接字符串并在 `_MAX_ARG_LEAVES` 截断时置 `saw_malformed=True`；`parsers.py` 新增 MySQL `#` 行注释双遍扫描。
  - `mcp_config.py`/`python_ast.py` 强制 `is_relative_to`、`S_ISREG` 与 `1 MiB` 上限并跳过越界符号链接空 Profile；`remote_proxy.py` 拒绝 `?`/`#` 前反斜杠并增加 `asyncio.Semaphore(64)` 与切片式 SSE 消费；`cmd_approve`/`cmd_session_reset` 预校验 `audit.jsonl`；`action/pr_comment.py` 与 `scanner/graph.py` 转义 Markdown/代码段/Mermaid 注入。

### [0.1.2] - 2026-12-29

#### 新增
- 新增 `taintseal --version` / `-V` 参数、`python -m taintseal` 入口（`src/taintseal/__main__.py`）以及 PEP 561 类型标记 `src/taintseal/py.typed`。
- 在 `tests/test_github_action.py` 固化永久自动化门禁（AST 校验运行时 import 与 `pyproject.toml` 声明严格一致、CLI/`__main__`/`py.typed` 契约、Preset/占位语/令牌前缀单一事实源、`docs/STATUS.md` 引用提交有效），并在 `.github/workflows/ci.yml` 新增端到端运行 `uses: ./action` 的 `action-smoke` 任务。

#### 变更
- 将新生成的 HITL 审批令牌前缀由 `tg_` 统一改为 `ts_`（`src/taintseal/state.py`、`src/taintseal/cli.py`）；迁移库中已有的历史 `tg_*` 令牌仍保持兼容。
- 将 `AGENTS.md` 精简为一屏工程宪法，确立“自动化门禁优先于文档规则”的治理原则。
- 开启 GitHub Private Vulnerability Reporting 与 Dependabot 安全告警/自动修复，与 `SECURITY.md` 承诺对齐。

#### 修复
- 将 `src/taintseal/models.py` 中未显式声明的 `typing_extensions.Annotated` 替换为 Python 3.11+ 标准库 `typing.Annotated`。
- 修复 `taintseal unwrap` 无参数静默成功的问题（改为退出码 `1` 并报错），修复 `taintseal approve --policy <缺失文件>` 未 Fail-Closed 的问题（退出码 `1`，不改状态、不消耗令牌、不写 `audit.jsonl`）。
- 修正 `CHANGELOG.md`（`0.1.0`）的内置 Preset 列表与 `get_builtin_presets()` 一致，移除 `README.md` 发版前占位语，清理 `docs/STATUS.md` 中悬空的发版前私有仓 commit SHA，并在 `test_hot_path_latency_with_256_fingerprints` 计时段隔离循环 GC（保持 `<5ms` 本地 p99 严苛门禁）。

### [0.1.1] - 2026-12-28

#### 变更
- 将包元数据（Homepage / Repository / Issues / Changelog）URL 与 GitHub Action 示例统一更新至 `https://github.com/xoneman/taintseal`。
- 将 GitHub Actions 工作流（`.github/workflows/ci.yml`、`.github/workflows/release.yml`）与复合 Action（`action/action.yml`）升级至原生支持 Node 24 的主版本（`actions/checkout@v7`、`actions/setup-python@v7`、`actions/upload-artifact@v7`、`actions/download-artifact@v8`、`softprops/action-gh-release@v3`、`github/codeql-action/upload-sarif@v4`），消除全部 Node 20 弃用提示。

### [0.1.0] - 2026-12-28

**TaintSeal**（面向 AI Agent 与 MCP 工具链的确定性信息流控制安全工具）首个公开发行版。

#### 新增
- **双层确定性 IFC 运行时引擎（`R1`–`R4` + `R3-VALUE`）**：
  - 单调 `Confidentiality × Integrity` 污点格、参数条件化分类器与内置 MCP 工具 Preset（`filesystem`、`filesystem_write`、`bash`、`git`、`sql`、`fetch`、`web_search`、`github`、`slack`、`gmail`、`memory`）。
  - 每会话 128-bit 随机盐与零明文 `session_value_fingerprints` 表（64-bit keyed `BLAKE2s` 摘要，SQLite WAL、`0600` 权限），支持 `raw`、`b64`、`hex`、`url`、`rev`、12-char `chunk` 与链式 URL→Base64 解码匹配。
  - 硬拒绝 `R3-VALUE` 规则优先级高于 `prof.rules` 覆写、`allowed_destinations`、`scoped_allowlist` 与普通 `R1` 一次性 HITL 审批令牌。
  - 纯 stdlib POSIX Shell/LOLBin 分析器与单遍 SQL 词法状态机（`src/taintseal/parsers.py`），以及受限作用域递归参数提取（`max_depth=16`、`max_leaves=1000`）。
  - SHA-256 哈希链 `audit.jsonl`，支持篡改校验与零明文密钥落盘（自动剥离 URI userinfo/query/fragment）。
- **纯 stdlib 多语言静态扫描器（`TS001`–`TS003`）与双层锁文件**：
  - Python AST 两遍扫描器（`src/taintseal/scanner/python_ast.py`）：2 跳防环跨模块 Helper 调用图传播、`_common_dir_depth` 后缀消歧、跨模块 HTTP 鉴权 `os.environ` 降噪与多框架工具发现。
  - TypeScript/JavaScript 4 遍纯 stdlib 扫描器（`src/taintseal/scanner/ts_js_scanner.py`，零 `subprocess`/Node 执行、`512 KiB` 上限、`MAX_BRACE_DEPTH=128`）：覆盖 `@modelcontextprotocol/sdk` 高/底层分发、Vercel AI SDK、LangChain.js、Mastra 与 OpenAI Agents JS，支持 Monorepo 隔离与严格 fail-closed HTTP 鉴权载荷抑制。
  - 支持远程 HTTP/SSE MCP 发现（`TS003`）、`.claude/settings.json` 权限解析、嵌套 MCP 配置发现、`python_tool`/`ts_tool` 规范静态指纹、SARIF 2.1.0 与 Mermaid 能力图输出。
- **运行时集成、CLI 与纯静态 CI**：
  - 透明异步 MCP `stdio` 代理（`tools/list` Schema 锁定 + `prompts/get` 规范哈希校验）、共享污点状态的 Claude Code 原生 Hook（`SessionStart`/`PreToolUse`/`PostToolUse`），以及进程内 Python SDK（`TaintSession`、`@guard_tool`、`wrap_tool_callable`）。
  - CLI（`taintseal scan/init/wrap/unwrap/proxy/hook/approve/session/audit`）、纯静态 GitHub Action（`action/action.yml`，绝不调用 `--introspect`，支持 PR 爆炸半径 Diff 评论）与发布工作流（`.github/workflows/release.yml`）。
  - 60 秒离线同屏对比 Demo（`examples/cross_server_trifecta_demo/`），直观展示 **未使用 vs 使用 TaintSeal**。
- **测试、基准验证与开源合规**：
  - **267** 项 pytest 测试（含 **79** 条对抗绕过基准、**41** 条 TS/JS 扫描器、**8** 条 Python 跨模块测试，本地热路径 `<5ms` p99），并通过真实开源 Python 与 TS/JS MCP 仓库基准验证（`modelcontextprotocol/servers`、`tavily-mcp`、`mcp-server-browserbase`、`mcp-server-cloudflare`）。
  - 完整 Apache-2.0 `LICENSE`、中英双语 `README.md`、`SECURITY.md`、`CONTRIBUTING.md` 与 `CHANGELOG.md`。
