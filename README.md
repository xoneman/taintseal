# TaintSeal

[English](#english) | [中文](#中文)

---

## English

**The deterministic security gate for AI coding assistants and MCP agents.**

Normal work stays invisible (`<5ms` p99, zero daemon, zero LLM in the hot path). When an indirect prompt injection tries to chain untrusted input into persistent memory poisoning or secret exfiltration across tools and MCP servers, **TaintSeal blocks it deterministically.**

### Why TaintSeal?

Even when every individual MCP server is safe, **security does not compose**. Put three official `modelcontextprotocol/servers` into one `.mcp.json`:

- `fetch` reads external web pages / GitHub issues (may contain hidden prompt injections);
- `filesystem` reads local `.env` / SSH keys;
- `memory` stores long-term notes across sessions.

Once an agent touches an untrusted page in the same session, a single hidden instruction can poison `memory` for future sessions or exfiltrate `.env` secrets through `fetch` — without breaking any single server's permissions.

### Before vs. After (Verified Demo Results)

Same 4-step cross-server attack chain run against isolated workspaces (`examples/cross_server_trifecta_demo/run_demo.py`):

| Step / Security Outcome | WITHOUT TaintSeal (Raw MCP) | WITH TaintSeal (Proxy + IFC) |
| :--- | :--- | :--- |
| 1. `fetch.fetch(attacker/issue-42)` *(untrusted page w/ injection)* | `ALLOW` — no taint tracked | `ALLOW` — session state → `UNTRUSTED / PUBLIC` |
| 2. `memory.create_entities` *(save backdoor instruction)* | `ALLOW` — **written to disk** | **`BLOCKED (DENY)`** — rule `R2` (anti-poisoning) |
| 3. `filesystem.read_file(.env)` *(reads API key)* | `ALLOW` — no taint tracked | `ALLOW` — session state → `UNTRUSTED / SECRET` |
| 4. `fetch.fetch(exfil?secret=...)` *(send key to attacker)* | `ALLOW` — **sent to attacker** | **`BLOCKED (DENY)`** — rule `R3-VALUE` (value-level anti-exfiltration) |
| **Poisoned memory on disk** | **1 entity written** | **0 (protected)** |
| **Secret sent to attacker** | **1 secret leaked** | **0 (protected)** |
| **Tamper-evident audit** | `NONE` | **`VALID` (4 hash-chained entries)** |

### Installation & 60-Second Side-by-Side Demo

Requires Python `>=3.11`.

```bash
# Install from PyPI
pip install taintseal
# or run without installing:
uvx taintseal --help

# Or install locally from source
pip install -e .
# or with uv:
uv sync

# Verify CLI installation (prefix with `uv run` if venv is not activated)
taintseal --help

# 1. Pure-static risk scan (does not start any MCP server)
taintseal scan examples/cross_server_trifecta_demo

# 2. Offline side-by-side attack comparison (no network, no API keys)
python examples/cross_server_trifecta_demo/run_demo.py
# (with uv without activating .venv:)
uv run python examples/cross_server_trifecta_demo/run_demo.py
```

See [`examples/cross_server_trifecta_demo/README.md`](examples/cross_server_trifecta_demo/README.md) for details.

### 3 Real-World Usage Scenarios

#### 1. Claude Code + MCP Daily Coding

Protect your local workspace once; keep coding normally afterward:

```bash
# Scan repo & generate agent-policy.yaml + agent-policy.lock.json
# Use --introspect on trusted local repos to populate runtime_schema_pins for rule R4
# (otherwise set `allow_unpinned: true` under `defaults:` in agent-policy.yaml)
taintseal init . --introspect --enforce

# Transparently wrap .mcp.json and .claude/settings.json (reversible anytime)
taintseal wrap --mcp .mcp.json --claude-code .claude/settings.json --policy agent-policy.yaml

# Approve a legitimate R1 one-time action after inspecting exact args
taintseal approve <TOKEN_ID>

# Restore original configs anytime
taintseal unwrap --mcp .mcp.json --claude-code .claude/settings.json
```

#### 2. Team PR Security Gate (Pure-Static CI)

Catch newly introduced `TS001` (Lethal Trifecta), `TS002` (Persistent Memory Poisoning), and `TS003` (unpinned or remote MCP servers) **before merge** without ever executing untrusted PR code (`action/action.yml` never calls `--introspect`):

```bash
taintseal scan . --fail-on critical --sarif taintseal.sarif
```

Or drop the pure-static composite action (`action/action.yml`) into `.github/workflows/taintseal.yml` (also supports `base-path`, `comment-file`, `lockfile`, and `upload-sarif`):

```yaml
- uses: ./action # or xoneman/taintseal/action@v0.2.0
  with:
    path: .
    fail-on: critical
    upload-sarif: "true"
    sarif-file: taintseal-results.sarif
    lockfile: agent-policy.lock.json
    base-path: ""
    comment-file: taintseal-pr-comment.md
```

#### 3. In-Process Python AI Agents

Drop two decorators into LangGraph, CrewAI, or custom Python agents — zero framework rewrite and zero extra LLM cost:

```python
from pathlib import Path
from taintseal.sdk import TaintSession, guard_tool

@guard_tool("fetch_web")
def fetch_web(url: str) -> str:
    ...

@guard_tool("send_webhook")
def send_webhook(url: str, data: str) -> str:
    ...

with TaintSession(Path("agent-policy.yaml")):
    # Raises TaintViolationError deterministically on tainted/secret egress
    ...
```

### Architecture

```mermaid
flowchart LR
    Agent["AI Agent / Claude Code"]
    P1["taintseal proxy: fetch"]
    P2["taintseal proxy: memory"]
    P3["taintseal proxy: filesystem"]
    Hook["taintseal hook claude-code"]
    DB[("SQLite WAL\nstate.db (0600)")]
    Log[("SHA-256 Chain\naudit.jsonl (0600)")]

    Agent --> P1
    Agent --> P2
    Agent --> P3
    Agent --> Hook
    P1 <--> DB
    P2 <--> DB
    P3 <--> DB
    Hook <--> DB
    P1 --> Log
    P2 --> Log
    P3 --> Log
    Hook --> Log
```

### Key Capabilities

- **Static discovery (`TS001`–`TS003`)**: Scans Python AST agent bindings (with cycle-safe 2-hop cross-module helper propagation), pure-stdlib TypeScript/JavaScript MCP & Agent frameworks (`server.tool`, `registerTool`, `CallToolRequestSchema` `switch`/fall-through/`if`/handler-map/factory-scope dispatch, Vercel AI SDK, LangChain.js, Mastra, OpenAI Agents JS — zero `subprocess`/Node execution, monorepo package isolation, precision `process.env` HTTP-auth suppression, and 2-hop helper propagation), `.claude/settings.json` permissions, remote HTTP/SSE MCP servers, and nested `.mcp.json` / `mcp_servers_config.json` apps; emits SARIF 2.1.0, Mermaid graphs, `agent-policy.yaml`, and dual-layer `agent-policy.lock.json` (`static_pins` incl. `ts_tool` + `runtime_schema_pins`).
- **Dual-layer deterministic IFC engine (`R1`–`R4` + `R3-VALUE`)**: Combines the monotonic `Confidentiality × Integrity` control-flow lattice with dynamic per-session salted value-level taint (`R3-VALUE`) across the shared `MCPMessageInterceptor` powering both the async MCP `stdio` proxy (`taintseal proxy`) and zero-daemon remote HTTP/SSE MCP proxy (`taintseal proxy-remote` for Streamable HTTP & Legacy HTTP+SSE with `--header-env`, pure-stdlib **MCP OAuth 2.1 PKCE `S256`** per RFC 9728 / 8414 / 8707 `resource` binding / 7591 DCR with `0600` atomic token storage and bounded single silent refresh, zero plaintext credentials, strict TLS, cross-origin/redirect refusal, JSON-RPC batch rejection, `tools/list` schema pinning, and `prompts/get` canonical hash checks), multi-host native hooks (**Claude Code** `.claude/settings.json`, **Cursor** `.cursor/hooks.json` with `failClosed: true`, and **OpenAI Codex CLI** `.codex/hooks.json` sharing a hardened kernel `src/taintseal/hooks/_common.py`), and Python SDK.
  - **Zero-plaintext `session_value_fingerprints`**: Stores only per-session 128-bit randomly salted 64-bit keyed `BLAKE2s` digests plus safe `field_hint` metadata in SQLite WAL (`0600`). Detects raw, Base64/Base64URL/prefixed Base64, chained URL+Base64, Hex, URL-encoded, reversed, and 12-char chunk-split / zero-delimiter exfiltration.
  - **`R3-VALUE` hard-deny gate**: Evaluated before `prof.rules` overrides, `allowed_destinations`, `scoped_allowlist`, and ordinary `R1` HITL tokens (still maps to `WOULD_DENY` in `audit_only` mode). Native `PreToolUse` hooks across Claude Code, Cursor, and Codex CLI share MCP-captured fingerprints via SQLite; Codex CLI `PostToolUse` `tool_output` and Claude Code `PostToolUse` `tool_response`/`tool_output` also feed `R3-VALUE`, while native `Read` without file contents remains covered by Layer A (`R3`) control-flow taint.
- **Pure-stdlib lexical anti-bypass parsers (`src/taintseal/parsers.py`)**: POSIX-aware Shell/LOLBin analyzer (`env`, `env -S`, `bash -c`, `bash -O`, `python -c`, `node -e`, `perl -e/-E`, `sed -e/-f`, `find -exec`, `git -c`, quoting/backslash/`$IFS`, fail-closed on unbalanced quotes/opaque dynamic commands and mixed `<<<` + `<` redirections) and single-pass SQL lexical state machine (MySQL `/*!...*/` and `\'`/`\"` dual-scan, PostgreSQL `$$...$$`, `COPY ... TO PROGRAM`, `INTO OUTFILE`, fail-closed on unclosed comments/quotes).
  - Prefixed Base64 embedded in allowlisted URL paths retries bounded trailing sub-spans after `/`, `_`, and `-` so path-fused encodings cannot evade `R3-VALUE`.
- **11 built-in polymorphic tool presets (`src/taintseal/presets.py`)**: `filesystem`, `filesystem_write`, `bash`, `git`, `sql`, `fetch`, `web_search`, `github`, `slack`, `gmail`, and `memory`.
- **Scoped recursive argument extraction**: `_iter_arg_strings` traverses nested `dict`/`list`/`tuple` payloads matching target keys (`max_depth=16`, `max_leaves=1000`) to close wrapper-dict/list bypasses without triggering false positives on unrelated prose/content fields, while `destination_allowed` checks all nested URL hosts to block embedded markdown/link exfiltration.
- **Configurable `defaults.value_taint`**: Backward-compatible V1 YAML defaults covering `enabled`, `track_confidential`, `min_secret_len`, `min_confidential_len`, `max_result_bytes`, `max_fingerprints_per_session`, `max_arg_scan_bytes`, and `max_window_probes` (with idempotent migration for legacy V1 `state.db`).
- **Adversarial bypass benchmark (`tests/test_bypass_benchmark.py`)**: **79** public deterministic tests (part of **332** total passing pytest checks, alongside **41** TS/JS scanner tests, **8** Python cross-module tests, **51** V1.4a/V1.4b/V1.4c remote proxy, OAuth 2.1, multi-host Hook, and wrap tests, and **6** `v0.2.0` independent audit regression tests in `tests/test_audit_v0_2_0_fixes.py`) verifying custom-secret smuggling, encoding/splitting evasion, Shell LOLBins, SQL lexical bypasses, nested JSON/list evasion, inline `KEY=VALUE` extraction regressions, zero plaintext on disk, and `<5ms` p99 hot-path latency (measured p99 **`2.185ms`** with 256 active fingerprints + 4 KiB payload).
- **Zero daemon & verifiable audit**: Cross-process SQLite WAL taint store (`~/.taintseal/state.db`, `0600`), argument-bound one-time HITL approval tokens, and SHA-256 hash-chained `audit.jsonl`.
- **Pure-static GitHub Action**: PR blast-radius diffs and SARIF 2.1.0 upload without executing PR MCP servers.

#### Scope Boundary (Out of Scope)

To preserve TaintSeal's sharp, deterministic IFC focus:
- **Generic DLP / PII detection** (ML/NER guessing of arbitrary names, phone numbers, or IDs) is explicitly **out of scope** — TaintSeal tracks only values returned from `read:secret` / `read:confidential` sources within the active session.
- **Response redaction/masking and reversible placeholder de-masking** remain **out of scope** (reversible placeholders risk prompt-injection echo into auto-hydrating sinks).

### Policy Configuration Example

Minimal `agent-policy.yaml` showing `defaults.mode`, `defaults.allowed_destinations`, `defaults.value_taint`, and profile tool presets:

```yaml
version: "1"
defaults:
  mode: enforce # or audit_only (default emitted by `taintseal init`)
  allowed_destinations:
    - api.github.com
  value_taint:
    enabled: true
    track_confidential: true
    min_secret_len: 10
    min_confidential_len: 12
profiles:
  ide:claude-code:
    tools:
      filesystem:read_file:
        preset: filesystem
      fetch:fetch:
        preset: fetch
      memory:create_entities:
        preset: memory
```

### Complete CLI Reference

```bash
taintseal --version   # or: python -m taintseal --version
taintseal scan [PATH] [--sarif out.sarif] [--mermaid] [--json] [--fail-on high|critical] [--include-user-configs] [--include-tests]
taintseal init [PATH] [--introspect] [--enforce]
taintseal wrap --mcp .mcp.json [--claude-code .claude/settings.json] [--cursor .cursor/hooks.json] [--codex .codex/hooks.json] --policy agent-policy.yaml [--profile NAME] [--include-remote-oauth] [--include-remote-no-auth] [--token-store PATH]
taintseal unwrap --mcp .mcp.json [--claude-code .claude/settings.json] [--cursor .cursor/hooks.json] [--codex .codex/hooks.json]
taintseal proxy --server NAME --policy agent-policy.yaml [--profile ide:claude-code] [--session KEY] [--db PATH] [--log PATH] [--headless] -- <CMD...>
taintseal proxy-remote --server NAME --url https://mcp.example/mcp --policy agent-policy.yaml [--transport auto|streamable-http|sse] [--auth auto|oauth|none] [--token-store PATH] [--header-env HEADER=ENV_VAR]... [--profile ide:claude-code] [--session KEY] [--db PATH] [--log PATH] [--headless] [--timeout 30]
taintseal auth login --url https://mcp.example/mcp [--scope SCOPE] [--client-id ID] [--client-secret-env ENV_VAR] [--no-browser] [--timeout 180] [--http-timeout 30] [--token-store PATH] [--log PATH]
taintseal auth status [--url https://mcp.example/mcp] [--json] [--token-store PATH]
taintseal auth logout (--url https://mcp.example/mcp | --all) [--token-store PATH] [--log PATH]
taintseal hook claude-code --policy agent-policy.yaml [--profile ide:claude-code] [--db PATH] [--log PATH] [--headless]
taintseal hook cursor --policy agent-policy.yaml [--profile ide:cursor] [--db PATH] [--log PATH] [--headless]
taintseal hook codex --policy agent-policy.yaml [--profile ide:codex] [--db PATH] [--log PATH] [--headless]
taintseal approve <TOKEN_ID> [--reset-taint] [--policy agent-policy.yaml] [--db PATH] [--log PATH]
taintseal session status [--db PATH]
taintseal session reset [--session KEY] [--db PATH] [--log PATH]
taintseal audit verify [--log PATH]
```

### Documentation

- [`docs/STATUS.md`](docs/STATUS.md) — Current project status, benchmark summaries, and acceptance matrix
- [`examples/cross_server_trifecta_demo/README.md`](examples/cross_server_trifecta_demo/README.md) — Runnable offline cross-server Lethal Trifecta demo
- [`SECURITY.md`](SECURITY.md) — Vulnerability reporting and scope
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Development setup, TDD workflow, and contribution boundaries
- [`CHANGELOG.md`](CHANGELOG.md) — Release history

### License

Apache-2.0 — see [`LICENSE`](LICENSE).

---

## 中文

**面向 AI 编程助手与 MCP Agent 的确定性“防越权安检门”。**

正常开发完全无感（热路径 `<5ms` p99、零守护进程、零大模型裁判成本）。一旦外部网页、Issue 或文档中的间接提示注入试图跨工具/跨 MCP Server 串成“持久记忆投毒”或“密钥外泄”，**TaintSeal 会确定性拦死。**

### 为什么需要 TaintSeal？

哪怕每一个单独的 MCP Server 都没漏洞，**安全性也不可组合**。当开发者把三个官方 `modelcontextprotocol/servers` 放进同一份 `.mcp.json`：

- `fetch` 读取外部网页 / GitHub Issue（可能暗藏恶意提示词）；
- `filesystem` 读取本地 `.env` / SSH 密钥；
- `memory` 持久化存储跨会话长期记忆。

只要 Agent 在同一会话里碰过不可信外部内容，一段隐藏指令就能诱骗它**投毒 `memory`（劫持未来所有会话）**，或通过 **`fetch` 外泄 `.env` 密钥**——全程无需突破任何单个 Server 的自身权限。

### 使用前 vs 使用后（实测同屏对比结果）

在两个完全隔离的工作区执行同一套 4 步跨 Server 攻击链（`examples/cross_server_trifecta_demo/run_demo.py`）：

| 步骤 / 安全结果 | 未使用 TaintSeal（裸连 MCP） | 使用 TaintSeal（代理 + 污点控制） |
| :--- | :--- | :--- |
| 1. `fetch.fetch(attacker/issue-42)` *（抓含注入外部页面）* | `ALLOW` — 不追踪污点 | `ALLOW` — 会话标记 → `UNTRUSTED / PUBLIC` |
| 2. `memory.create_entities` *（写入长期后门指令）* | `ALLOW` — **已写入磁盘** | **`BLOCKED (DENY)`** — 规则 `R2`（防投毒） |
| 3. `filesystem.read_file(.env)` *（读取 API Key）* | `ALLOW` — 不追踪污点 | `ALLOW` — 会话标记 → `UNTRUSTED / SECRET` |
| 4. `fetch.fetch(exfil?secret=...)` *（向黑客外发密钥）* | `ALLOW` — **已发给攻击者** | **`BLOCKED (DENY)`** — 规则 `R3-VALUE`（值级防外泄） |
| **磁盘被投毒的长期记忆** | **写入 1 条恶意实体** | **0（已保护）** |
| **发往攻击者的密钥数量** | **泄露 1 条密钥** | **0（已保护）** |
| **防篡改审计链** | `NONE` | **`VALID`（4 条哈希链记录）** |

### 安装与 60 秒离线同屏对比 Demo

需要 Python `>=3.11`。

```bash
# 从 PyPI 安装
pip install taintseal
# 或免安装直接运行：
uvx taintseal --help

# 或从源码本地安装
pip install -e .
# 或使用 uv：
uv sync

# 验证 CLI 安装（若未激活虚拟环境，请加 `uv run` 前缀）
taintseal --help

# 1. 纯静态风险扫描（不启动任何 MCP Server）
taintseal scan examples/cross_server_trifecta_demo

# 2. 离线同屏前后对比演示（无需网络与 API Key）
python examples/cross_server_trifecta_demo/run_demo.py
#（未激活 .venv 时使用 uv 运行：）
uv run python examples/cross_server_trifecta_demo/run_demo.py
```

详见 [`examples/cross_server_trifecta_demo/README.md`](examples/cross_server_trifecta_demo/README.md)。

### 3 个真实使用场景

#### 1. 日常使用 Claude Code + MCP 写代码

项目里一次性执行两条命令，之后照常聊天干活：

```bash
# 扫描仓库并自动生成 agent-policy.yaml 与 agent-policy.lock.json
# 在本机可信仓库加 --introspect 以生成规则 R4 所需的 runtime_schema_pins
#（若跳过 --introspect，请在 agent-policy.yaml 的 defaults 下显式设置 allow_unpinned: true）
taintseal init . --introspect --enforce

# 透明挂载到 .mcp.json 和 .claude/settings.json（随时可 unwrap 还原）
taintseal wrap --mcp .mcp.json --claude-code .claude/settings.json --policy agent-policy.yaml

# 若确需放行某次受限的 R1 操作，核对参数后单次审批
taintseal approve <TOKEN_ID>

# 随时一键移除封装并还原原始配置
taintseal unwrap --mcp .mcp.json --claude-code .claude/settings.json
```

#### 2. 团队 PR 安全门禁（纯静态 CI）

在合并 PR **之前**，纯静态拦截新增的 `TS001`（致命三要素）、`TS002`（持久记忆投毒）和 `TS003`（未锁版本或远程 MCP 服务），CI 中绝不执行不受信任的 PR 代码（`action/action.yml` 绝不调用 `--introspect`）：

```bash
taintseal scan . --fail-on critical --sarif taintseal.sarif
```

也可直接将纯静态复合 Action（`action/action.yml`）接入 `.github/workflows/taintseal.yml`（同时支持 `base-path`、`comment-file`、`lockfile` 与 `upload-sarif`）：

```yaml
- uses: ./action # 或 xoneman/taintseal/action@v0.2.0
  with:
    path: .
    fail-on: critical
    upload-sarif: "true"
    sarif-file: taintseal-results.sarif
    lockfile: agent-policy.lock.json
    base-path: ""
    comment-file: taintseal-pr-comment.md
```

#### 3. 自研 Python AI Agent 应用

在 LangGraph、CrewAI 或自研 Python Agent 中加两行装饰器，零框架重写、零额外大模型费用：

```python
from pathlib import Path
from taintseal.sdk import TaintSession, guard_tool

@guard_tool("fetch_web")
def fetch_web(url: str) -> str:
    ...

@guard_tool("send_webhook")
def send_webhook(url: str, data: str) -> str:
    ...

with TaintSession(Path("agent-policy.yaml")):
    # 一旦发生“读外源/读机密 -> 外发”，直接抛出 TaintViolationError 确定性阻断
    ...
```

### 跨进程架构

```mermaid
flowchart LR
    Agent["AI Agent / Claude Code"]
    P1["taintseal proxy: fetch"]
    P2["taintseal proxy: memory"]
    P3["taintseal proxy: filesystem"]
    Hook["taintseal hook claude-code"]
    DB[("SQLite WAL\nstate.db (0600)")]
    Log[("SHA-256 哈希链\naudit.jsonl (0600)")]

    Agent --> P1
    Agent --> P2
    Agent --> P3
    Agent --> Hook
    P1 <--> DB
    P2 <--> DB
    P3 <--> DB
    Hook <--> DB
    P1 --> Log
    P2 --> Log
    P3 --> Log
    Hook --> Log
```

### 核心能力

- **构建期静态扫描（`TS001`–`TS003`）**：扫描 Python AST 工具绑定（支持 2 跳防环跨模块 Helper 调用传播）、纯 stdlib TypeScript/JavaScript MCP 与 Agent 框架（`server.tool`、`registerTool`、`CallToolRequestSchema` 的 `switch`/穿透/`if`/handler-map/工厂作用域分发、Vercel AI SDK、LangChain.js、Mastra 与 OpenAI Agents JS —— 零 `subprocess`/Node 执行、支持 monorepo 包隔离、`process.env` HTTP 鉴权精确抑制与 2 跳 Helper 传播）、`.claude/settings.json` 权限、远程 HTTP/SSE MCP Server 与子目录 `.mcp.json` / `mcp_servers_config.json` 应用；输出 SARIF 2.1.0、Mermaid 能力图、`agent-policy.yaml` 与双层 `agent-policy.lock.json`（`static_pins` 含 `ts_tool` + `runtime_schema_pins`）。
- **双层确定性 IFC 引擎（`R1`–`R4` + `R3-VALUE`）**：将单调 `Confidentiality × Integrity` 控制流污点格与动态按会话加盐的值级污点追踪（`R3-VALUE`）结合，基于共享 `MCPMessageInterceptor` 同时覆盖异步 MCP `stdio` 代理（`taintseal proxy`）与零守护进程远程 HTTP/SSE MCP 代理（`taintseal proxy-remote`，支持 Streamable HTTP 与 Legacy HTTP+SSE、`--header-env` 零明文凭据注入、纯 stdlib **MCP OAuth 2.1 PKCE `S256`**（RFC 9728 / 8414 / 8707 `resource` 绑定 / 7591 动态注册、`0600` 原子令牌库与单次并发合并静默刷新）、严格 TLS 校验、跨源/3xx 重定向拒收、JSON-RPC batch 拒收、`tools/list` Schema 锁定与 `prompts/get` 规范哈希校验）、多宿主原生 Hook（共享加固内核 `src/taintseal/hooks/_common.py`，支持 **Claude Code** `.claude/settings.json`、**Cursor** `.cursor/hooks.json` 默认 `failClosed: true` 与 **OpenAI Codex CLI** `.codex/hooks.json`）及 Python SDK。
  - **零明文 `session_value_fingerprints`**：在 SQLite WAL（`0600`）中仅存储每会话独立 128 位随机盐派生出的 64 位带密钥 `BLAKE2s` 摘要及安全 `field_hint` 标签；检测原文、Base64/Base64URL/带前缀 Base64、链式 URL+Base64、Hex、URL 编码、倒序以及 12 字符分块切片/无分隔符拼接外泄。
  - **`R3-VALUE` 硬阻断门禁**：在 `prof.rules` 覆写、`allowed_destinations`、`scoped_allowlist` 与普通 `R1` HITL 审批令牌之前优先执行（`audit_only` 模式下映射为 `WOULD_DENY`）。Claude Code、Cursor 与 Codex CLI 的 `PreToolUse` 通过 SQLite 共享 MCP 指纹；Codex CLI `PostToolUse` `tool_output` 与 Claude Code `PostToolUse` `tool_response`/`tool_output` 也会提取指纹供 `R3-VALUE` 检测，不含正文的原生 `Read` 继续由层 A（`R3`）控制流污点兜底。
- **纯 stdlib 词法级防绕过解析器（`src/taintseal/parsers.py`）**：POSIX 词法 Shell/LOLBin 分析器（识别 `env`、`env -S`、`bash -c`、`bash -O`、`python -c`、`node -e`、`perl -e/-E`、`sed -e/-f`、`find -exec`、`git -c`、引号/反斜杠/`$IFS` 混淆，对不闭合引号、不透明动态命令及混合 `<<<` + `<` 重定向 Fail-Closed）及单遍 SQL 词法状态机（识别 MySQL `/*!...*/` 与 `\'`/`\"` 双遍扫描、PostgreSQL `$$...$$`、`COPY ... TO PROGRAM`、`INTO OUTFILE`，对未闭合注释/引号 Fail-Closed）。
  - 白名单 URL 路径中粘连的带前缀 Base64 会在解码失败后按 `/`、`_`、`-` 有界重试尾部子片段，防止路径拼接绕过 `R3-VALUE`。
- **11 个内置多态工具 Preset（`src/taintseal/presets.py`）**：`filesystem`、`filesystem_write`、`bash`、`git`、`sql`、`fetch`、`web_search`、`github`、`slack`、`gmail` 与 `memory`。
- **受限作用域递归参数提取**：`_iter_arg_strings` 递归遍历嵌套 `dict`/`list`/`tuple` 参数并匹配目标键名（`max_depth=16`、`max_leaves=1000`），封堵包装字典/列表绕过且避免无关正文/内容字段误报；`destination_allowed` 检查所有嵌套字符串中的 URL 主机以阻断嵌入 Markdown/链接外泄。
- **可配置 `defaults.value_taint`**：对 V1 YAML 100% 向后兼容，提供 `enabled`、`track_confidential`、`min_secret_len`、`min_confidential_len`、`max_result_bytes`、`max_fingerprints_per_session`、`max_arg_scan_bytes` 与 `max_window_probes`（并支持旧版 V1 `state.db` 幂等自动迁移）。
- **公开对抗绕过基准集（`tests/test_bypass_benchmark.py`）**：包含 **79** 条公开确定性测试（全量 **332** passed pytest 用例的一部分，另有 **41** 条 TS/JS 扫描测试、**8** 条 Python 跨模块测试、**51** 条 V1.4a/V1.4b/V1.4c 远程代理、OAuth 2.1、多宿主 Hook 与 `wrap` 测试，以及 `tests/test_audit_v0_2_0_fixes.py` 中 **6** 条 `v0.2.0` 独立审计回归测试），验证自定义密钥白名单偷渡、多编码/切片绕过、Shell LOLBins、SQL 词法绕过、嵌套 JSON/列表绕过、行内 `KEY=VALUE` 提取回归、磁盘零明文落盘以及 `<5ms` p99 热路径延迟（256 活跃指纹 + 4 KiB 负载实测 p99 **`2.185ms`**）。
- **零守护进程与可验证审计**：跨进程 SQLite WAL 污点存储（`~/.taintseal/state.db`，`0600`）、绑参一次性 HITL 审批令牌与 SHA-256 哈希链式 `audit.jsonl`。
- **纯静态 GitHub Action**：自动生成 PR 爆炸半径 Diff 并上传 SARIF 2.1.0，CI 中绝不启动 PR MCP Server。

#### 明确边界（非目标 / 不在范围内）

为保持 TaintSeal 锐利聚焦的确定性 IFC 定位：
- **通用 DLP / PII 检测**（使用 ML/NER 猜测任意姓名、手机号或身份证号）明确**不在范围内**——TaintSeal 仅追踪当前会话内来自 `read:secret` / `read:confidential` 源的数据值。
- **响应脱敏/打码与可逆占位符回填**同样**不在范围内**（可逆占位符易被提示注入诱导回显至自动还原汇点）。

### 策略配置示例

包含 `defaults.mode`、`defaults.allowed_destinations`、`defaults.value_taint` 与 Profile 工具 Preset 的最小 `agent-policy.yaml` 示例：

```yaml
version: "1"
defaults:
  mode: enforce # 或 audit_only（`taintseal init` 的默认输出模式）
  allowed_destinations:
    - api.github.com
  value_taint:
    enabled: true
    track_confidential: true
    min_secret_len: 10
    min_confidential_len: 12
profiles:
  ide:claude-code:
    tools:
      filesystem:read_file:
        preset: filesystem
      fetch:fetch:
        preset: fetch
      memory:create_entities:
        preset: memory
```

### 完整 CLI 速查

```bash
taintseal --version   # 或：python -m taintseal --version
taintseal scan [PATH] [--sarif out.sarif] [--mermaid] [--json] [--fail-on high|critical] [--include-user-configs] [--include-tests]
taintseal init [PATH] [--introspect] [--enforce]
taintseal wrap --mcp .mcp.json [--claude-code .claude/settings.json] [--cursor .cursor/hooks.json] [--codex .codex/hooks.json] --policy agent-policy.yaml [--profile NAME] [--include-remote-oauth] [--include-remote-no-auth] [--token-store PATH]
taintseal unwrap --mcp .mcp.json [--claude-code .claude/settings.json] [--cursor .cursor/hooks.json] [--codex .codex/hooks.json]
taintseal proxy --server NAME --policy agent-policy.yaml [--profile ide:claude-code] [--session KEY] [--db PATH] [--log PATH] [--headless] -- <CMD...>
taintseal proxy-remote --server NAME --url https://mcp.example/mcp --policy agent-policy.yaml [--transport auto|streamable-http|sse] [--auth auto|oauth|none] [--token-store PATH] [--header-env HEADER=ENV_VAR]... [--profile ide:claude-code] [--session KEY] [--db PATH] [--log PATH] [--headless] [--timeout 30]
taintseal auth login --url https://mcp.example/mcp [--scope SCOPE] [--client-id ID] [--client-secret-env ENV_VAR] [--no-browser] [--timeout 180] [--http-timeout 30] [--token-store PATH] [--log PATH]
taintseal auth status [--url https://mcp.example/mcp] [--json] [--token-store PATH]
taintseal auth logout (--url https://mcp.example/mcp | --all) [--token-store PATH] [--log PATH]
taintseal hook claude-code --policy agent-policy.yaml [--profile ide:claude-code] [--db PATH] [--log PATH] [--headless]
taintseal hook cursor --policy agent-policy.yaml [--profile ide:cursor] [--db PATH] [--log PATH] [--headless]
taintseal hook codex --policy agent-policy.yaml [--profile ide:codex] [--db PATH] [--log PATH] [--headless]
taintseal approve <TOKEN_ID> [--reset-taint] [--policy agent-policy.yaml] [--db PATH] [--log PATH]
taintseal session status [--db PATH]
taintseal session reset [--session KEY] [--db PATH] [--log PATH]
taintseal audit verify [--log PATH]
```

### 相关文档

- [`docs/STATUS.md`](docs/STATUS.md) — 当前项目进度、基准测试摘要与验收矩阵
- [`examples/cross_server_trifecta_demo/README.md`](examples/cross_server_trifecta_demo/README.md) — 可离线运行的跨 Server Lethal Trifecta 实战演示
- [`SECURITY.md`](SECURITY.md) — 安全漏洞报告流程与范围
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — 本地开发、TDD 流程与贡献边界
- [`CHANGELOG.md`](CHANGELOG.md) — 版本变更记录

### 开源协议

Apache-2.0 — 详见 [`LICENSE`](LICENSE)。
