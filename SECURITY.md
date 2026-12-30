# Security Policy

[English](#english) | [中文](#中文)

---

## English

### Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.2.x` / `main` | Yes |
| `0.1.x` | Security fixes only |

### Reporting a Vulnerability

Please **do not** open a public GitHub issue for exploitable security vulnerabilities or bypasses.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (`Security` → `Report a vulnerability` on this repository). Include:
- Affected version/commit and runtime surface (CLI, MCP `stdio` / remote HTTP+SSE proxy, OAuth 2.1 PKCE token store, Claude Code / Cursor / Codex CLI hooks, Python SDK, or GitHub Action);
- Minimal reproduction steps or test input (e.g., crafted tool arguments, MCP response payload, shell/SQL string);
- Expected IFC decision vs. actual decision.

We aim to acknowledge reports within **48 hours** and coordinate a fix, regression test (in `tests/test_bypass_benchmark.py`), and disclosure timeline with the reporter.

### Scope

**In Scope:**
- Deterministic IFC policy bypasses (`R1`–`R4`, `R3-VALUE`, schema pin / rug-pull checks);
- Shell/SQL lexical parser evasions or recursive argument extraction bypasses;
- Plaintext secret persistence in `state.db`, `state.db-wal`, `audit.jsonl`, or `.oauth_tokens.json` (including URI userinfo/query/fragment leaks);
- Arbitrary code execution inside `action/action.yml` (CI must remain 100% pure static and never invoke `--introspect`);
- Privilege/taint reset bypasses in `approve`, `session reset`, `auth`, or Claude Code / Cursor / Codex CLI hook lifecycle handling;
- OAuth 2.1 PKCE (`S256`), RFC 8707 `resource` binding, same-origin metadata discovery, or anti-SSRF validation bypasses in `src/taintseal/oauth.py` and `src/taintseal/remote_proxy.py`.

**Out of Scope:**
- Generic DLP / PII detection (names, phone numbers, national IDs, ML/NER classification);
- Raw human-to-LLM chat prompt filtering outside tool-layer IFC;
- Response redaction/masking or reversible placeholder de-masking;
- Upstream vulnerabilities in third-party MCP servers or LLM model providers unless caused by TaintSeal integration.

---

## 中文

### 支持的版本

| 版本 | 是否维护 |
| :--- | :---: |
| `0.2.x` / `main` | 是 |
| `0.1.x` | 仅安全修复 |

### 漏洞报告方式

请**不要**为可利用的安全漏洞或绕过手法提交公开 GitHub Issue。

请通过本仓库的 **GitHub Security Advisories**（`Security` → `Report a vulnerability`）私密提交报告，并尽量附带：
- 受影响的版本/提交哈希与接入面（CLI、MCP `stdio` / 远程 HTTP+SSE 代理、OAuth 2.1 PKCE 令牌库、Claude Code / Cursor / Codex CLI Hook、Python SDK 或 GitHub Action）；
- 最小可复现步骤或输入载荷（如构造的工具参数、MCP 响应体、Shell/SQL 字符串）；
- 预期的 IFC 判定结果与实际结果。

我们的目标是在 **48 小时内**确认收到报告，并与报告者协同完成修复、补充回归测试（纳入 `tests/test_bypass_benchmark.py`）及披露时间安排。

### 范围界定

**在范围内：**
- 确定性 IFC 策略绕过（`R1`–`R4`、`R3-VALUE`、Schema 锁定 / Rug-Pull 校验）；
- Shell/SQL 词法解析器绕过或递归参数提取绕过；
- `state.db`、`state.db-wal`、`audit.jsonl` 或 `.oauth_tokens.json` 中的明文密钥落盘泄露（含 URI 的 userinfo/query/fragment 泄露）；
- `action/action.yml` 中的任意代码执行（CI 必须保持 100% 纯静态，绝不调用 `--introspect`）；
- `approve`、`session reset`、`auth` 或 Claude Code / Cursor / Codex CLI Hook 生命周期中的越权/污点重置绕过；
- `src/taintseal/oauth.py` 与 `src/taintseal/remote_proxy.py` 中的 OAuth 2.1 PKCE（`S256`）、RFC 8707 `resource` 绑定、同源元数据发现或反 SSRF 校验绕过。

**不在范围内：**
- 通用 DLP / PII 检测（姓名、手机号、身份证号、ML/NER 分类）；
- 脱离工具层 IFC 的纯人类对 LLM 对话 Prompt 过滤；
- 响应脱敏/打码或可逆占位符回填；
- 第三方 MCP Server 或大模型厂商自身的上游漏洞（非 TaintSeal 集成导致）。
