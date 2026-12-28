# Contributing to TaintSeal

[English](#english) | [中文](#中文)

---

## English

Thanks for helping strengthen deterministic Information-Flow Control (IFC) for AI agents and MCP tooling.

### Scope & Hard Constraints

Before opening an issue or PR, please keep TaintSeal's sharp boundaries in mind:
- **Focused on deterministic IFC**: tool-layer capability analysis, taint tracking, deterministic policy enforcement, and tamper-evident audit.
- **Explicitly out of scope**: generic DLP/PII suites, ML/NER detectors, LLM chat/HTTP gateways, general IAM/PAM platforms, and reversible placeholder de-masking.
- **Zero daemon, zero LLM in the hot path** (`<5ms` p99 local evaluation latency).
- **Strict runtime dependency limit**: `pydantic`, `pyyaml`, `typer`, `rich`, and the Python stdlib only.
- **Pure-static CI**: `action/action.yml` and `.github/workflows/ci.yml` must never invoke `--introspect` or execute untrusted target code.

### Local Development Setup

Requires Python `>=3.11`.

```bash
uv sync
.venv/bin/python -m pytest -v
```

### Workflow

1. **Strict TDD (`RED -> GREEN -> REFACTOR`)**: add a failing test first, verify it fails for the expected reason, implement the minimal fix, and confirm the full pytest suite passes.
2. **Keep test isolation intact**: do not bypass the `tests/conftest.py` default-`~/.taintseal` tripwire.
3. **Adding a new MCP tool preset**:
   - Add the preset rule in `src/taintseal/presets.py` with minimal false-positive risk (prefer argument-conditional `when_args` over blanket tags);
   - Wire server-name recognition in `src/taintseal/scanner/mcp_config.py` if appropriate;
   - Add unit tests verifying both toxic-flow detection and benign non-FP calls.
4. **Adding an adversarial bypass case**:
   - Add the deterministic case to `tests/test_bypass_benchmark.py` (never submit exploitable unpatched bypasses in public issues — see `SECURITY.md`);
   - Verify zero plaintext secrets appear in `state.db`, `state.db-wal`, or `audit.jsonl`, and keep hot-path p99 `<5ms`.
5. **Language & Docs**:
   - Code, tests, CLI output, PR comments, and commit messages: **English**.
   - `README.md` and explanatory Markdown docs: **bilingual (English + Chinese)** with `[English](#english) | [中文](#中文)` at the top.

---

## 中文

感谢你参与共建面向 AI Agent 与 MCP 工具链的确定性信息流控制（IFC）安全工具。

### 产品边界与硬约束

提交 Issue 或 PR 前，请确认改动符合 TaintSeal 的精而细边界：
- **聚焦确定性 IFC**：工具层能力分析、污点追踪、确定性策略阻断与防篡改审计。
- **明确不做**：通用 DLP/PII 套件、ML/NER 检测器、LLM 对话/HTTP 网关、通用 IAM/PAM 平台，以及可逆占位符回填。
- **零守护进程、热路径零 LLM**（本地评估 p99 `<5ms`）。
- **运行时依赖红线**：严格限定为 `pydantic`、`pyyaml`、`typer`、`rich` 及 Python 标准库。
- **纯静态 CI**：`action/action.yml` 与 `.github/workflows/ci.yml` 绝不调用 `--introspect` 或执行不受信任的目标代码。

### 本地开发环境

需要 Python `>=3.11`。

```bash
uv sync
.venv/bin/python -m pytest -v
```

### 贡献流程

1. **严格 TDD（`RED -> GREEN -> REFACTOR`）**：先写失败测试并确认失败原因，再做最小实现，提交前确保全量 pytest 100% 通过。
2. **保持测试隔离**：不要绕过 `tests/conftest.py` 的默认 `~/.taintseal` tripwire。
3. **新增内置 MCP 工具 Preset**：
   - 在 `src/taintseal/presets.py` 添加最小误报规则（优先使用参数条件化 `when_args` 而非一刀切静态标签）；
   - 如需识别服务名，同步在 `src/taintseal/scanner/mcp_config.py` 注册；
   - 补齐攻击召回与良性零误报测试。
4. **新增对抗绕过用例**：
   - 补入 `tests/test_bypass_benchmark.py`（未修复的可利用漏洞请走 `SECURITY.md` 私密上报）；
   - 确保 `state.db`、`state.db-wal`、`audit.jsonl` 零明文落盘，且热路径 p99 `<5ms`。
5. **语言与文档规范**：
   - 代码、测试、CLI 输出、PR 评论与提交信息：**英文**。
   - `README.md` 与说明类 Markdown 文档：**中英双语**，顶部保留 `[English](#english) | [中文](#中文)` 快捷跳转。
