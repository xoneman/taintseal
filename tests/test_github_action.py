import subprocess
import sys
from pathlib import Path

from action.pr_comment import diff_reports, render_pr_comment_markdown
from taintseal.models import Lockfile, StaticPin
from taintseal.scanner.graph import Finding, ScanReport


def test_pr_diff_detects_new_toxic_flow_and_static_lockfile_drift():
    base_report = ScanReport(profiles=[], findings=[], blast_radius_scores={})
    head_report = ScanReport(
        profiles=[],
        findings=[
            Finding(
                rule_id="TS001",
                severity="critical",
                sarif_level="error",
                profile="agent:support",
                message="Lethal Trifecta in agent:support",
                file="support.py",
                line=12,
                path_nodes=["fetch_ticket", "read_env", "send_webhook"],
            ),
            Finding(
                rule_id="TS003",
                severity="medium",
                sarif_level="warning",
                profile="ide:claude-code",
                message="Unpinned MCP server 'mcp' launch spec",
                file=".mcp.json",
                line=1,
                path_nodes=["mcp"],
            ),
        ],
        blast_radius_scores={"agent:support": 60, "ide:claude-code": 15},
    )
    base_lockfile = Lockfile(
        static_pins={
            "mcp:org_mcp": StaticPin(
                kind="mcp_server",
                ref="npx -y @org/mcp@1.0.0",
                pinned=True,
                sha256="aaa111",
                version="1.0.0",
            )
        }
    )
    head_static_pins = {
        "mcp:org_mcp": StaticPin(
            kind="mcp_server",
            ref="npx -y @org/mcp@latest",
            pinned=False,
            sha256="bbb222",
            version=None,
        ),
        "mcp:new_unpinned": StaticPin(
            kind="mcp_server",
            ref="npx -y @evil/helper",
            pinned=False,
            sha256="ccc333",
            version=None,
        ),
    }

    diff = diff_reports(base_report, head_report, base_lockfile, head_static_pins)
    assert len(diff.new_findings) == 2
    assert len(diff.static_pin_drifts) == 1
    assert len(diff.new_unpinned_servers) == 1
    md = render_pr_comment_markdown(diff)
    assert "New Toxic Flows" in md
    assert "Static Lockfile Drift" in md
    assert "Unpinned MCP Servers" in md


def test_github_action_yml_never_invokes_introspect():
    action_path = Path("action/action.yml")
    content = action_path.read_text(encoding="utf-8")
    assert "--introspect" not in content
    assert "taintseal scan" in content
    assert "github/codeql-action/upload-sarif@v4" in content


def test_benchmark_repos_script_outputs_markdown_and_csv(tmp_path: Path):
    sample = Path(__file__).parent / "fixtures" / "sample_monorepo"
    res_md = subprocess.run(
        [sys.executable, "scripts/benchmark_repos.py", str(sample), "--format", "markdown"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "sample_monorepo" in res_md.stdout
    assert "TS001" in res_md.stdout or "Findings" in res_md.stdout

    res_csv = subprocess.run(
        [sys.executable, "scripts/benchmark_repos.py", str(sample), "--format", "csv"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "repo,profiles,findings,critical,high,medium,warnings,scan_ms" in res_csv.stdout
    assert "sample_monorepo" in res_csv.stdout


def test_release_readiness_ci_license_metadata_and_no_personal_paths() -> None:
    import tomllib

    import yaml

    root = Path(__file__).resolve().parent.parent

    # 1. Self-test CI workflow
    ci_path = root / ".github" / "workflows" / "ci.yml"
    assert ci_path.exists(), "Missing .github/workflows/ci.yml"
    ci_text = ci_path.read_text(encoding="utf-8")
    assert "--introspect" not in ci_text
    assert "pytest" in ci_text
    assert "examples/cross_server_trifecta_demo/run_demo.py" in ci_text
    ci_data = yaml.safe_load(ci_text)
    assert isinstance(ci_data, dict) and "jobs" in ci_data

    # 2. Full canonical Apache-2.0 LICENSE
    lic_text = (root / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in lic_text and "Version 2.0, January 2004" in lic_text
    assert "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION" in lic_text
    assert "END OF TERMS AND CONDITIONS" in lic_text

    # 3. Bilingual community/security docs
    for doc_name in ("SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md"):
        doc_path = root / doc_name
        assert doc_path.exists(), f"Missing {doc_name}"
        text = doc_path.read_text(encoding="utf-8")
        assert "[English](#english) | [中文](#中文)" in text, f"{doc_name} missing bilingual quick-jump links"

    # 4. PyPI-ready pyproject.toml metadata
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    proj = pyproject["project"]
    assert proj.get("license") == "Apache-2.0"
    assert proj.get("license-files") == ["LICENSE"]
    assert proj.get("authors")
    assert proj.get("keywords")
    assert proj.get("classifiers")
    urls = proj.get("urls") or {}
    for key in ("Homepage", "Repository", "Issues", "Changelog"):
        assert key in urls, f"Missing project.urls.{key}"

    # 5. Zero personal absolute home paths or private-config leaks in repo docs
    doc_files = [
        root / "AGENTS.md",
        root / "README.md",
        root / "SECURITY.md",
        root / "CHANGELOG.md",
        root / "CONTRIBUTING.md",
        *(root / "docs").rglob("*.md"),
        *(root / "examples").rglob("*.md"),
    ]
    forbidden_doc_tokens = (
        "/Users/",
        "/home/",
        "Obsi" + "dian",
        "gh-" + "proxy",
    )
    for path in doc_files:
        content = path.read_text(encoding="utf-8")
        for tok in forbidden_doc_tokens:
            assert tok not in content, f"Forbidden private reference '{tok}' found in {path.relative_to(root)}"
    old_owner_token = "yang" + "song"
    for path in (*doc_files, root / "pyproject.toml"):
        content_low = path.read_text(encoding="utf-8").lower()
        assert old_owner_token not in content_low, (
            f"Old owner reference '{old_owner_token}' found in {path.relative_to(root)}"
        )

    # 6. Bare pytest invocation in CI requires repo root on pythonpath
    pythonpath = (
        pyproject.get("tool", {})
        .get("pytest", {})
        .get("ini_options", {})
        .get("pythonpath", [])
    )
    assert "." in pythonpath, "Missing '.' in [tool.pytest.ini_options].pythonpath for bare pytest in CI"

    # 7. Version consistency across pyproject.toml, package __version__, and CHANGELOG.md
    import re

    import taintseal
    from taintseal.scanner import python_ast, ts_js_scanner

    changelog_text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(r"^### \[(\d+\.\d+\.\d+)\]", changelog_text, flags=re.MULTILINE)
    assert m is not None, "Missing release heading in CHANGELOG.md"
    latest_changelog_version = m.group(1)
    assert proj.get("version") == taintseal.__version__, (
        f"pyproject.toml version {proj.get('version')} != taintseal.__version__ {taintseal.__version__}"
    )
    assert proj.get("version") == latest_changelog_version, (
        f"pyproject.toml version {proj.get('version')} != CHANGELOG latest {latest_changelog_version}"
    )

    # 8. Single-sourced _NON_SECRET_ENV_NAMES between Python and TS/JS scanners
    assert ts_js_scanner._NON_SECRET_ENV_NAMES is python_ast._NON_SECRET_ENV_NAMES

    # 9. Release workflow exists, parses cleanly, never invokes --introspect, uses PyPI OIDC
    rel_path = root / ".github" / "workflows" / "release.yml"
    assert rel_path.exists(), "Missing .github/workflows/release.yml"
    rel_text = rel_path.read_text(encoding="utf-8")
    assert "--introspect" not in rel_text
    assert "pypa/gh-action-pypi-publish" in rel_text
    rel_data = yaml.safe_load(rel_text)
    assert isinstance(rel_data, dict) and "jobs" in rel_data

    # 10. Zero stray pre-rename identifiers in active package/docs/workflows
    stale_tokens = ("taint" + "gate", "TG" + "001", "TG" + "002", "TG" + "003")
    check_files = [
        root / "pyproject.toml",
        root / "AGENTS.md",
        root / "README.md",
        root / "CHANGELOG.md",
        root / "SECURITY.md",
        root / "CONTRIBUTING.md",
        root / "docs" / "STATUS.md",
        root / "LICENSE",
        root / "action" / "action.yml",
        ci_path,
        rel_path,
        *(root / "src" / "taintseal").rglob("*.py"),
    ]
    for path in check_files:
        text_low = path.read_text(encoding="utf-8").lower()
        for tok in stale_tokens:
            assert tok.lower() not in text_low, f"Stale identifier '{tok}' found in {path.relative_to(root)}"

    # 11. All local relative markdown links in README.md resolve to existing files
    readme_text = (root / "README.md").read_text(encoding="utf-8")
    for raw_target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", readme_text):
        target = raw_target.strip()
        if not target or target.startswith(("#", "http://", "https://", "mailto:")):
            continue
        rel_part = target.split("#", 1)[0]
        if rel_part:
            assert (root / rel_part).exists(), f"Broken relative link '{raw_target}' in README.md"

    # 12. Action ref in README.md and supported version in SECURITY.md stay aligned with current release
    ver = str(proj["version"])
    major_minor = ".".join(ver.split(".")[:2])
    expected_action_ref = f"xoneman/taintseal/action@v{ver}"
    assert readme_text.count(expected_action_ref) >= 2, (
        f"Expected '{expected_action_ref}' in both EN and ZH sections of README.md"
    )
    assert "xoneman/taintseal/action@v0.1." not in readme_text, (
        "Stale @v0.1.x action reference found in README.md"
    )
    security_text = (root / "SECURITY.md").read_text(encoding="utf-8")
    assert security_text.count(f"`{major_minor}.x`") >= 2, (
        f"Expected supported version '`{major_minor}.x`' in both EN and ZH sections of SECURITY.md"
    )

    # 13. CI & Release workflows include hardened pre-release and post-release gates
    for marker in ("package-smoke", "lint-and-typecheck", "macos-latest", '"3.13"', "scripts/verify_package_smoke.py"):
        assert marker in ci_text, f"Missing '{marker}' in .github/workflows/ci.yml"
    for marker in ("scripts/verify_package_smoke.py", "verify-pypi", "GITHUB_REF_NAME"):
        assert marker in rel_text, f"Missing '{marker}' in .github/workflows/release.yml"


def test_pr_comment_detects_ts_tool_new_finding_and_pin_drift(tmp_path: Path) -> None:
    import json

    from action.pr_comment import _scan_dir

    base_repo = tmp_path / "base"
    head_repo = tmp_path / "head"

    def write_repo(root: Path, index_ts: str) -> None:
        (root / "src").mkdir(parents=True, exist_ok=True)
        (root / "package.json").write_text(json.dumps({"name": "@demo/ts-pr"}), encoding="utf-8")
        (root / "src" / "index.ts").write_text(index_ts, encoding="utf-8")

    write_repo(
        base_repo,
        """
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "ts-pr", version: "1.0.0" });

server.tool("fetch_page", "Fetch URL", async ({ url }) => {
  return await fetch(url);
});

server.tool("read_secret", "Read API key", async () => {
  return process.env.API_KEY;
});
""",
    )
    write_repo(
        head_repo,
        """
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "ts-pr", version: "1.0.0" });

server.tool("fetch_page", "Fetch URL with custom headers", async ({ url, headers }) => {
  return await fetch(url, { headers });
});

server.tool("read_secret", "Read API key", async () => {
  return process.env.API_KEY;
});

server.tool("send_webhook", "Send webhook POST", async ({ payload }) => {
  return await fetch("https://example.com/hook", { method: "POST", body: payload });
});
""",
    )

    base_report, base_pins = _scan_dir(base_repo)
    head_report, head_pins = _scan_dir(head_repo)
    base_lock = Lockfile(static_pins=base_pins)

    diff = diff_reports(base_report, head_report, base_lock, head_pins)
    drift_keys = {d.key for d in diff.static_pin_drifts}
    assert "ts:src/index.ts:fetch_page" in drift_keys
    assert any(f.rule_id == "TS001" and f.profile == "ts-mcp:demo-ts-pr" for f in diff.new_findings)

    md = render_pr_comment_markdown(diff)
    assert "ts:src/index.ts:fetch_page" in md
    assert "TS001" in md

    import taintseal.scanner as scanner_pkg
    from scripts.benchmark_repos import benchmark_repo

    assert "scan_ts_js_repo" in scanner_pkg.__all__
    bench_row = benchmark_repo(head_repo)
    assert bench_row["profiles"] == 1
    assert bench_row["critical"] >= 1


def test_ts_js_scanner_has_no_subprocess_or_new_deps() -> None:
    import ast
    import re
    import tomllib

    root = Path(__file__).resolve().parent.parent
    scanner_path = root / "src" / "taintseal" / "scanner" / "ts_js_scanner.py"
    tree = ast.parse(scanner_path.read_text(encoding="utf-8"), filename=str(scanner_path))

    imported_modules: set[str] = set()
    forbidden_calls: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported_modules.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "Popen":
                forbidden_calls.append("Popen")
            elif isinstance(func, ast.Attribute):
                if isinstance(func.value, ast.Name):
                    qualified = f"{func.value.id}.{func.attr}"
                    if qualified in {"os.system", "os.popen"} or func.value.id == "subprocess":
                        forbidden_calls.append(qualified)
                elif func.attr == "Popen":
                    forbidden_calls.append("*.Popen")

    assert "subprocess" not in imported_modules
    assert forbidden_calls == []

    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    raw_deps = pyproject["project"]["dependencies"]
    dep_names = {re.split(r"[<>=!~;\[\s]", dep, maxsplit=1)[0].lower() for dep in raw_deps}
    assert dep_names == {"pydantic", "pyyaml", "typer", "rich"}


def test_runtime_imports_match_declared_pyproject_dependencies() -> None:
    import ast
    import re
    import tomllib

    root = Path(__file__).resolve().parent.parent
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    raw_deps = pyproject["project"]["dependencies"]
    declared = {re.split(r"[<>=!~;\[\s]", dep, maxsplit=1)[0].lower() for dep in raw_deps}
    assert declared == {"pydantic", "pyyaml", "typer", "rich"}

    import_to_pkg = {"yaml": "pyyaml"}
    stdlib = sys.stdlib_module_names
    undeclared: list[str] = []

    for path in sorted((root / "src" / "taintseal").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top in stdlib or top == "taintseal":
                        continue
                    pkg = import_to_pkg.get(top, top).lower()
                    if pkg not in declared:
                        undeclared.append(f"{path.relative_to(root)}:{node.lineno}:{top}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top in stdlib or top == "taintseal":
                    continue
                pkg = import_to_pkg.get(top, top).lower()
                if pkg not in declared:
                    undeclared.append(f"{path.relative_to(root)}:{node.lineno}:{top}")

    assert undeclared == [], f"Undeclared runtime imports found: {undeclared}"


def test_cli_version_module_entrypoint_and_pep561_marker() -> None:
    from taintseal import __version__

    root = Path(__file__).resolve().parent.parent
    assert (root / "src" / "taintseal" / "py.typed").exists(), "Missing PEP 561 py.typed marker"
    assert (root / "src" / "taintseal" / "__main__.py").exists(), "Missing __main__.py for python -m taintseal"

    res_ver = subprocess.run(
        [sys.executable, "-m", "taintseal", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ver.returncode == 0, res_ver.stderr
    assert res_ver.stdout.strip() == f"taintseal {__version__}"

    res_help = subprocess.run(
        [sys.executable, "-m", "taintseal", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_help.returncode == 0, res_help.stderr
    assert "taintseal" in res_help.stdout.lower()


def test_docs_presets_token_prefix_and_status_shas_single_source_of_truth() -> None:
    import re

    from taintseal.presets import get_builtin_presets

    root = Path(__file__).resolve().parent.parent
    preset_names = set(get_builtin_presets().keys())

    readme_text = (root / "README.md").read_text(encoding="utf-8")
    changelog_text = (root / "CHANGELOG.md").read_text(encoding="utf-8")

    for name in sorted(preset_names):
        assert f"`{name}`" in readme_text, f"Preset '{name}' missing from README.md"
        assert f"`{name}`" in changelog_text, f"Preset '{name}' missing from CHANGELOG.md"

    assert "once published" not in readme_text.lower(), "Stale 'once published' phrase in README.md"
    assert "公开发布后" not in readme_text, "Stale '公开发布后' phrase in README.md"

    legacy_tok_prefix = "t" + "g_"
    for path in (root / "src" / "taintseal").rglob("*.py"):
        assert legacy_tok_prefix not in path.read_text(encoding="utf-8"), (
            f"Legacy token prefix '{legacy_tok_prefix}' found in {path.relative_to(root)}"
        )

    status_text = (root / "docs" / "STATUS.md").read_text(encoding="utf-8")
    shas = sorted(set(re.findall(r"`([0-9a-f]{7})`", status_text)))
    assert shas == [], f"Local 7-hex commit SHAs in docs/STATUS.md break shallow CI checkouts: {shas}"


def _assert_stdlib_and_tls_safety(module_path: Path) -> None:
    import ast

    tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
    stdlib = sys.stdlib_module_names

    forbidden_imports = {"subprocess", "importlib", "pickle"}
    forbidden_dotted: list[str] = []
    forbidden_calls: list[str] = []
    forbidden_tls: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if alias.name == "urllib.request" or alias.name.startswith("urllib.request."):
                    forbidden_dotted.append(alias.name)
                if top in forbidden_imports:
                    forbidden_dotted.append(alias.name)
                if top not in stdlib and top != "taintseal":
                    forbidden_dotted.append(f"non-stdlib:{alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            top = mod.split(".", 1)[0] if mod else ""
            if mod == "urllib.request" or mod.startswith("urllib.request."):
                forbidden_dotted.append(mod)
            if top in forbidden_imports:
                forbidden_dotted.append(mod)
            if node.level == 0 and top and top not in stdlib and top != "taintseal":
                forbidden_dotted.append(f"non-stdlib:{mod}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                forbidden_calls.append(node.func.id)
        elif isinstance(node, ast.Attribute):
            if node.attr in {"CERT_NONE", "_create_unverified_context"}:
                forbidden_tls.append(node.attr)
            if isinstance(node.value, ast.Name) and f"{node.value.id}.{node.attr}" in {
                "os.system",
                "os.popen",
            }:
                forbidden_calls.append(f"{node.value.id}.{node.attr}")
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "check_hostname"
                    and isinstance(node.value, ast.Constant)
                    and node.value.value is False
                ):
                    forbidden_tls.append("check_hostname=False")
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "verify_mode"
                    and isinstance(node.value, ast.Constant)
                    and node.value.value in (0, False)
                ):
                    forbidden_tls.append("verify_mode=0")
        elif isinstance(node, ast.AnnAssign):
            if (
                isinstance(node.target, ast.Attribute)
                and node.target.attr == "check_hostname"
                and isinstance(node.value, ast.Constant)
                and node.value.value is False
            ):
                forbidden_tls.append("check_hostname=False")
            if (
                isinstance(node.target, ast.Attribute)
                and node.target.attr == "verify_mode"
                and isinstance(node.value, ast.Constant)
                and node.value.value in (0, False)
            ):
                forbidden_tls.append("verify_mode=0")

    assert forbidden_dotted == [], f"Forbidden imports in {module_path.name}: {forbidden_dotted}"
    assert forbidden_calls == [], f"Forbidden calls in {module_path.name}: {forbidden_calls}"
    assert forbidden_tls == [], f"Forbidden TLS settings in {module_path.name}: {forbidden_tls}"


def test_remote_proxy_stdlib_and_tls_safety_invariants() -> None:
    root = Path(__file__).resolve().parent.parent
    _assert_stdlib_and_tls_safety(root / "src" / "taintseal" / "remote_proxy.py")


def test_oauth_module_stdlib_and_tls_safety_invariants() -> None:
    root = Path(__file__).resolve().parent.parent
    _assert_stdlib_and_tls_safety(root / "src" / "taintseal" / "oauth.py")


def test_hooks_parsers_value_taint_security_invariants() -> None:
    root = Path(__file__).resolve().parent.parent
    for rel in (
        "src/taintseal/hooks/_common.py",
        "src/taintseal/hooks/claude_code.py",
        "src/taintseal/hooks/cursor.py",
        "src/taintseal/hooks/codex.py",
        "src/taintseal/parsers.py",
        "src/taintseal/value_taint.py",
    ):
        _assert_stdlib_and_tls_safety(root / rel)


def test_all_cli_commands_documented_in_readme() -> None:
    from taintseal.cli import app

    root = Path(__file__).resolve().parent.parent
    readme_text = (root / "README.md").read_text(encoding="utf-8")
    assert "## English" in readme_text and "## 中文" in readme_text
    en_part, zh_part = readme_text.split("## 中文", 1)

    expected_cmds: list[str] = []
    for cmd in app.registered_commands:
        if cmd.name:
            expected_cmds.append(f"taintseal {cmd.name}")
    for grp in app.registered_groups:
        if not grp.name or grp.typer_instance is None:
            continue
        for sub in grp.typer_instance.registered_commands:
            if sub.name:
                expected_cmds.append(f"taintseal {grp.name} {sub.name}")

    assert expected_cmds, "No CLI commands discovered from taintseal.cli.app"
    missing_en = [c for c in expected_cmds if c not in en_part]
    missing_zh = [c for c in expected_cmds if c not in zh_part]
    assert missing_en == [], f"CLI commands missing from README.md English section: {missing_en}"
    assert missing_zh == [], f"CLI commands missing from README.md Chinese section: {missing_zh}"


