#!/usr/bin/env python3
"""Verify built TaintSeal wheel and sdist in isolated clean virtualenvs.

Checks:
1. Exact wheel and sdist filenames matching ``pyproject.toml`` version.
2. Wheel ZIP allowlist (core modules, hooks, scanners, py.typed, LICENSE) and
   blocklist (no ``.superpowers``, ``.env``, ``scratch/``, ``tests/``, ``.git/``,
   ``__pycache__/``, or ``.pyc``).
3. Clean venv #1 (wheel): executed from an outside temp directory so the repo
   source tree cannot shadow ``site-packages``:
   - ``taintseal --version`` and ``python -m taintseal --version``
   - ``taintseal.__file__`` resides inside venv #1 and ``py.typed`` exists
   - ``--help`` for root, ``auth``, ``hook``, and ``proxy-remote``
   - ``taintseal scan examples/cross_server_trifecta_demo --json``
   - ``examples/cross_server_trifecta_demo/run_demo.py --json``
   - Temp workspace ``init`` -> ``wrap`` (MCP + Claude Code + Cursor + Codex)
     -> ``hook claude-code|cursor|codex`` stdin/stdout with isolated
     ``--db``/``--log`` -> ``audit verify`` -> lossless ``unwrap``.
4. Clean venv #2 (sdist): ``--version``, ``python -m taintseal --version``,
   ``site-packages`` origin, and ``py.typed`` presence.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

REQUIRED_MODULES = (
    "taintseal/__init__.py",
    "taintseal/__main__.py",
    "taintseal/py.typed",
    "taintseal/oauth.py",
    "taintseal/remote_proxy.py",
    "taintseal/proxy.py",
    "taintseal/hooks/_common.py",
    "taintseal/hooks/claude_code.py",
    "taintseal/hooks/cursor.py",
    "taintseal/hooks/codex.py",
    "taintseal/scanner/ts_js_scanner.py",
    "taintseal/scanner/python_ast.py",
    "taintseal/scanner/mcp_config.py",
    "taintseal/scanner/init_gen.py",
    "taintseal/scanner/graph.py",
)

FORBIDDEN_SUBSTRINGS = (
    ".superpowers",
    ".env",
    "scratch/",
    "tests/",
    ".git/",
    "__pycache__/",
    ".pyc",
)


def _venv_bin(venv_dir: Path, exe: str) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / f"{exe}.exe"
    return venv_dir / "bin" / exe


def _run(
    cmd: list[str],
    *,
    cwd: Path,
    input_text: str | None = None,
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {cmd}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def _check_site_packages_origin(py_exe: Path, venv_dir: Path, cwd: Path) -> None:
    code = (
        "import pathlib, taintseal; "
        "p = pathlib.Path(taintseal.__file__).resolve(); "
        "print(p); "
        "assert (p.parent / 'py.typed').is_file(), 'py.typed missing next to __init__.py'"
    )
    res = _run([str(py_exe), "-c", code], cwd=cwd)
    mod_path = Path(res.stdout.strip()).resolve()
    if not mod_path.is_relative_to(venv_dir.resolve()):
        raise RuntimeError(
            f"Installed taintseal shadowed outside venv: {mod_path} not in {venv_dir.resolve()}"
        )


def _check_wheel_zip(whl_path: Path, version: str) -> None:
    with zipfile.ZipFile(whl_path) as zf:
        names = sorted(zf.namelist())
    required = (*REQUIRED_MODULES, f"taintseal-{version}.dist-info/licenses/LICENSE")
    missing = [item for item in required if item not in names]
    if missing:
        raise RuntimeError(f"Wheel missing required entries: {missing}")
    forbidden = [
        name
        for name in names
        if any(bad in name for bad in FORBIDDEN_SUBSTRINGS)
    ]
    if forbidden:
        raise RuntimeError(f"Wheel contains forbidden entries: {forbidden}")


def _install_dist(
    py_exe: Path,
    dist_path: Path,
    cwd: Path,
    installer: str,
) -> None:
    if installer == "uv":
        uv_exe = shutil.which("uv")
        if uv_exe is None:
            raise RuntimeError("Requested --installer uv but 'uv' was not found on PATH.")
        _run([uv_exe, "pip", "install", "--python", str(py_exe), "--quiet", str(dist_path)], cwd=cwd)
    else:
        _run([str(py_exe), "-m", "pip", "install", "--quiet", str(dist_path)], cwd=cwd)


def _verify_wheel_venv(
    whl_path: Path,
    version: str,
    repo_root: Path,
    base_tmp: Path,
    installer: str,
) -> None:
    venv_dir = base_tmp / "venv-wheel"
    outside_dir = base_tmp / "outside-wheel"
    ws_dir = base_tmp / "workspace"
    outside_dir.mkdir(parents=True, exist_ok=True)
    ws_dir.mkdir(parents=True, exist_ok=True)

    print("[smoke] Creating wheel venv...", flush=True)
    _run([sys.executable, "-m", "venv", str(venv_dir)], cwd=outside_dir)
    py_exe = _venv_bin(venv_dir, "python")
    cli_exe = _venv_bin(venv_dir, "taintseal")

    print(f"[smoke] Installing {whl_path.name} ({installer})...", flush=True)
    _install_dist(py_exe, whl_path, outside_dir, installer)
    print("[smoke] Verifying wheel origin, CLI, demo, and 3-host wrap/hook/unwrap...", flush=True)
    _check_site_packages_origin(py_exe, venv_dir, outside_dir)

    expected_ver = f"taintseal {version}"
    if _run([str(cli_exe), "--version"], cwd=outside_dir).stdout.strip() != expected_ver:
        raise RuntimeError("Unexpected taintseal --version output from wheel venv.")
    if _run([str(py_exe), "-m", "taintseal", "--version"], cwd=outside_dir).stdout.strip() != expected_ver:
        raise RuntimeError("Unexpected python -m taintseal --version output from wheel venv.")

    for args in (
        ["--help"],
        ["auth", "--help"],
        ["hook", "--help"],
        ["proxy-remote", "--help"],
    ):
        _run([str(cli_exe), *args], cwd=outside_dir)

    demo_dir = repo_root / "examples" / "cross_server_trifecta_demo"
    scan_res = _run([str(cli_exe), "scan", str(demo_dir), "--json"], cwd=outside_dir)
    scan_data = json.loads(scan_res.stdout)
    if not scan_data.get("findings"):
        raise RuntimeError("Expected non-empty findings from demo static scan.")

    demo_res = _run([str(py_exe), str(demo_dir / "run_demo.py"), "--json"], cwd=outside_dir)
    demo_data = json.loads(demo_res.stdout)
    protected = demo_data.get("comparison", {}).get("with_taintseal", {})
    if protected.get("poisoned_entities") != 0:
        raise RuntimeError(f"Expected 0 poisoned_entities in demo, got: {protected}")
    if protected.get("leaked_secrets") != 0:
        raise RuntimeError(f"Expected 0 leaked_secrets in demo, got: {protected}")
    if protected.get("audit_chain") is not True:
        raise RuntimeError(f"Expected audit_chain=True in demo, got: {protected}")

    # End-to-end temp workspace: init -> wrap (all 3 hosts + MCP) -> hook -> audit verify -> unwrap
    orig_mcp = {
        "mcpServers": {
            "local-echo": {
                "command": sys.executable,
                "args": ["-c", "import time; time.sleep(0.1)"],
            }
        }
    }
    mcp_path = ws_dir / ".mcp.json"
    claude_path = ws_dir / ".claude" / "settings.json"
    cursor_path = ws_dir / ".cursor" / "hooks.json"
    codex_path = ws_dir / ".codex" / "hooks.json"
    policy_path = ws_dir / "agent-policy.yaml"
    db_path = ws_dir / "state.db"
    log_path = ws_dir / "audit.jsonl"
    mcp_path.write_text(json.dumps(orig_mcp, indent=2) + "\n", encoding="utf-8")

    _run([str(cli_exe), "init", str(ws_dir), "--enforce"], cwd=outside_dir)
    _run(
        [
            str(cli_exe),
            "wrap",
            "--mcp",
            str(mcp_path),
            "--claude-code",
            str(claude_path),
            "--cursor",
            str(cursor_path),
            "--codex",
            str(codex_path),
            "--policy",
            str(policy_path),
        ],
        cwd=outside_dir,
    )

    hook_payloads = (
        ("claude-code", {"hook_event_name": "SessionStart", "session_id": "smoke-cc"}),
        ("cursor", {"hook_event_name": "sessionStart", "conversation_id": "smoke-cur"}),
        ("codex", {"hook_event_name": "SessionStart", "session_id": "smoke-cdx"}),
    )
    for host, payload in hook_payloads:
        hook_res = _run(
            [
                str(cli_exe),
                "hook",
                host,
                "--policy",
                str(policy_path),
                "--db",
                str(db_path),
                "--log",
                str(log_path),
            ],
            cwd=ws_dir,
            input_text=json.dumps(payload),
        )
        parsed = json.loads(hook_res.stdout or "{}")
        if not isinstance(parsed, dict):
            raise RuntimeError(f"Expected JSON dict from hook {host}, got: {hook_res.stdout!r}")

    if log_path.exists():
        _run([str(cli_exe), "audit", "verify", "--log", str(log_path)], cwd=outside_dir)

    _run(
        [
            str(cli_exe),
            "unwrap",
            "--mcp",
            str(mcp_path),
            "--claude-code",
            str(claude_path),
            "--cursor",
            str(cursor_path),
            "--codex",
            str(codex_path),
        ],
        cwd=outside_dir,
    )
    restored_mcp = json.loads(mcp_path.read_text(encoding="utf-8"))
    if restored_mcp != orig_mcp:
        raise RuntimeError(f"Lossy MCP unwrap: expected {orig_mcp}, got {restored_mcp}")


def _verify_sdist_venv(
    sdist_path: Path,
    version: str,
    base_tmp: Path,
    installer: str,
) -> None:
    venv_dir = base_tmp / "venv-sdist"
    outside_dir = base_tmp / "outside-sdist"
    outside_dir.mkdir(parents=True, exist_ok=True)

    print("[smoke] Creating sdist venv...", flush=True)
    _run([sys.executable, "-m", "venv", str(venv_dir)], cwd=outside_dir)
    py_exe = _venv_bin(venv_dir, "python")
    cli_exe = _venv_bin(venv_dir, "taintseal")

    print(f"[smoke] Installing {sdist_path.name} ({installer})...", flush=True)
    _install_dist(py_exe, sdist_path, outside_dir, installer)
    print("[smoke] Verifying sdist origin and CLI...", flush=True)
    _check_site_packages_origin(py_exe, venv_dir, outside_dir)

    expected_ver = f"taintseal {version}"
    if _run([str(cli_exe), "--version"], cwd=outside_dir).stdout.strip() != expected_ver:
        raise RuntimeError("Unexpected taintseal --version output from sdist venv.")
    if _run([str(py_exe), "-m", "taintseal", "--version"], cwd=outside_dir).stdout.strip() != expected_ver:
        raise RuntimeError("Unexpected python -m taintseal --version output from sdist venv.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-test built wheel and sdist distributions.")
    parser.add_argument("--dist-dir", type=Path, default=Path("dist"))
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--installer", choices=("pip", "uv"), default="pip")
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    dist_dir = args.dist_dir.resolve()
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(pyproject["project"]["version"])

    expected_whl = dist_dir / f"taintseal-{version}-py3-none-any.whl"
    expected_sdist = dist_dir / f"taintseal-{version}.tar.gz"
    actual_files = sorted(
        p.name for p in dist_dir.iterdir() if p.is_file() and p.name != ".gitignore"
    )
    expected_files = sorted([expected_whl.name, expected_sdist.name])
    if actual_files != expected_files:
        raise RuntimeError(f"Unexpected files in {dist_dir}: {actual_files} (expected {expected_files})")

    _check_wheel_zip(expected_whl, version)
    with tempfile.TemporaryDirectory(prefix="taintseal-pkg-smoke-") as td:
        base_tmp = Path(td)
        _verify_wheel_venv(expected_whl, version, repo_root, base_tmp, args.installer)
        _verify_sdist_venv(expected_sdist, version, base_tmp, args.installer)

    print(f"PACKAGE_SMOKE_OK: wheel + sdist verified for taintseal {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
