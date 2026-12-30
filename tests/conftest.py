"""Global pytest fixtures and isolation guardrails."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolate_taintseal_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
):
    """Isolate HOME and fail tests that accidentally touch default ~/.taintseal."""
    isolated_home = tmp_path / "_isolated_home"
    isolated_home.mkdir()
    monkeypatch.setenv("HOME", str(isolated_home))
    monkeypatch.delenv("TAINTSEAL_STATE_DB", raising=False)
    monkeypatch.delenv("TAINTSEAL_AUDIT_LOG", raising=False)
    monkeypatch.delenv("TAINTSEAL_OAUTH_TOKENS", raising=False)

    yield isolated_home

    if request.node.get_closest_marker("allow_default_home") is None:
        default_dir = isolated_home / ".taintseal"
        if default_dir.exists():
            entries = sorted(
                str(p.relative_to(default_dir)) for p in default_dir.rglob("*")
            )
            pytest.fail(
                "Test unexpectedly wrote to default ~/.taintseal: "
                f"{entries}. Pass explicit --db/--log (or db_path/audit_path) "
                "or decorate the test with @pytest.mark.allow_default_home."
            )
