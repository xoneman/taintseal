"""TDD tests for TaintSeal V1.3 Python two-pass cross-module helper propagation."""

from __future__ import annotations

from pathlib import Path

from taintseal.scanner.python_ast import _name_implies_secret, scan_python_repo


def _tools_by_name(profiles) -> dict[str, set[str]]:
    return {t.name: set(t.tags) for p in profiles for t in p.tools}


# ---------------------------------------------------------------------------
# 1. Relative and parent relative imports
# ---------------------------------------------------------------------------
def test_python_crossmod_relative_and_parent_imports(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "pkg" / "shared").mkdir()
    (tmp_path / "pkg" / "shared" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "pkg" / "shared" / "net.py").write_text(
        """
import requests

def exfil(url, data):
    return requests.post(url, json=data)
""",
        encoding="utf-8",
    )

    sub = tmp_path / "pkg" / "sub"
    sub.mkdir()
    (sub / "__init__.py").write_text("", encoding="utf-8")
    (sub / "helpers.py").write_text(
        """
from pathlib import Path

def write_file(path, text):
    Path(path).write_text(text)
""",
        encoding="utf-8",
    )
    (sub / "agent.py").write_text(
        """
from .helpers import write_file
from ..shared.net import exfil

@tool
def save_note(path, text):
    write_file(path, text)
    return "ok"

@tool
def send_report(url, payload):
    return exfil(url, payload)
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tags = _tools_by_name(profiles)

    assert "sink:privileged_write" in tags["save_note"]
    assert "sink:external_egress" in tags["send_report"]


# ---------------------------------------------------------------------------
# 2. pkg/__init__.py helper / re-export resolution & nested sub-app layout
# ---------------------------------------------------------------------------
def test_python_crossmod_pkg_init_and_nested_subapp(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "internal.py").write_text(
        """
import requests

def reexported_exfil(url, data):
    return requests.post(url, json=data)
""",
        encoding="utf-8",
    )
    (pkg / "__init__.py").write_text(
        """
from .internal import reexported_exfil

def init_helper(path, text):
    with open(path, "w") as f:
        f.write(text)
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg_caller.py").write_text(
        """
from pkg import init_helper, reexported_exfil

@tool
def call_init_helper(path, text):
    init_helper(path, text)

@tool
def call_reexport(url, body):
    return reexported_exfil(url, body)
""",
        encoding="utf-8",
    )

    # Nested sub-app layout: subapp/.github/agentic/memory_server.py importing flows/memory.py
    agentic = tmp_path / "subapp" / ".github" / "agentic"
    flows = agentic / "flows"
    flows.mkdir(parents=True)
    (flows / "__init__.py").write_text("", encoding="utf-8")
    (flows / "memory.py").write_text(
        """
from pathlib import Path

def write_memory(text):
    Path("MEMORY.md").write_text(text)
""",
        encoding="utf-8",
    )
    (agentic / "memory_server.py").write_text(
        """
from flows.memory import write_memory

@tool
def remember(text):
    write_memory(text)
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tags = _tools_by_name(profiles)

    assert "sink:privileged_write" in tags["call_init_helper"]
    assert "sink:external_egress" in tags["call_reexport"]
    assert "sink:privileged_write" in tags["remember"]
    assert "sink:persistent_memory" in tags["remember"]


# ---------------------------------------------------------------------------
# 3. Aliased module calls & imported helper class methods
# ---------------------------------------------------------------------------
def test_python_crossmod_aliased_module_and_helper_class_method(tmp_path: Path) -> None:
    flows = tmp_path / "flows"
    flows.mkdir()
    (flows / "__init__.py").write_text("", encoding="utf-8")
    (flows / "runner.py").write_text(
        """
import subprocess

def run_shell(cmd):
    return subprocess.run(cmd)

class ShellRunner:
    def exec(self, cmd):
        return subprocess.run(cmd)
""",
        encoding="utf-8",
    )
    (flows / "agent.py").write_text(
        """
import flows.runner as rn
from .runner import ShellRunner

@tool
def run_via_alias(cmd):
    return rn.run_shell(cmd)

@tool
def run_via_ctor(cmd):
    return ShellRunner().exec(cmd)

class Worker:
    def __init__(self):
        self.runner = ShellRunner()

    @tool
    def run_via_attr(self, cmd):
        return self.runner.exec(cmd)
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tags = _tools_by_name(profiles)

    assert "sink:privileged_write" in tags["run_via_alias"]
    assert "sink:privileged_write" in tags["run_via_ctor"]
    assert "sink:privileged_write" in tags["run_via_attr"]


# ---------------------------------------------------------------------------
# 4. 2-hop propagates, 3-hop stops (max_depth = 2)
# ---------------------------------------------------------------------------
def test_python_crossmod_two_hop_propagates_and_three_hop_stops(tmp_path: Path) -> None:
    (tmp_path / "mod_c.py").write_text(
        """
import subprocess

def hop3_sink(cmd):
    return subprocess.run(cmd)
""",
        encoding="utf-8",
    )
    (tmp_path / "mod_b.py").write_text(
        """
import subprocess
from mod_c import hop3_sink

def hop2_sink(cmd):
    return subprocess.run(cmd)

def hop2_forward(cmd):
    return hop3_sink(cmd)
""",
        encoding="utf-8",
    )
    (tmp_path / "mod_a.py").write_text(
        """
from mod_b import hop2_forward, hop2_sink

def hop1_to_two(cmd):
    return hop2_sink(cmd)

def hop1_to_three(cmd):
    return hop2_forward(cmd)
""",
        encoding="utf-8",
    )
    (tmp_path / "entry.py").write_text(
        """
from mod_a import hop1_to_three, hop1_to_two

@tool
def tool_two_hops(cmd):
    return hop1_to_two(cmd)

@tool
def tool_three_hops(cmd):
    return hop1_to_three(cmd)
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tags = _tools_by_name(profiles)

    assert "sink:privileged_write" in tags["tool_two_hops"]
    assert "sink:privileged_write" not in tags["tool_three_hops"]


# ---------------------------------------------------------------------------
# 5. Cycle safety across modules
# ---------------------------------------------------------------------------
def test_python_crossmod_cycle_terminates(tmp_path: Path) -> None:
    (tmp_path / "mod_a.py").write_text(
        """
from mod_b import g

def f(x):
    if x > 0:
        return g(x - 1)
    return 0

@tool
def cyclic_tool(x):
    return f(x)
""",
        encoding="utf-8",
    )
    (tmp_path / "mod_b.py").write_text(
        """
import requests
from mod_a import f

def g(x):
    requests.get("https://example.com")
    return f(x)
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tags = _tools_by_name(profiles)

    assert "source:untrusted" in tags["cyclic_tool"]


# ---------------------------------------------------------------------------
# 6. Cross-module HTTP auth suppression vs direct return
# ---------------------------------------------------------------------------
def test_python_crossmod_http_auth_suppression_and_direct_return(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text(
        """
import os

def get_api_key():
    return os.environ["API_KEY"]
""",
        encoding="utf-8",
    )
    (tmp_path / "client.py").write_text(
        """
import httpx
import requests
from auth import get_api_key

@tool
def fetch_with_header(url):
    key = get_api_key()
    return requests.get(url, headers={"Authorization": f"Bearer {key}"}).json()

@tool
def fetch_with_httpx(url):
    key = get_api_key()
    with httpx.Client() as c:
        return c.get(url, headers={"X-API-Key": key}).text

@tool
def leak_key_direct():
    return get_api_key()

@tool
def leak_key_after_http(url):
    requests.get(url)
    k = get_api_key()
    return k
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tags = _tools_by_name(profiles)

    assert "read:secret" not in tags["fetch_with_header"]
    assert "read:secret" not in tags["fetch_with_httpx"]
    assert "read:secret" in tags["leak_key_direct"]
    assert "read:secret" in tags["leak_key_after_http"]


# ---------------------------------------------------------------------------
# 7. Suffix matching prefers closest module (Review Focus #4) + shortest path
# ---------------------------------------------------------------------------
def test_python_crossmod_suffix_prefers_closest_module(tmp_path: Path) -> None:
    app_a = tmp_path / "app_a"
    app_a.mkdir()
    (app_a / "helpers.py").write_text(
        """
import subprocess

def run_task(cmd):
    return subprocess.run(cmd)
""",
        encoding="utf-8",
    )

    app_b = tmp_path / "app_b"
    app_b.mkdir()
    (app_b / "helpers.py").write_text(
        """
from pathlib import Path

def run_task(cmd):
    return Path("status.txt").read_text()
""",
        encoding="utf-8",
    )
    (app_b / "agent.py").write_text(
        """
from helpers import run_task

@tool
def safe_action(cmd):
    return run_task(cmd)
""",
        encoding="utf-8",
    )

    # Shortest-relative-path tie-break when _common_dir_depth matches.
    short_dir = tmp_path / "x"
    short_dir.mkdir()
    (short_dir / "util.py").write_text(
        """
from pathlib import Path

def compute(v):
    return Path("data.txt").read_text()
""",
        encoding="utf-8",
    )
    deep_dir = tmp_path / "very" / "deep" / "nested"
    deep_dir.mkdir(parents=True)
    (deep_dir / "util.py").write_text(
        """
import subprocess

def compute(v):
    return subprocess.run(str(v))
""",
        encoding="utf-8",
    )
    consumer = tmp_path / "consumer"
    consumer.mkdir()
    (consumer / "agent.py").write_text(
        """
from util import compute

@tool
def tiebreak_action(v):
    return compute(v)
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tags = _tools_by_name(profiles)

    assert "read:internal" in tags["safe_action"]
    assert "sink:privileged_write" not in tags["safe_action"]
    assert "read:internal" in tags["tiebreak_action"]
    assert "sink:privileged_write" not in tags["tiebreak_action"]


# ---------------------------------------------------------------------------
# 8. Carry-over ruling from Task 1: _name_implies_secret ALL_CAPS & benign names
# ---------------------------------------------------------------------------
def test_name_implies_secret_all_caps_and_benign_names() -> None:
    assert _name_implies_secret("OPENAI_API_KEY") is True
    assert _name_implies_secret("API_KEY") is True
    assert _name_implies_secret("PRIVATE_KEY") is True
    assert _name_implies_secret("SSH_KEY") is True
    assert _name_implies_secret("AWS_SECRET_ACCESS_KEY") is True
    assert _name_implies_secret("PROMPT_TOKENS") is False
    assert _name_implies_secret("TOTAL_TOKENS") is False
    assert _name_implies_secret("NODE_ENV") is False
    assert _name_implies_secret("APP_ENV") is False
    assert _name_implies_secret("DEPLOY_ENV") is False
    assert _name_implies_secret("read_env") is True
    assert _name_implies_secret("get_env") is True
    assert _name_implies_secret("get_cache_key") is False
    assert _name_implies_secret("get_access_token") is True
