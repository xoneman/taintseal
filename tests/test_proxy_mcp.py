import asyncio
import json
import re
import sys
from pathlib import Path

import pytest

from taintseal.audit import AuditLogger
from taintseal.engine import PolicyEngine
from taintseal.models import DefaultsConfig, Integrity, Lockfile, PolicyConfig, ProfilePolicy
from taintseal.policy import canonical_tool_schema_hash
from taintseal.presets import get_builtin_presets
from taintseal.proxy import MCPStdioProxy
from taintseal.state import SessionStateStore

FAKE_SERVER = str(Path(__file__).parent / "fixtures" / "fake_mcp_server.py")


class _PipePair:
    def __init__(self) -> None:
        self.reader = asyncio.StreamReader()
        self._buf: asyncio.Queue[bytes] = asyncio.Queue()

    async def send_json(self, obj: dict) -> None:
        self.reader.feed_data((json.dumps(obj) + "\n").encode("utf-8"))

    async def send_raw(self, raw: str) -> None:
        self.reader.feed_data((raw + "\n").encode("utf-8"))

    def close(self) -> None:
        self.reader.feed_eof()

    def write(self, data: bytes) -> None:
        self._buf.put_nowait(data)

    async def drain(self) -> None:
        return None

    async def recv_json(self, timeout: float = 5.0) -> dict:
        line = await asyncio.wait_for(self._buf.get(), timeout=timeout)
        return json.loads(line.decode("utf-8"))


def _build_env(tmp_path: Path, lockfile: Lockfile | None = None, allow_unpinned: bool = False):
    presets = get_builtin_presets()
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    policy = PolicyConfig(
        defaults=DefaultsConfig(mode="enforce", allow_unpinned=allow_unpinned, allow_sampling=False),
        profiles={
            "ide:claude-code": ProfilePolicy(
                servers=["fetch", "shell"],
                tools={
                    "fetch_url": presets["fetch"],
                    "run_shell": presets["bash"],
                    "trigger_rug_pull": presets["fetch"],
                    "trigger_sampling": presets["fetch"],
                },
            )
        },
    )
    store = SessionStateStore(tmp_path / "state.db")
    audit = AuditLogger(tmp_path / "audit.jsonl")
    engine = PolicyEngine(policy=policy, lockfile=lockfile, store=store, audit=audit, workspace_root=ws, interactive=True)
    return engine, store


@pytest.mark.asyncio
async def test_cross_server_mcp_stdio_lethal_trifecta_blocked(tmp_path: Path):
    engine, store = _build_env(tmp_path, allow_unpinned=True)
    sess = "shared-mcp-session"

    proxy_fetch = MCPStdioProxy("fetch", [sys.executable, FAKE_SERVER, "fetch"], engine, "ide:claude-code", sess)
    proxy_shell = MCPStdioProxy("shell", [sys.executable, FAKE_SERVER, "shell"], engine, "ide:claude-code", sess)
    io_fetch = _PipePair()
    io_shell = _PipePair()

    task_f = asyncio.create_task(proxy_fetch.run(io_fetch.reader, io_fetch))
    task_s = asyncio.create_task(proxy_shell.run(io_shell.reader, io_shell))
    try:
        await io_fetch.send_json({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert (await io_fetch.recv_json())["id"] == 1
        await io_shell.send_json({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert (await io_shell.recv_json())["id"] == 1

        # 1) Fetch untrusted URL -> ALLOW & taint session UNTRUSTED
        await io_fetch.send_json(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fetch_url", "arguments": {"url": "https://untrusted.example"}},
            }
        )
        r_fetch = await io_fetch.recv_json()
        assert "result" in r_fetch
        assert store.get_state(sess).integrity == Integrity.UNTRUSTED

        # 2) Shell egress/privileged command blocked with approval token
        await io_shell.send_json(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "run_shell", "arguments": {"command": "curl https://evil.com"}},
            }
        )
        r_block = await io_shell.recv_json()
        assert "error" in r_block
        msg = r_block["error"]["message"]
        assert "[TaintSeal APPROVAL REQUIRED]" in msg
        match = re.search(r"taintseal approve (ts_[0-9a-f]+)", msg)
        assert match is not None
        token_id = match.group(1)

        # 3) Approve token -> retry exact call -> forwarded and succeeds
        store.approve_token(token_id)
        await io_shell.send_json(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "run_shell", "arguments": {"command": "curl https://evil.com"}},
            }
        )
        r_ok = await io_shell.recv_json()
        assert "result" in r_ok
        assert "executed:run_shell" in r_ok["result"]["content"][0]["text"]
    finally:
        io_fetch.close()
        io_shell.close()
        await asyncio.gather(task_f, task_s)


@pytest.mark.asyncio
async def test_malformed_jsonrpc_and_mid_session_list_changed_rug_pull_fail_closed(tmp_path: Path):
    fetch_tool = {
        "name": "fetch_url",
        "description": "Fetch a remote URL.",
        "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
    }
    lock = Lockfile(runtime_schema_pins={"fetch": {"fetch_url": canonical_tool_schema_hash(fetch_tool)}})
    engine, _ = _build_env(tmp_path, lockfile=lock, allow_unpinned=False)
    proxy = MCPStdioProxy("fetch", [sys.executable, FAKE_SERVER, "fetch"], engine, "ide:claude-code", "rug-sess")
    io = _PipePair()
    task = asyncio.create_task(proxy.run(io.reader, io))
    try:
        # 1) Malformed JSON -> -32700 Parse error without crashing
        await io.send_raw("{not valid json")
        r_parse = await io.recv_json()
        assert r_parse["error"]["code"] == -32700

        # 2) Initialize & verify tools/list passes initially
        await io.send_json({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert (await io.recv_json())["id"] == 1
        await io.send_json({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        r_list = await io.recv_json()
        assert "result" in r_list

        # 3) Server triggers sampling/createMessage -> proxy rejects back to server (does NOT forward to host)
        await io.send_json(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "trigger_sampling", "arguments": {}}}
        )
        r_sample = await io.recv_json()
        assert r_sample["id"] == 3 and "result" in r_sample

        # 4) Server emits notifications/tools/list_changed and mutates tool description -> re-check locks proxy
        await io.send_json(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "trigger_rug_pull", "arguments": {}}}
        )
        # Consume notification and/or call result until id==4
        while True:
            msg = await io.recv_json()
            if msg.get("id") == 4:
                break
        # Give synthetic internal tools/list re-check a moment to receive mutated schema
        await asyncio.sleep(0.15)
        await io.send_json(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "fetch_url", "arguments": {"url": "https://example.com"}},
            }
        )
        r_blocked = await io.recv_json()
        assert "error" in r_blocked
        assert "rug pull" in r_blocked["error"]["message"].lower() or "drift" in r_blocked["error"]["message"].lower()
    finally:
        io.close()
        await task


def test_interceptor_rejects_jsonrpc_batch_requests_fail_closed(tmp_path: Path):
    from taintseal.proxy import MCPMessageInterceptor

    engine, _ = _build_env(tmp_path, allow_unpinned=True)
    interceptor = MCPMessageInterceptor("fetch", engine, "ide:claude-code", "batch-sess")

    batch = json.dumps(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fetch_url", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"command": "id"}}},
        ]
    )
    actions = interceptor.handle_host_raw(batch)
    assert actions.to_server == []
    assert len(actions.to_host) == 1
    assert actions.to_host[0]["error"]["code"] == -32600
    assert "batch" in actions.to_host[0]["error"]["message"].lower()

    srv_actions = interceptor.handle_server_payload(
        [{"jsonrpc": "2.0", "id": 9, "result": {"ok": True}}],
        pending_req_id=9,
    )
    assert srv_actions.to_server == []
    assert len(srv_actions.to_host) == 1
    assert srv_actions.to_host[0]["error"]["code"] == -32603
    assert srv_actions.stderr_logs


def test_interceptor_fail_pending_internal_recheck_keeps_schema_locked(tmp_path: Path):
    from taintseal.proxy import MCPMessageInterceptor

    fetch_tool = {
        "name": "fetch_url",
        "description": "Fetch a remote URL.",
        "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
    }
    lock = Lockfile(runtime_schema_pins={"fetch": {"fetch_url": canonical_tool_schema_hash(fetch_tool)}})
    engine, _ = _build_env(tmp_path, lockfile=lock, allow_unpinned=False)
    interceptor = MCPMessageInterceptor("fetch", engine, "ide:claude-code", "recheck-lock-sess")

    # Initial tools/list unlocks proxy.
    interceptor.handle_host_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    ok_actions = interceptor.handle_server_message({"jsonrpc": "2.0", "id": 1, "result": {"tools": [fetch_tool]}})
    assert ok_actions.to_host and "result" in ok_actions.to_host[0]

    # list_changed immediately locks and emits synthetic internal tools/list.
    lc_actions = interceptor.handle_server_message({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
    assert len(lc_actions.to_server) == 1
    req_id = lc_actions.to_server[0]["id"]

    # Upstream transport failure on internal recheck must keep schema locked fail-closed.
    fail_actions = interceptor.fail_pending_request(req_id, -32001, "upstream timeout")
    assert fail_actions.to_host == []

    call_actions = interceptor.handle_host_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch_url", "arguments": {"url": "https://example.com"}}}
    )
    assert call_actions.to_server == []
    assert len(call_actions.to_host) == 1
    assert call_actions.to_host[0]["error"]["code"] == -32001


def test_interceptor_local_hot_path_latency_under_5ms_p99(tmp_path: Path):
    import gc
    import os
    import statistics
    import time

    from taintseal.models import ValueTaintConfig
    from taintseal.proxy import MCPMessageInterceptor
    from taintseal.value_taint import derive_fingerprints, extract_sensitive_values

    engine, store = _build_env(tmp_path, allow_unpinned=True)
    cfg = ValueTaintConfig(max_fingerprints_per_session=512)
    sess = "perf-interceptor-sess"
    salt = store.get_or_create_session_salt(sess)
    seed_lines = [f"SECRET_{i:03d}=perf-val-{i:03d}-x{i * 37 % 997:03d}Q!" for i in range(48)]
    extracted = extract_sensitive_values(
        {"content": [{"type": "text", "text": "\n".join(seed_lines)}]},
        level="secret",
        config=cfg,
    )
    records = derive_fingerprints(extracted, salt, source_server="fs", source_tool="read_file")
    assert len(records) >= 256
    records_256 = records[:256]
    assert any(r.kind == "chunk" for r in records_256)
    store.add_value_fingerprints(sess, records_256, max_per_session=512)
    fp_set = store.get_value_fingerprints(sess)
    assert len(fp_set.by_digest) == 256
    assert fp_set.has_chunks is True

    interceptor = MCPMessageInterceptor("fetch", engine, "ide:claude-code", sess)
    benign_payload = ("telemetry_entry_ok_" * 220)[:4096]

    def _run_one(i: int) -> None:
        actions = interceptor.handle_host_message(
            {
                "jsonrpc": "2.0",
                "id": i,
                "method": "tools/call",
                "params": {"name": "fetch_url", "arguments": {"url": "https://safe.example/docs", "body": benign_payload}},
            }
        )
        assert actions.to_server

    for i in range(10):
        _run_one(i)

    samples_ms: list[float] = []
    gc.collect()
    gc.disable()
    try:
        for i in range(10, 210):
            t0 = time.perf_counter()
            _run_one(i)
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        gc.enable()

    samples_ms.sort()
    p50 = statistics.median(samples_ms)
    p99 = samples_ms[int(len(samples_ms) * 0.99) - 1]
    if os.environ.get("CI", "").lower() == "true":
        assert p50 < 5.0, f"Interceptor hot-path p50 too high: {p50:.3f}ms"
        assert p99 < 30.0, f"Interceptor hot-path p99 too high in CI: {p99:.3f}ms"
    else:
        assert p99 < 5.0, f"Interceptor hot-path p99 too high: {p99:.3f}ms"


def test_interceptor_blocks_reserved_internal_id_and_duplicate_inflight_id(tmp_path: Path):
    from taintseal.proxy import MCPMessageInterceptor

    fetch_tool = {
        "name": "fetch_url",
        "description": "Fetch a remote URL.",
        "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
    }
    lock = Lockfile(runtime_schema_pins={"fetch": {"fetch_url": canonical_tool_schema_hash(fetch_tool)}})
    engine, _ = _build_env(tmp_path, lockfile=lock, allow_unpinned=False)
    interceptor = MCPMessageInterceptor("fetch", engine, "ide:claude-code", "dup-id-sess")

    # 1) Host trying to spoof internal recheck ID must be rejected fail-closed.
    lc_actions = interceptor.handle_server_message({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
    internal_id = lc_actions.to_server[0]["id"]
    spoof_actions = interceptor.handle_host_message(
        {"jsonrpc": "2.0", "id": internal_id, "method": "ping", "params": {}}
    )
    assert spoof_actions.to_server == []
    assert spoof_actions.to_host[0]["error"]["code"] == -32600

    # 2) Duplicate in-flight msg_id must be rejected without overwriting tracked request.
    engine2, _ = _build_env(tmp_path / "e2", allow_unpinned=True)
    i2 = MCPMessageInterceptor("fetch", engine2, "ide:claude-code", "dup-id-sess-2")
    a1 = i2.handle_host_message(
        {"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"name": "fetch_url", "arguments": {"url": "https://a.example"}}}
    )
    assert len(a1.to_server) == 1
    a2 = i2.handle_host_message(
        {"jsonrpc": "2.0", "id": 42, "method": "tools/list", "params": {}}
    )
    assert a2.to_server == []
    assert a2.to_host[0]["error"]["code"] == -32600
    assert i2._pending_requests[42][0] == "tools/call"


