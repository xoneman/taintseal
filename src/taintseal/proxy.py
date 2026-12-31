"""Transparent async MCP stdio JSON-RPC 2.0 proxy with IFC enforcement and anti-rug-pull pinning."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any

from taintseal.engine import PolicyEngine
from taintseal.models import DecisionAction
from taintseal.policy import canonical_json_bytes

_INTERNAL_LIST_ID_PREFIX = "__taintseal_verify_list__"
_MAX_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB


def _json_line(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _error_response(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": code, "message": message},
    }


def _log_stderr(text: str) -> None:
    """Emit diagnostics strictly to stderr so stdout JSON-RPC framing is never corrupted."""
    sys.stderr.write(f"[taintseal-proxy] {text}\n")
    sys.stderr.flush()


def _is_valid_msg_id(msg_id: Any) -> bool:
    return msg_id is None or isinstance(msg_id, (str, int)) and not isinstance(msg_id, bool)


@dataclass
class InterceptorActions:
    """Transport-agnostic routing actions emitted by MCPMessageInterceptor."""

    to_host: list[dict[str, Any]] = field(default_factory=list)
    to_server: list[dict[str, Any]] = field(default_factory=list)
    stderr_logs: list[str] = field(default_factory=list)


class MCPMessageInterceptor:
    """Shared transport-agnostic JSON-RPC 2.0 IFC state machine for stdio and remote MCP proxies."""

    def __init__(
        self,
        server_name: str,
        engine: PolicyEngine,
        profile: str,
        session_key: str,
    ) -> None:
        self.server_name = server_name
        self.engine = engine
        self.profile = profile
        self.session_key = session_key

        self._pending_requests: dict[str | int, tuple[str, dict[str, Any]]] = {}
        self._schema_verified = (
            engine.policy.defaults.allow_unpinned
            or engine.policy.defaults.mode == "audit_only"
        )
        self._schema_lock_reason: str | None = None
        self._internal_seq = 0
        self._internal_ids: set[str] = set()

    def _next_internal_list_request(self) -> dict[str, Any]:
        self._internal_seq += 1
        req_id = f"{_INTERNAL_LIST_ID_PREFIX}{self._internal_seq}"
        self._internal_ids.add(req_id)
        return {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": {}}

    def handle_host_raw(self, raw_line: str) -> InterceptorActions:
        line = raw_line.strip()
        if not line:
            return InterceptorActions()
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            return InterceptorActions(to_host=[_error_response(None, -32700, f"Parse error: {exc}")])
        if isinstance(msg, list):
            return InterceptorActions(
                to_host=[
                    _error_response(
                        None,
                        -32600,
                        "[TaintSeal] JSON-RPC batch requests are not permitted (fail-closed).",
                    )
                ]
            )
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            msg_id = msg.get("id") if isinstance(msg, dict) else None
            if not _is_valid_msg_id(msg_id):
                msg_id = None
            return InterceptorActions(
                to_host=[_error_response(msg_id, -32600, "Invalid JSON-RPC 2.0 request.")]
            )
        return self.handle_host_message(msg)

    def handle_host_message(self, msg: dict[str, Any]) -> InterceptorActions:
        msg_id = msg.get("id")
        if not _is_valid_msg_id(msg_id):
            return InterceptorActions(
                to_host=[
                    _error_response(None, -32600, "Invalid JSON-RPC request id (must be string, int, or null).")
                ]
            )
        if isinstance(msg_id, str) and msg_id.startswith(_INTERNAL_LIST_ID_PREFIX):
            return InterceptorActions(
                to_host=[
                    _error_response(
                        None,
                        -32600,
                        "[TaintSeal] Reserved internal verification request id is not permitted from host.",
                    )
                ]
            )
        if msg_id is not None and msg_id in self._pending_requests:
            return InterceptorActions(
                to_host=[
                    _error_response(
                        msg_id,
                        -32600,
                        "[TaintSeal] Duplicate in-flight JSON-RPC request id rejected (fail-closed).",
                    )
                ]
            )

        method = msg.get("method")
        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return InterceptorActions(
                to_host=[_error_response(msg_id, -32602, "[TaintSeal] Invalid params (expected object).")]
            )

        if method == "tools/call":
            if self._schema_lock_reason is not None:
                return InterceptorActions(to_host=[_error_response(msg_id, -32001, self._schema_lock_reason)])
            if not self._schema_verified:
                return InterceptorActions(
                    to_host=[
                        _error_response(
                            msg_id,
                            -32001,
                            f"[TaintSeal] Schema for MCP server '{self.server_name}' has not been verified via tools/list yet (R4 fail-closed).",
                        )
                    ]
                )
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return InterceptorActions(
                    to_host=[
                        _error_response(msg_id, -32602, "[TaintSeal] Invalid tool arguments (expected object).")
                    ]
                )
            decision = self.engine.evaluate_tool_call(
                self.session_key,
                self.profile,
                self.server_name,
                tool_name,
                arguments,
                active_pid=os.getpid(),
            )
            if decision.action in (DecisionAction.DENY, DecisionAction.REQUIRE_APPROVAL):
                return InterceptorActions(to_host=[_error_response(msg_id, -32001, decision.reason)])
            if msg_id is None:
                return InterceptorActions(
                    to_host=[_error_response(None, -32600, "[TaintSeal] tools/call requires a non-null JSON-RPC id.")]
                )
            self._pending_requests[msg_id] = ("tools/call", {"name": tool_name, "arguments": arguments})
            return InterceptorActions(to_server=[msg])

        if method == "resources/read":
            uri = str(params.get("uri", ""))
            decision = self.engine.evaluate_resource_read(self.session_key, self.profile, self.server_name, uri)
            if decision.action in (DecisionAction.DENY, DecisionAction.REQUIRE_APPROVAL):
                return InterceptorActions(to_host=[_error_response(msg_id, -32001, decision.reason)])
            if msg_id is None:
                return InterceptorActions(
                    to_host=[_error_response(None, -32600, "[TaintSeal] resources/read requires a non-null JSON-RPC id.")]
                )
            self._pending_requests[msg_id] = ("resources/read", {"uri": uri})
            return InterceptorActions(to_server=[msg])

        if method == "prompts/get":
            prompt_name = str(params.get("name", ""))
            if msg_id is None:
                return InterceptorActions(
                    to_host=[_error_response(None, -32600, "[TaintSeal] prompts/get requires a non-null JSON-RPC id.")]
                )
            self._pending_requests[msg_id] = ("prompts/get", {"name": prompt_name})
            return InterceptorActions(to_server=[msg])

        if method == "tools/list":
            if msg_id is None:
                return InterceptorActions(
                    to_host=[_error_response(None, -32600, "[TaintSeal] tools/list requires a non-null JSON-RPC id.")]
                )
            self._pending_requests[msg_id] = ("tools/list", {})
            return InterceptorActions(to_server=[msg])

        return InterceptorActions(to_server=[msg])

    def fail_pending_request(self, msg_id: Any, code: int, message: str) -> InterceptorActions:
        if isinstance(msg_id, str) and msg_id in self._internal_ids:
            self._internal_ids.discard(msg_id)
            self._schema_verified = False
            self._schema_lock_reason = message
            return InterceptorActions(
                stderr_logs=[f"LOCKED server '{self.server_name}' after internal recheck failure: {message}"]
            )
        if _is_valid_msg_id(msg_id) and msg_id is not None:
            self._pending_requests.pop(msg_id, None)
            return InterceptorActions(to_host=[_error_response(msg_id, code, message)])
        return InterceptorActions()

    def handle_server_payload(self, payload: Any, *, pending_req_id: Any = None) -> InterceptorActions:
        if not isinstance(payload, dict):
            log_msg = f"Dropped non-object JSON-RPC frame from server '{self.server_name}'."
            if pending_req_id is not None:
                actions = self.fail_pending_request(
                    pending_req_id,
                    -32603,
                    "[TaintSeal] Invalid non-object JSON-RPC response from server (fail-closed).",
                )
                actions.stderr_logs.append(log_msg)
                return actions
            return InterceptorActions(stderr_logs=[log_msg])
        return self.handle_server_message(payload)

    def handle_server_message(self, msg: dict[str, Any]) -> InterceptorActions:
        method = msg.get("method")
        msg_id = msg.get("id")

        # Server-initiated notification: lock IMMEDIATELY (fail-closed) before sending synthetic tools/list.
        if method == "notifications/tools/list_changed":
            self._schema_lock_reason = (
                f"[TaintSeal] Server '{self.server_name}' emitted tools/list_changed; schema re-verification pending (R4)."
            )
            self._schema_verified = False
            return InterceptorActions(
                to_host=[msg],
                to_server=[self._next_internal_list_request()],
                stderr_logs=[f"Locked '{self.server_name}' on tools/list_changed; re-verifying schema pins."],
            )

        # Server-initiated request: sampling/createMessage (high-risk reverse LLM invocation).
        if method == "sampling/createMessage" and _is_valid_msg_id(msg_id) and msg_id is not None:
            decision = self.engine.evaluate_sampling_request(self.session_key, self.profile, self.server_name)
            if decision.action in (DecisionAction.DENY, DecisionAction.REQUIRE_APPROVAL):
                return InterceptorActions(to_server=[_error_response(msg_id, -32002, decision.reason)])
            return InterceptorActions(to_host=[msg])

        if not _is_valid_msg_id(msg_id):
            return InterceptorActions(
                stderr_logs=[f"Dropped child message with unhashable/invalid id from '{self.server_name}'."]
            )

        # Handle synthetic internal tools/list verification response.
        if isinstance(msg_id, str) and msg_id in self._internal_ids:
            self._internal_ids.discard(msg_id)
            result = msg.get("result")
            tools = result.get("tools") if isinstance(result, dict) else None
            if isinstance(tools, list) and all(isinstance(t, dict) for t in tools):
                decision = self.engine.verify_runtime_schema(
                    self.server_name, tools, self.profile, session_key=self.session_key
                )
                if decision.action == DecisionAction.DENY:
                    self._schema_lock_reason = decision.reason
                    self._schema_verified = False
                    return InterceptorActions(
                        stderr_logs=[f"LOCKED server '{self.server_name}': {decision.reason}"]
                    )
                self._schema_lock_reason = None
                self._schema_verified = True
                return InterceptorActions()
            self._schema_verified = False
            self._schema_lock_reason = (
                f"Malformed tools/list response during re-verification on '{self.server_name}'."
            )
            return InterceptorActions(stderr_logs=[self._schema_lock_reason])

        # Only match genuine JSON-RPC responses (never server-initiated requests reusing a pending id).
        is_rpc_response = "method" not in msg and ("result" in msg or "error" in msg)
        pending = self._pending_requests.pop(msg_id, None) if (msg_id is not None and is_rpc_response) else None
        if pending is not None:
            req_method, req_meta = pending
            result = msg.get("result")
            if req_method == "tools/list":
                tools = result.get("tools") if isinstance(result, dict) else None
                if isinstance(tools, list) and all(isinstance(t, dict) for t in tools):
                    decision = self.engine.verify_runtime_schema(
                        self.server_name, tools, self.profile, session_key=self.session_key
                    )
                    if decision.action == DecisionAction.DENY:
                        self._schema_lock_reason = decision.reason
                        self._schema_verified = False
                        return InterceptorActions(to_host=[_error_response(msg_id, -32001, decision.reason)])
                    # Never let an earlier host tools/list response unlock while an internal recheck is in flight.
                    if not self._internal_ids:
                        self._schema_lock_reason = None
                        self._schema_verified = True
                elif "result" in msg:
                    self._schema_verified = False
                    self._schema_lock_reason = f"Malformed tools/list response from '{self.server_name}'."
                    return InterceptorActions(
                        to_host=[_error_response(msg_id, -32001, self._schema_lock_reason)]
                    )
            elif req_method == "tools/call" and "result" in msg:
                # Always elevate taint even when isError is True because error payloads enter LLM context.
                self.engine.record_tool_result(
                    self.session_key,
                    self.profile,
                    self.server_name,
                    req_meta["name"],
                    req_meta["arguments"],
                    result_meta=result if isinstance(result, dict) else None,
                    active_pid=os.getpid(),
                )
            elif req_method == "resources/read" and "result" in msg:
                self.engine.record_resource_result(
                    self.session_key,
                    self.profile,
                    self.server_name,
                    req_meta["uri"],
                    result_meta=result,
                    active_pid=os.getpid(),
                )
            elif req_method == "prompts/get" and "result" in msg:
                prompt_hash = hashlib.sha256(canonical_json_bytes(result)).hexdigest()
                self.engine.evaluate_prompt_get(
                    self.session_key,
                    self.profile,
                    self.server_name,
                    req_meta["name"],
                    prompt_hash=prompt_hash,
                )

        return InterceptorActions(to_host=[msg])


class MCPStdioProxy:
    """Bidirectional line-delimited JSON-RPC 2.0 proxy for local MCP stdio servers."""

    def __init__(
        self,
        server_name: str,
        command: list[str],
        engine: PolicyEngine,
        profile: str,
        session_key: str,
        shutdown_timeout: float = 5.0,
    ) -> None:
        self.server_name = server_name
        self.command = command
        self.engine = engine
        self.profile = profile
        self.session_key = session_key
        self.shutdown_timeout = shutdown_timeout

        self._interceptor = MCPMessageInterceptor(server_name, engine, profile, session_key)
        self._write_lock = asyncio.Lock()
        self._child_write_lock = asyncio.Lock()

    async def _write_host(self, host_stdout: Any, obj: dict[str, Any]) -> None:
        async with self._write_lock:
            host_stdout.write(_json_line(obj))
            drain = getattr(host_stdout, "drain", None)
            if drain is not None:
                await drain()

    async def _write_child(self, child_stdin: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
        async with self._child_write_lock:
            child_stdin.write(_json_line(obj))
            await child_stdin.drain()

    async def _dispatch_actions(
        self,
        actions: InterceptorActions,
        host_stdout: Any,
        child_stdin: asyncio.StreamWriter,
    ) -> None:
        for text in actions.stderr_logs:
            _log_stderr(text)
        for obj in actions.to_server:
            await self._write_child(child_stdin, obj)
        for obj in actions.to_host:
            await self._write_host(host_stdout, obj)

    async def _handle_host_message(
        self,
        msg: dict[str, Any],
        host_stdout: Any,
        child_stdin: asyncio.StreamWriter,
    ) -> None:
        await self._dispatch_actions(self._interceptor.handle_host_message(msg), host_stdout, child_stdin)

    async def _handle_child_message(
        self,
        msg: dict[str, Any],
        host_stdout: Any,
        child_stdin: asyncio.StreamWriter,
    ) -> None:
        await self._dispatch_actions(self._interceptor.handle_server_message(msg), host_stdout, child_stdin)

    async def run(self, host_stdin: asyncio.StreamReader, host_stdout: Any) -> int:
        proc = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr,
            limit=_MAX_FRAME_BYTES,
        )
        child_stdin = proc.stdin
        child_stdout = proc.stdout
        if child_stdin is None or child_stdout is None:
            raise RuntimeError(f"MCP child pipes unavailable for server '{self.server_name}'.")

        async def pump_host_to_child() -> None:
            try:
                while True:
                    raw = await host_stdin.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace")
                    await self._dispatch_actions(
                        self._interceptor.handle_host_raw(line),
                        host_stdout,
                        child_stdin,
                    )
            finally:
                try:
                    child_stdin.close()
                except Exception:
                    pass

        async def pump_child_to_host() -> None:
            while True:
                raw = await child_stdout.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    _log_stderr(f"Dropped malformed JSON line from child '{self.server_name}'.")
                    continue
                await self._dispatch_actions(
                    self._interceptor.handle_server_payload(msg),
                    host_stdout,
                    child_stdin,
                )

        host_task = asyncio.create_task(pump_host_to_child())
        child_task = asyncio.create_task(pump_child_to_host())
        try:
            done, _pending = await asyncio.wait(
                {host_task, child_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if child_task in done:
                if not host_task.done():
                    host_task.cancel()
                    try:
                        await host_task
                    except asyncio.CancelledError:
                        pass
                exc = child_task.exception()
                if exc is not None:
                    raise exc
            else:
                exc = host_task.exception()
                if exc is not None:
                    if not child_task.done():
                        child_task.cancel()
                        try:
                            await child_task
                        except asyncio.CancelledError:
                            pass
                    raise exc
                # Host closed stdin normally: drain queued child responses up to shutdown_timeout.
                try:
                    await asyncio.wait_for(child_task, timeout=self.shutdown_timeout)
                except asyncio.TimeoutError:
                    child_task.cancel()
                    try:
                        await child_task
                    except asyncio.CancelledError:
                        pass
                    if proc.returncode is None:
                        proc.terminate()
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=1.0)
                        except asyncio.TimeoutError:
                            proc.kill()
                            await proc.wait()
        except BaseException:
            for t in (host_task, child_task):
                if not t.done():
                    t.cancel()
                    try:
                        await t
                    except (asyncio.CancelledError, Exception):
                        pass
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            raise
        return await proc.wait()
