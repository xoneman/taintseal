"""In-process Python runtime SDK (TaintSession, @guard_tool, wrap_tool_callable)."""

from __future__ import annotations

import asyncio
import contextvars
import functools
import inspect
import os
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from taintseal.audit import AuditLogger
from taintseal.engine import PolicyEngine
from taintseal.models import (
    CapabilityTag,
    Decision,
    DecisionAction,
    PolicyConfig,
    ProfilePolicy,
    SessionState,
    ToolPolicy,
)
from taintseal.policy import load_policy
from taintseal.state import SessionStateStore

F = TypeVar("F", bound=Callable[..., Any])

_ACTIVE_SESSION: contextvars.ContextVar["TaintSession | None"] = contextvars.ContextVar(
    "taintseal_active_session",
    default=None,
)


class TaintViolationError(PermissionError):
    """Raised when an in-process guarded tool call is blocked by IFC policy."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.reason)
        self.decision = decision
        self.approval_token = decision.approval_token


class TaintSession:
    """Context-var scoped IFC session for sync and async Python agent runtimes."""

    def __init__(
        self,
        policy: PolicyConfig | Path,
        profile: str = "default",
        session_key: str | None = None,
        reset_untrusted_on_new_turn: bool = False,
        *,
        db_path: Path | None = None,
        audit_path: Path | None = None,
        workspace_root: Path | None = None,
        interactive: bool = True,
    ) -> None:
        cfg = load_policy(policy) if isinstance(policy, Path) else policy.model_copy(deep=True)
        ws = workspace_root if workspace_root is not None else (policy.parent if isinstance(policy, Path) else Path.cwd())
        self.profile = profile
        self.reset_untrusted_on_new_turn = reset_untrusted_on_new_turn
        self.store = SessionStateStore(db_path)
        self.audit = AuditLogger(audit_path)
        self.session_key = session_key or f"sdk-{secrets.token_hex(6)}"
        self.engine = PolicyEngine(
            policy=cfg,
            lockfile=None,
            store=self.store,
            audit=self.audit,
            workspace_root=ws.resolve(strict=False),
            interactive=interactive,
        )
        self._ctx_token: contextvars.Token["TaintSession | None"] | None = None

    def state(self) -> SessionState:
        return self.store.get_state(self.session_key)

    def new_trusted_turn(self, reason: str = "new trusted human turn") -> SessionState:
        """Reset Integrity to TRUSTED while preserving Confidentiality."""
        return self.store.reset_integrity(self.session_key, reason=reason)

    def ensure_tool_tags(self, tool_name: str, tags: list[CapabilityTag] | None) -> None:
        if not tags:
            return
        prof = self.engine.policy.profiles.get(self.profile)
        if prof is None:
            prof = ProfilePolicy()
            self.engine.policy.profiles[self.profile] = prof
        if tool_name not in prof.tools:
            prof.tools[tool_name] = ToolPolicy(tags=list(tags))

    def __enter__(self) -> "TaintSession":
        self._ctx_token = _ACTIVE_SESSION.set(self)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._ctx_token is not None:
            _ACTIVE_SESSION.reset(self._ctx_token)
            self._ctx_token = None
        self.store.close()

    async def __aenter__(self) -> "TaintSession":
        return self.__enter__()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.__exit__(exc_type, exc, tb)


def _bind_arguments(fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    try:
        sig = inspect.signature(fn)
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        flat: dict[str, Any] = {}
        for param_name, param in sig.parameters.items():
            if param_name not in bound.arguments:
                continue
            val = bound.arguments[param_name]
            if param.kind == inspect.Parameter.VAR_KEYWORD and isinstance(val, dict):
                for k, v in val.items():
                    flat.setdefault(k, v)
            else:
                flat[param_name] = val
        return flat
    except (TypeError, ValueError):
        return dict(kwargs)


def guard_tool(name: str | None = None, tags: list[CapabilityTag] | None = None) -> Callable[[F], F]:
    """Decorator enforcing deterministic TaintSeal IFC policy on sync or async callables."""

    def _decorator(fn: F) -> F:
        tool_name = name or getattr(fn, "__name__", "tool")

        if asyncio.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
                session = _ACTIVE_SESSION.get()
                if session is None:
                    return await fn(*args, **kwargs)
                session.ensure_tool_tags(tool_name, tags)
                bound = _bind_arguments(fn, args, kwargs)
                decision = session.engine.evaluate_tool_call(
                    session.session_key,
                    session.profile,
                    "python",
                    tool_name,
                    bound,
                    active_pid=os.getpid(),
                )
                if decision.action in (DecisionAction.DENY, DecisionAction.REQUIRE_APPROVAL):
                    raise TaintViolationError(decision)
                result = await fn(*args, **kwargs)
                session.engine.record_tool_result(
                    session.session_key,
                    session.profile,
                    "python",
                    tool_name,
                    bound,
                    result_meta=result,
                    active_pid=os.getpid(),
                )
                return result

            return _async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def _sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            session = _ACTIVE_SESSION.get()
            if session is None:
                return fn(*args, **kwargs)
            session.ensure_tool_tags(tool_name, tags)
            bound = _bind_arguments(fn, args, kwargs)
            decision = session.engine.evaluate_tool_call(
                session.session_key,
                session.profile,
                "python",
                tool_name,
                bound,
                active_pid=os.getpid(),
            )
            if decision.action in (DecisionAction.DENY, DecisionAction.REQUIRE_APPROVAL):
                raise TaintViolationError(decision)
            result = fn(*args, **kwargs)
            session.engine.record_tool_result(
                session.session_key,
                session.profile,
                "python",
                tool_name,
                bound,
                result_meta=result,
                active_pid=os.getpid(),
            )
            return result

        return _sync_wrapper  # type: ignore[return-value]

    return _decorator


def wrap_tool_callable(
    fn: Callable[..., Any],
    name: str | None = None,
    tags: list[CapabilityTag] | None = None,
) -> Callable[..., Any]:
    """Wrap any tool callable (compatible with LangGraph ToolNode / OpenAI Agents SDK)."""
    return guard_tool(name=name, tags=tags)(fn)
