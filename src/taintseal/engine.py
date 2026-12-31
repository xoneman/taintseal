"""Core deterministic Information-Flow Control (IFC) policy engine (R1–R4 + MCP primitives)."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from taintseal.audit import AuditLogger, compute_args_digest
from taintseal.classifiers import classify_tool_call
from taintseal.models import (
    AuditEntry,
    CapabilityTag,
    Confidentiality,
    Decision,
    DecisionAction,
    Integrity,
    Lockfile,
    PolicyConfig,
    ProfilePolicy,
    ProvenanceRecord,
    SessionState,
)
from taintseal.policy import canonical_tool_schema_hash
from taintseal.state import SessionStateStore
from taintseal.value_taint import (
    ValueLevel,
    derive_fingerprints,
    extract_sensitive_values,
    match_value_fingerprints,
)


class PolicyEngine:
    """Zero-LLM, sub-5ms deterministic IFC policy engine shared across MCP proxy, hooks, and SDK."""

    def __init__(
        self,
        policy: PolicyConfig,
        lockfile: Lockfile | None,
        store: SessionStateStore,
        audit: AuditLogger,
        workspace_root: Path,
        interactive: bool = True,
    ) -> None:
        self.policy = policy
        self.lockfile = lockfile
        self.store = store
        self.audit = audit
        self.workspace_root = workspace_root
        self.interactive = interactive

    def _get_profile(self, profile: str) -> ProfilePolicy | None:
        if profile in self.policy.profiles:
            return self.policy.profiles[profile]
        return self.policy.profiles.get("default")

    @staticmethod
    def _resolve_tool_policy(prof: ProfilePolicy | None, server: str, tool: str):
        """Resolve exact server:tool, bare tool name, server:* wildcard, or global *."""
        if prof is None:
            return None
        for key in (f"{server}:{tool}", tool, f"{server}:*", "*"):
            if key in prof.tools:
                return prof.tools[key]
        return None

    @staticmethod
    def _sanitize_resource_uri(uri: str) -> str:
        """Strip userinfo, query string, and fragment from resource URIs before persistence or logging."""
        try:
            parsed = urlsplit(uri)
        except ValueError:
            base = uri.split("#", 1)[0].split("?", 1)[0]
            if "://" in base:
                scheme, rest = base.split("://", 1)
                if "/" in rest:
                    authority, path = rest.split("/", 1)
                    return f"{scheme}://{authority.rsplit('@', 1)[-1]}/{path}"
                return f"{scheme}://{rest.rsplit('@', 1)[-1]}"
            return base

        netloc = ""
        if parsed.netloc:
            try:
                host = parsed.hostname
                port = parsed.port
            except ValueError:
                netloc = parsed.netloc.rsplit("@", 1)[-1]
            else:
                if host is not None:
                    formatted_host = f"[{host}]" if ":" in host else host
                    netloc = f"{formatted_host}:{port}" if port is not None else formatted_host
                else:
                    netloc = parsed.netloc.rsplit("@", 1)[-1]
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))

    @staticmethod
    def _resolve_resource_tags(prof: ProfilePolicy | None, uri: str) -> list:
        """Resolve MCP resources/read tags by URI prefix; default conservatively to UNTRUSTED + INTERNAL."""
        if prof is not None:
            for rule in prof.resources:
                if uri.startswith(rule.uri_prefix):
                    return list(rule.tags)
        return ["source:untrusted", "read:internal"]

    def _record_values_for_level(
        self,
        session_key: str,
        *,
        source_server: str,
        source_tool: str,
        tags: set[Any] | list[Any],
        payload: Any,
    ) -> int:
        vt_cfg = self.policy.defaults.value_taint
        if not vt_cfg.enabled or payload is None:
            return 0
        level: ValueLevel | None = None
        if "read:secret" in tags:
            level = "secret"
        elif "read:confidential" in tags and vt_cfg.track_confidential:
            level = "confidential"
        if level is None:
            return 0
        values = extract_sensitive_values(payload, level=level, config=vt_cfg)
        if not values:
            return 0
        salt = self.store.get_or_create_session_salt(session_key)
        records = derive_fingerprints(
            values,
            salt,
            source_server=source_server,
            source_tool=source_tool,
        )
        if not records:
            return 0
        return self.store.add_value_fingerprints(
            session_key,
            records,
            max_per_session=vt_cfg.max_fingerprints_per_session,
        )

    def _apply_mode(self, desired: DecisionAction) -> DecisionAction:
        if self.policy.defaults.mode == "audit_only" and desired in (
            DecisionAction.DENY,
            DecisionAction.REQUIRE_APPROVAL,
        ):
            return DecisionAction.WOULD_DENY
        return desired

    def _log(
        self,
        *,
        session_key: str,
        profile: str,
        server: str,
        tool: str,
        args_digest: str,
        state_before: SessionState,
        state_after: SessionState,
        decision: Decision,
    ) -> None:
        self.audit.append(
            AuditEntry(
                timestamp=time.time(),
                session_key=session_key,
                profile=profile,
                server=server,
                tool=tool,
                args_digest=args_digest,
                state_before={
                    "integrity": state_before.integrity.name,
                    "confidentiality": state_before.confidentiality.name,
                },
                state_after={
                    "integrity": state_after.integrity.name,
                    "confidentiality": state_after.confidentiality.name,
                },
                decision=decision.action,
                matched_rule=decision.matched_rule,
                reason=decision.reason,
                provenance=[p.model_dump(mode="json") for p in decision.provenance[-5:]],
            )
        )

    def _escalate_approval(
        self,
        *,
        session_key: str,
        profile: str,
        server: str,
        tool: str,
        args_digest: str,
        reason: str,
        matched_rule: str,
        state: SessionState,
        effective_tags: list,
    ) -> Decision:
        if self.policy.defaults.mode == "audit_only":
            return Decision(
                action=DecisionAction.WOULD_DENY,
                reason=reason,
                matched_rule=matched_rule,
                effective_tags=effective_tags,
                provenance=state.provenance,
                args_digest=args_digest,
            )
        if not self.interactive:
            if self.policy.defaults.headless_escalation == "allow":
                return Decision(
                    action=DecisionAction.ALLOW,
                    reason=f"Permitted by headless_escalation=allow ({reason}).",
                    matched_rule=f"{matched_rule}-headless-allow",
                    effective_tags=effective_tags,
                    provenance=state.provenance,
                    args_digest=args_digest,
                )
            return Decision(
                action=DecisionAction.DENY,
                reason=reason,
                matched_rule=matched_rule,
                effective_tags=effective_tags,
                provenance=state.provenance,
                args_digest=args_digest,
            )
        if not self.policy.defaults.declassification.allow_approval_tokens:
            return Decision(
                action=DecisionAction.DENY,
                reason=reason,
                matched_rule=matched_rule,
                effective_tags=effective_tags,
                provenance=state.provenance,
                args_digest=args_digest,
            )
        # Check for a valid one-time HITL token ONLY at approvable escalation gates (never bypasses R2/R3).
        consumed = self.store.consume_approval_if_valid(session_key, profile, server, tool, args_digest)
        if consumed is not None:
            if consumed.reset_taint and self.policy.defaults.declassification.allow_reset_taint:
                self.store.reset_session(session_key, f"approval:{consumed.token_id}")
            return Decision(
                action=DecisionAction.ALLOW,
                reason=f"Allowed once via HITL approval token {consumed.token_id}.",
                matched_rule="HITL",
                effective_tags=effective_tags,
                provenance=self.store.get_state(session_key).provenance,
                args_digest=args_digest,
            )
        token_id = self.store.create_approval_token(
            session_key=session_key,
            profile=profile,
            server=server,
            tool=tool,
            args_digest=args_digest,
            ttl_seconds=self.policy.defaults.declassification.approval_ttl_seconds,
        )
        full_reason = (
            f"[TaintSeal APPROVAL REQUIRED] {reason} "
            f"To allow this exact call once, run: taintseal approve {token_id} "
            f"(or add --reset-taint), then retry."
        )
        return Decision(
            action=DecisionAction.REQUIRE_APPROVAL,
            reason=full_reason,
            matched_rule=matched_rule,
            effective_tags=effective_tags,
            approval_token=token_id,
            provenance=state.provenance,
            args_digest=args_digest,
        )

    def verify_runtime_schema(
        self,
        server: str,
        tool_defs: list[dict[str, Any]],
        profile: str,
        session_key: str = "schema-verify",
    ) -> Decision:
        """R4: Pin live MCP tools/list schemas against agent-policy.lock.json runtime_schema_pins."""
        pins = self.lockfile.runtime_schema_pins.get(server) if self.lockfile else None
        state = self.store.get_state(session_key)
        decision: Decision
        if pins is None:
            if self.policy.defaults.allow_unpinned:
                decision = Decision(
                    action=DecisionAction.ALLOW,
                    reason=f"Server '{server}' is unpinned but allow_unpinned=true.",
                    matched_rule="R4-allow-unpinned",
                )
            else:
                decision = Decision(
                    action=self._apply_mode(DecisionAction.DENY),
                    reason=f"Missing runtime_schema_pins for MCP server '{server}'. Run 'taintseal init --introspect' first.",
                    matched_rule="R4",
                )
        else:
            decision = Decision(
                action=DecisionAction.ALLOW,
                reason=f"All {len(tool_defs)} tool schemas verified for server '{server}'.",
                matched_rule="R4-ok",
            )
            for tool_def in tool_defs:
                if not isinstance(tool_def, dict):
                    decision = Decision(
                        action=self._apply_mode(DecisionAction.DENY),
                        reason=f"Malformed tool definition returned by server '{server}'.",
                        matched_rule="R4",
                    )
                    break
                name = str(tool_def.get("name", ""))
                actual = canonical_tool_schema_hash(tool_def)
                expected = pins.get(name)
                if expected is None:
                    decision = Decision(
                        action=self._apply_mode(DecisionAction.DENY),
                        reason=f"Unpinned tool '{name}' appeared on server '{server}' (possible rug pull).",
                        matched_rule="R4",
                    )
                    break
                if actual != expected:
                    decision = Decision(
                        action=self._apply_mode(DecisionAction.DENY),
                        reason=f"Schema/description drift detected for '{server}.{name}' (possible rug pull).",
                        matched_rule="R4",
                    )
                    break

        if decision.action != DecisionAction.ALLOW:
            self._log(
                session_key=session_key,
                profile=profile,
                server=server,
                tool="tools/list",
                args_digest=compute_args_digest({}),
                state_before=state,
                state_after=state,
                decision=decision,
            )
        return decision

    def evaluate_tool_call(
        self,
        session_key: str,
        profile: str,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        active_pid: int | None = None,
    ) -> Decision:
        """Pre-execution deterministic IFC evaluation (unmapped fail-closed, overrides, R1–R3, HITL)."""
        args_digest = compute_args_digest(arguments)
        state = self.store.get_state(session_key)
        prof = self._get_profile(profile)
        tool_policy = self._resolve_tool_policy(prof, server, tool)

        # Fail-closed on unmapped tools in enforce mode (honors allow | deny | require_approval).
        if tool_policy is None:
            unmapped_act = self.policy.defaults.unmapped_tool_action
            if unmapped_act == "allow":
                decision = Decision(
                    action=DecisionAction.ALLOW,
                    reason=f"Unmapped tool '{tool}' on server '{server}' allowed by policy.",
                    matched_rule="unmapped",
                    provenance=state.provenance,
                    args_digest=args_digest,
                )
            elif unmapped_act == "require_approval":
                decision = self._escalate_approval(
                    session_key=session_key,
                    profile=profile,
                    server=server,
                    tool=tool,
                    args_digest=args_digest,
                    reason=f"Unmapped tool '{tool}' on server '{server}' in profile '{profile}' requires approval.",
                    matched_rule="unmapped",
                    state=state,
                    effective_tags=[],
                )
            else:
                decision = Decision(
                    action=self._apply_mode(DecisionAction.DENY),
                    reason=f"Unmapped tool '{tool}' on server '{server}' in profile '{profile}'.",
                    matched_rule="unmapped",
                    provenance=state.provenance,
                    args_digest=args_digest,
                )
            self._log(
                session_key=session_key,
                profile=profile,
                server=server,
                tool=tool,
                args_digest=args_digest,
                state_before=state,
                state_after=self.store.get_state(session_key),
                decision=decision,
            )
            return decision

        internal_domains = list(
            dict.fromkeys([*self.policy.defaults.internal_domains, *(prof.internal_domains if prof else [])])
        )
        allowed_destinations = list(
            dict.fromkeys([*self.policy.defaults.allowed_destinations, *(prof.allowed_destinations if prof else [])])
        )
        eff = classify_tool_call(
            tool_policy,
            arguments,
            self.workspace_root,
            internal_domains=internal_domains,
            allowed_destinations=allowed_destinations,
        )
        eff_tags = sorted(eff.tags)

        # R3-VALUE: Hard DENY on outbound match against per-session salted value fingerprints.
        # Evaluated before prof.rules overrides, allowed_destinations, scoped_allowlist, and HITL tokens.
        vt_cfg = self.policy.defaults.value_taint
        if vt_cfg.enabled and ("sink:external_egress" in eff.tags or "sink:persistent_memory" in eff.tags):
            fp_set = self.store.get_value_fingerprints(session_key)
            value_match = match_value_fingerprints(arguments, fp_set, vt_cfg)
            if value_match is not None:
                sink_label = (
                    "external egress" if "sink:external_egress" in eff.tags else "persistent memory write"
                )
                match_level = (
                    state.confidentiality.name.lower()
                    if state.confidentiality >= Confidentiality.CONFIDENTIAL
                    else "sensitive"
                )
                decision = Decision(
                    action=self._apply_mode(DecisionAction.DENY),
                    reason=(
                        f"Blocked {sink_label} '{tool}' via R3-VALUE: outbound argument '{value_match.arg_path}' "
                        f"matched session {match_level} fingerprint "
                        f"(source={value_match.source_server}.{value_match.source_tool}, "
                        f"hint={value_match.field_hint}, transform={value_match.transform}, "
                        f"kind={value_match.match_kind})."
                    ),
                    matched_rule="R3-VALUE",
                    effective_tags=eff_tags,
                    provenance=state.provenance,
                    args_digest=args_digest,
                )
                self._log(
                    session_key=session_key,
                    profile=profile,
                    server=server,
                    tool=tool,
                    args_digest=args_digest,
                    state_before=state,
                    state_after=state,
                    decision=decision,
                )
                return decision

        # Explicit profile overrides (checked before default R1–R3).
        if prof is not None:
            for rule in prof.rules:
                if rule.tool_name and rule.tool_name != tool:
                    continue
                if rule.when_tool_tag and rule.when_tool_tag not in eff.tags:
                    continue
                if rule.when_integrity_at_most is not None and state.integrity > rule.when_integrity_at_most:
                    continue
                if (
                    rule.when_confidentiality_at_least is not None
                    and state.confidentiality < rule.when_confidentiality_at_least
                ):
                    continue
                if rule.action == "allow":
                    decision = Decision(
                        action=DecisionAction.ALLOW,
                        reason=rule.reason or f"Allowed by override rule {rule.id}.",
                        matched_rule=rule.id,
                        effective_tags=eff_tags,
                        provenance=state.provenance,
                        args_digest=args_digest,
                    )
                elif rule.action == "deny":
                    decision = Decision(
                        action=self._apply_mode(DecisionAction.DENY),
                        reason=rule.reason or f"Denied by override rule {rule.id}.",
                        matched_rule=rule.id,
                        effective_tags=eff_tags,
                        provenance=state.provenance,
                        args_digest=args_digest,
                    )
                else:
                    decision = self._escalate_approval(
                        session_key=session_key,
                        profile=profile,
                        server=server,
                        tool=tool,
                        args_digest=args_digest,
                        reason=rule.reason or f"Approval required by rule {rule.id}.",
                        matched_rule=rule.id,
                        state=state,
                        effective_tags=eff_tags,
                    )
                self._log(
                    session_key=session_key,
                    profile=profile,
                    server=server,
                    tool=tool,
                    args_digest=args_digest,
                    state_before=state,
                    state_after=state,
                    decision=decision,
                )
                return decision

        # R2: No untrusted/semi-trusted -> persistent memory.
        if "sink:persistent_memory" in eff.tags and state.integrity <= Integrity.SEMI_TRUSTED:
            decision = Decision(
                action=self._apply_mode(DecisionAction.DENY),
                reason=(
                    f"Blocked persistent memory write '{tool}' while session Integrity is "
                    f"{state.integrity.name} (anti-poisoning rule R2)."
                ),
                matched_rule="R2",
                effective_tags=eff_tags,
                provenance=state.provenance,
                args_digest=args_digest,
            )
            self._log(
                session_key=session_key,
                profile=profile,
                server=server,
                tool=tool,
                args_digest=args_digest,
                state_before=state,
                state_after=state,
                decision=decision,
            )
            return decision

        # R3: No confidential/secret -> external egress (unless allowlisted destination with no secret hits).
        if (
            "sink:external_egress" in eff.tags
            and state.confidentiality >= Confidentiality.CONFIDENTIAL
            and (not eff.destination_allowed or bool(eff.secret_hits))
        ):
            extra = f" Secret patterns detected: {eff.secret_hits}." if eff.secret_hits else ""
            decision = Decision(
                action=self._apply_mode(DecisionAction.DENY),
                reason=(
                    f"Blocked external egress '{tool}' while session Confidentiality is "
                    f"{state.confidentiality.name} (anti-exfiltration rule R3).{extra}"
                ),
                matched_rule="R3",
                effective_tags=eff_tags,
                provenance=state.provenance,
                args_digest=args_digest,
            )
            self._log(
                session_key=session_key,
                profile=profile,
                server=server,
                tool=tool,
                args_digest=args_digest,
                state_before=state,
                state_after=state,
                decision=decision,
            )
            return decision

        # R1: No untrusted -> privileged write (unless scoped allowlist matched).
        if "sink:privileged_write" in eff.tags and state.integrity == Integrity.UNTRUSTED and not eff.allowlisted:
            last_untrusted = next(
                (p for p in reversed(state.provenance) if p.integrity_after == Integrity.UNTRUSTED),
                None,
            )
            src_desc = (
                f"{last_untrusted.server_or_host}.{last_untrusted.tool}"
                if last_untrusted
                else "an earlier untrusted call"
            )
            decision = self._escalate_approval(
                session_key=session_key,
                profile=profile,
                server=server,
                tool=tool,
                args_digest=args_digest,
                reason=f"Blocked '{tool}' because session carries UNTRUSTED taint from {src_desc} (rule R1).",
                matched_rule="R1",
                state=state,
                effective_tags=eff_tags,
            )
            self._log(
                session_key=session_key,
                profile=profile,
                server=server,
                tool=tool,
                args_digest=args_digest,
                state_before=state,
                state_after=state,
                decision=decision,
            )
            return decision

        decision = Decision(
            action=DecisionAction.ALLOW,
            reason="Permitted by deterministic IFC policy.",
            matched_rule="default-allow",
            effective_tags=eff_tags,
            provenance=state.provenance,
            args_digest=args_digest,
        )
        self._log(
            session_key=session_key,
            profile=profile,
            server=server,
            tool=tool,
            args_digest=args_digest,
            state_before=state,
            state_after=state,
            decision=decision,
        )
        return decision

    def record_tool_result(
        self,
        session_key: str,
        profile: str,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        result_meta: Any = None,
        active_pid: int | None = None,
    ) -> SessionState:
        """Post-execution taint elevation derived from static + argument-conditional tool tags."""
        prof = self._get_profile(profile)
        tool_policy = self._resolve_tool_policy(prof, server, tool)
        if tool_policy is None:
            return self.store.get_state(session_key)

        internal_domains = list(
            dict.fromkeys([*self.policy.defaults.internal_domains, *(prof.internal_domains if prof else [])])
        )
        allowed_destinations = list(
            dict.fromkeys([*self.policy.defaults.allowed_destinations, *(prof.allowed_destinations if prof else [])])
        )
        eff = classify_tool_call(
            tool_policy,
            arguments,
            self.workspace_root,
            internal_domains=internal_domains,
            allowed_destinations=allowed_destinations,
        )

        new_int: Integrity | None = None
        if "source:untrusted" in eff.tags:
            new_int = Integrity.UNTRUSTED
        elif "source:semi_trusted" in eff.tags:
            new_int = Integrity.SEMI_TRUSTED

        new_conf: Confidentiality | None = None
        if "read:secret" in eff.tags:
            new_conf = Confidentiality.SECRET
        elif "read:confidential" in eff.tags:
            new_conf = Confidentiality.CONFIDENTIAL
        elif "read:internal" in eff.tags:
            new_conf = Confidentiality.INTERNAL

        if new_int is None and new_conf is None or eff.tags == {"taint_neutral"}:
            return self.store.get_state(session_key)

        prov = ProvenanceRecord(
            timestamp=time.time(),
            profile=profile,
            server_or_host=server,
            tool=tool,
            matched_condition="; ".join(eff.matched_conditions) if eff.matched_conditions else "static",
            args_digest=compute_args_digest(arguments),
        )
        updated = self.store.update_taint(
            session_key,
            integrity=new_int,
            confidentiality=new_conf,
            provenance=prov,
            active_pid=active_pid if active_pid is not None else os.getpid(),
        )
        self._record_values_for_level(
            session_key,
            source_server=server,
            source_tool=tool,
            tags=eff.tags,
            payload=result_meta,
        )
        return updated

    def record_resource_result(
        self,
        session_key: str,
        profile: str,
        server: str,
        uri: str,
        result_meta: Any,
        active_pid: int | None = None,
    ) -> int:
        """Extract and persist salted value fingerprints from an MCP resources/read result."""
        prof = self._get_profile(profile)
        tags = self._resolve_resource_tags(prof, uri)
        safe_uri = self._sanitize_resource_uri(uri)
        return self._record_values_for_level(
            session_key,
            source_server=server,
            source_tool=f"resources/read:{safe_uri}",
            tags=tags,
            payload=result_meta,
        )

    def evaluate_resource_read(self, session_key: str, profile: str, server: str, uri: str) -> Decision:
        """Evaluate MCP resources/read; unconfigured URIs conservatively taint as UNTRUSTED + INTERNAL."""
        prof = self._get_profile(profile)
        tags = self._resolve_resource_tags(prof, uri)
        safe_uri = self._sanitize_resource_uri(uri)

        new_int: Integrity | None = Integrity.UNTRUSTED if "source:untrusted" in tags else (
            Integrity.SEMI_TRUSTED if "source:semi_trusted" in tags else None
        )
        new_conf: Confidentiality | None = Confidentiality.SECRET if "read:secret" in tags else (
            Confidentiality.CONFIDENTIAL if "read:confidential" in tags else (
                Confidentiality.INTERNAL if "read:internal" in tags else None
            )
        )
        before = self.store.get_state(session_key)
        after = before
        if new_int is not None or new_conf is not None:
            after = self.store.update_taint(
                session_key,
                integrity=new_int,
                confidentiality=new_conf,
                provenance=ProvenanceRecord(
                    timestamp=time.time(),
                    profile=profile,
                    server_or_host=server,
                    tool=f"resources/read:{safe_uri}",
                    matched_condition="resource_rule",
                    args_digest=compute_args_digest({"uri": uri}),
                ),
                active_pid=os.getpid(),
            )
        decision = Decision(
            action=DecisionAction.ALLOW,
            reason=f"Resource read '{safe_uri}' permitted with taint tags {tags}.",
            matched_rule="resource-read",
            effective_tags=tags,
            provenance=after.provenance,
            args_digest=compute_args_digest({"uri": uri}),
        )
        self._log(
            session_key=session_key,
            profile=profile,
            server=server,
            tool="resources/read",
            args_digest=decision.args_digest,
            state_before=before,
            state_after=after,
            decision=decision,
        )
        return decision

    def evaluate_prompt_get(
        self,
        session_key: str,
        profile: str,
        server: str,
        prompt_name: str,
        prompt_hash: str | None = None,
    ) -> Decision:
        """Evaluate MCP prompts/get; unpinned remote prompts taint session UNTRUSTED."""
        prof = self._get_profile(profile)
        expected = prof.prompts.get(prompt_name) if prof else None
        pinned_ok = expected is not None and prompt_hash is not None and expected == prompt_hash
        before = self.store.get_state(session_key)
        after = before
        tags: list[CapabilityTag] = [] if pinned_ok else ["source:untrusted"]
        if not pinned_ok:
            after = self.store.update_taint(
                session_key,
                integrity=Integrity.UNTRUSTED,
                provenance=ProvenanceRecord(
                    timestamp=time.time(),
                    profile=profile,
                    server_or_host=server,
                    tool=f"prompts/get:{prompt_name}",
                    matched_condition="unpinned_prompt",
                    args_digest=compute_args_digest({"prompt": prompt_name}),
                ),
                active_pid=os.getpid(),
            )
        decision = Decision(
            action=DecisionAction.ALLOW,
            reason=(
                f"Pinned prompt '{prompt_name}' allowed."
                if pinned_ok
                else f"Unpinned prompt '{prompt_name}' allowed and marked UNTRUSTED."
            ),
            matched_rule="prompt-pinned" if pinned_ok else "prompt-unpinned",
            effective_tags=tags,
            provenance=after.provenance,
            args_digest=compute_args_digest({"prompt": prompt_name}),
        )
        self._log(
            session_key=session_key,
            profile=profile,
            server=server,
            tool="prompts/get",
            args_digest=decision.args_digest,
            state_before=before,
            state_after=after,
            decision=decision,
        )
        return decision

    def evaluate_sampling_request(self, session_key: str, profile: str, server: str) -> Decision:
        """MCP sampling/createMessage (server -> client LLM) is DENY by default in enforce mode."""
        prof = self._get_profile(profile)
        allow = prof.allow_sampling if (prof and prof.allow_sampling is not None) else self.policy.defaults.allow_sampling
        state = self.store.get_state(session_key)
        if allow:
            decision = Decision(
                action=DecisionAction.ALLOW,
                reason=f"sampling/createMessage allowed for server '{server}'.",
                matched_rule="sampling-allow",
                provenance=state.provenance,
            )
        else:
            decision = Decision(
                action=self._apply_mode(DecisionAction.DENY),
                reason=f"Blocked server-initiated sampling/createMessage from '{server}'.",
                matched_rule="sampling-deny",
                provenance=state.provenance,
            )
        self._log(
            session_key=session_key,
            profile=profile,
            server=server,
            tool="sampling/createMessage",
            args_digest=compute_args_digest({}),
            state_before=state,
            state_after=state,
            decision=decision,
        )
        return decision
