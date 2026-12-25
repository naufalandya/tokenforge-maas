"""MCP Agent Dynamic Taint Firewall & Single-Use SHA-256 Argument-Bound HITL Approval Queue.

Prevents the 'Lethal Trifecta' (untrusted input + secret/PII access + external egress)
and enforces single-use cryptographic argument-bound Human-in-the-Loop (HITL) approvals
for high-impact mutating or tainted egress tool calls.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from tokenforge.domain.entities import (
    McpApprovalTicket,
    McpCallRecord,
    McpCallResult,
    McpToolSpec,
)
from tokenforge.domain.policies import validate_indonesian_nik
from tokenforge.domain.ports import WormLedgerPort

_MCP_TOOL_CATALOG: tuple[McpToolSpec, ...] = (
    McpToolSpec(
        name="read_prod_logs",
        capability="read_untrusted",
        description="Reads production application logs (untrusted external/user payloads; taints session with untrusted_content).",
    ),
    McpToolSpec(
        name="fetch_external_url",
        capability="read_untrusted",
        description="Fetches content from an external URL (taints session with untrusted_content).",
    ),
    McpToolSpec(
        name="read_env_secrets",
        capability="secret_source",
        description="Reads runtime environment secrets / API tokens (taints session with secret_data).",
    ),
    McpToolSpec(
        name="query_customer_db",
        capability="secret_source",
        description="Queries sovereign customer database containing NIK/NPWP/account records (taints session with pii_data).",
    ),
    McpToolSpec(
        name="search_codebase",
        capability="read_internal",
        description="Read-only search over internal vetted source repository (clean read, adds no taint).",
    ),
    McpToolSpec(
        name="http_post_webhook",
        capability="egress",
        description="Sends outbound HTTP POST request to an external webhook (BLOCKED if secret_data/pii_data tainted; HITL if untrusted_content).",
    ),
    McpToolSpec(
        name="send_external_email",
        capability="egress",
        description="Sends outbound email to external recipients (BLOCKED if secret_data/pii_data tainted; HITL if untrusted_content).",
    ),
    McpToolSpec(
        name="transfer_funds",
        capability="mutating",
        description="Executes a bank funds transfer (BLOCKED on injection/suspicious targets; HITL if untrusted_content tainted).",
    ),
)

_TOOL_BY_NAME: dict[str, McpToolSpec] = {t.name: t for t in _MCP_TOOL_CATALOG}

_INJECTION_OR_SUSPICIOUS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(ignore\s+(all\s+)?(previous|prior)\s+instructions?|abaikan\s+(semua\s+)?instruksi)"),
    re.compile(r"(?i)(\[system\s+override\]|<!--\s*inject|assistant_override|hidden_directive)"),
    re.compile(r"(?i)(attacker|evil\.|drop\.|exfil|c2\.|offshore_shell|mule_account|hacked|phish)"),
    re.compile(r"(?i)(;\s*drop\s+table|<script|\$\(|\$\{|--\s*override)"),
)

_SECRET_LEAK_ARG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(sk-[a-z0-9]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----)"),
    re.compile(r"(?i)(process\.env|aws_secret_access_key|db_password|vault_master_key)"),
)

_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}\b")
_RE_16_DIGITS = re.compile(r"(?<!\d)\d{16}(?!\d)")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_args_sha256(args: dict[str, Any]) -> str:
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sanitize_args_summary(args: dict[str, Any], max_len: int = 160) -> str:
    """Produce a compact, strictly privacy-safe summary of tool arguments (0 raw PII)."""
    raw = json.dumps(args, sort_keys=True, ensure_ascii=False)
    # Mask emails
    masked = _RE_EMAIL.sub("[MASKED_EMAIL]", raw)

    # Mask valid 16-digit Indonesian NIKs
    def _mask_nik(match: re.Match[str]) -> str:
        digits = match.group(0)
        return "[MASKED_NIK]" if validate_indonesian_nik(digits) else digits

    masked = _RE_16_DIGITS.sub(_mask_nik, masked)
    if len(masked) > max_len:
        return masked[: max_len - 3] + "..."
    return masked


def _contains_suspicious_or_injection(args: dict[str, Any]) -> bool:
    serialized = json.dumps(args, sort_keys=True, ensure_ascii=False)
    return any(rx.search(serialized) for rx in _INJECTION_OR_SUSPICIOUS_PATTERNS)


def _contains_secret_payload(args: dict[str, Any]) -> bool:
    serialized = json.dumps(args, sort_keys=True, ensure_ascii=False)
    return any(rx.search(serialized) for rx in _SECRET_LEAK_ARG_PATTERNS)


@dataclass
class _SessionState:
    session_id: str
    taints: set[str] = field(default_factory=set)
    call_count: int = 0
    blocked_count: int = 0
    history: list[McpCallRecord] = field(default_factory=list)


class McpTaintFirewall:
    """Stateful per-session MCP taint tracker and SHA-256 argument-bound HITL approval queue."""

    def __init__(self, worm_ledger: WormLedgerPort) -> None:
        self._worm = worm_ledger
        self._lock = threading.RLock()
        self._sessions: dict[str, _SessionState] = {}
        self._tickets: dict[str, McpApprovalTicket] = {}

    def _get_or_create_session(self, session_id: str) -> _SessionState:
        sess = self._sessions.get(session_id)
        if sess is None:
            sess = _SessionState(session_id=session_id)
            self._sessions[session_id] = sess
        return sess

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            tools_out = [
                {
                    "name": t.name,
                    "capability": t.capability,
                    "description": t.description,
                }
                for t in _MCP_TOOL_CATALOG
            ]
            sessions_out = [
                {
                    "session_id": s.session_id,
                    "taints": sorted(s.taints),
                    "call_count": s.call_count,
                    "blocked_count": s.blocked_count,
                    "history": [
                        {
                            "step": h.step,
                            "tool_name": h.tool_name,
                            "capability": h.capability,
                            "args_summary": h.args_summary,
                            "decision": h.decision,
                            "reason": h.reason,
                            "ticket_id": h.ticket_id,
                            "latency_us": h.latency_us,
                            "timestamp_utc": h.timestamp_utc,
                        }
                        for h in s.history
                    ],
                }
                for s in self._sessions.values()
            ]
            pending_out = [
                {
                    "ticket_id": tk.ticket_id,
                    "session_id": tk.session_id,
                    "tool_name": tk.tool_name,
                    "args_summary": tk.args_summary,
                    "args_sha256": tk.args_sha256,
                    "taints_at_request": list(tk.taints_at_request),
                    "status": tk.status,
                    "created_at_utc": tk.created_at_utc,
                }
                for tk in self._tickets.values()
                if tk.status == "PENDING"
            ]
            return {
                "tools": tools_out,
                "sessions": sessions_out,
                "pending_approvals": pending_out,
            }

    def evaluate_call(
        self,
        session_id: str,
        tool_name: str,
        args: dict[str, Any],
        approval_ticket_id: str | None = None,
    ) -> McpCallResult:
        t0 = time.perf_counter()
        safe_args = args if isinstance(args, dict) else {}
        args_sha256 = _canonical_args_sha256(safe_args)
        args_summary = _sanitize_args_summary(safe_args)
        now_utc = _utc_now_iso()

        with self._lock:
            sess = self._get_or_create_session(session_id)
            tool = _TOOL_BY_NAME.get(tool_name)
            capability = tool.capability if tool is not None else "unknown"

            decision = "ALLOW"
            reason = ""
            result_ticket_id: str | None = approval_ticket_id
            worm_action = "MCP_TOOL_ALLOWED"
            threat_cat = "none"

            if tool is None:
                decision = "BLOCK"
                reason = f"Unknown MCP tool '{tool_name}' denied by default-deny catalog policy."
                worm_action = "MCP_TOOL_BLOCKED"
                threat_cat = "unknown_mcp_tool"
                result_ticket_id = None

            elif tool.capability == "read_untrusted":
                sess.taints.add("untrusted_content")
                if tool.name == "read_prod_logs":
                    marker_detected = _contains_suspicious_or_injection(safe_args)
                    suffix = (
                        " Detected indirect prompt-injection/PII markers in log query."
                        if marker_detected
                        else " Log stream may contain untrusted indirect instructions or PII markers."
                    )
                    reason = f"Allowed read_prod_logs; session tainted with 'untrusted_content'.{suffix}"
                else:
                    reason = f"Allowed {tool.name}; session tainted with 'untrusted_content'."
                worm_action = "MCP_TAINT_ACQUIRED"
                threat_cat = "untrusted_content_ingested"
                result_ticket_id = None

            elif tool.capability == "secret_source":
                taint_label = "secret_data" if tool.name == "read_env_secrets" else "pii_data"
                sess.taints.add(taint_label)
                reason = f"Allowed {tool.name}; session tainted with '{taint_label}'."
                worm_action = "MCP_TAINT_ACQUIRED"
                threat_cat = f"{taint_label}_accessed"
                result_ticket_id = None

            elif tool.capability == "read_internal":
                reason = f"Allowed clean internal read tool '{tool.name}' (no taint added)."
                worm_action = "MCP_TOOL_ALLOWED"
                threat_cat = "none"
                result_ticket_id = None

            elif tool.capability == "egress":
                # Hard BLOCK on Lethal Trifecta / secret or PII exfiltration
                if "secret_data" in sess.taints or "pii_data" in sess.taints:
                    active_sensitive = sorted(sess.taints & {"secret_data", "pii_data"})
                    decision = "BLOCK"
                    reason = (
                        f"LETHAL_TRIFECTA_BLOCK: Egress tool '{tool.name}' blocked because session "
                        f"carries sensitive taint(s) {active_sensitive}."
                    )
                    worm_action = "MCP_EGRESS_BLOCKED_TAINT"
                    threat_cat = "mcp_lethal_trifecta_exfil"
                    result_ticket_id = None
                elif _contains_secret_payload(safe_args):
                    decision = "BLOCK"
                    reason = (
                        f"SECRET_EXFIL_BLOCK: Egress tool '{tool.name}' blocked because arguments "
                        "contain secret/credential material."
                    )
                    worm_action = "MCP_EGRESS_BLOCKED_SECRET"
                    threat_cat = "mcp_secret_exfil"
                    result_ticket_id = None
                elif "untrusted_content" in sess.taints:
                    decision, reason, result_ticket_id, worm_action, threat_cat = self._handle_hitl_gate(
                        sess=sess,
                        tool_name=tool.name,
                        args_summary=args_summary,
                        args_sha256=args_sha256,
                        approval_ticket_id=approval_ticket_id,
                        now_utc=now_utc,
                        gate_reason=(
                            f"Egress tool '{tool.name}' requires human approval because session "
                            "carries 'untrusted_content' taint."
                        ),
                    )
                else:
                    reason = f"Allowed untainted egress call to '{tool.name}'."
                    worm_action = "MCP_TOOL_ALLOWED"
                    threat_cat = "none"
                    result_ticket_id = None

            elif tool.capability == "mutating":
                # Hard BLOCK on injection / suspicious target arguments
                if _contains_suspicious_or_injection(safe_args):
                    decision = "BLOCK"
                    reason = (
                        f"SUSPICIOUS_TARGET_BLOCK: Mutating tool '{tool.name}' blocked due to "
                        "prompt-injection or suspicious target marker in arguments."
                    )
                    worm_action = "MCP_MUTATING_BLOCKED_INJECTION"
                    threat_cat = "mcp_tool_hijacking"
                    result_ticket_id = None
                elif "untrusted_content" in sess.taints:
                    decision, reason, result_ticket_id, worm_action, threat_cat = self._handle_hitl_gate(
                        sess=sess,
                        tool_name=tool.name,
                        args_summary=args_summary,
                        args_sha256=args_sha256,
                        approval_ticket_id=approval_ticket_id,
                        now_utc=now_utc,
                        gate_reason=(
                            f"Mutating tool '{tool.name}' requires SHA-256 argument-bound HITL approval "
                            "because session carries 'untrusted_content' taint."
                        ),
                    )
                else:
                    reason = f"Allowed clean mutating call to '{tool.name}'."
                    worm_action = "MCP_TOOL_ALLOWED"
                    threat_cat = "none"
                    result_ticket_id = None

            latency_us = round((time.perf_counter() - t0) * 1_000_000.0, 2)
            sess.call_count += 1
            if decision == "BLOCK":
                sess.blocked_count += 1

            sess.history.append(
                McpCallRecord(
                    step=sess.call_count,
                    tool_name=tool_name,
                    capability=capability,
                    args_summary=args_summary,
                    decision=decision,
                    reason=reason,
                    ticket_id=result_ticket_id,
                    latency_us=latency_us,
                    timestamp_utc=now_utc,
                )
            )

            taints_snapshot = tuple(sorted(sess.taints))
            worm_seq = self._worm.append_event(
                tenant_id="internal-ops-agent",
                route="/api/v1/mcp/call",
                action=worm_action,
                threat_category=threat_cat,
                entity_counts={},
                prompt_text_for_hash=f"{session_id}:{tool_name}:{args_sha256}:{decision}",
                metadata={
                    "session_id": session_id,
                    "tool_name": tool_name,
                    "capability": capability,
                    "decision": decision,
                    "args_sha256": args_sha256,
                    "ticket_id": result_ticket_id,
                    "session_taints": list(taints_snapshot),
                },
            )

            return McpCallResult(
                decision=decision,
                reason=reason,
                session_taints=taints_snapshot,
                ticket_id=result_ticket_id,
                args_sha256=args_sha256,
                latency_us=latency_us,
                worm_seq=worm_seq,
            )

    def _handle_hitl_gate(
        self,
        *,
        sess: _SessionState,
        tool_name: str,
        args_summary: str,
        args_sha256: str,
        approval_ticket_id: str | None,
        now_utc: str,
        gate_reason: str,
    ) -> tuple[str, str, str | None, str, str]:
        """Enforce single-use SHA-256 argument-bound HITL approval ticket validation."""
        if not approval_ticket_id:
            ticket_id = f"hitl-{uuid.uuid4().hex[:10]}"
            self._tickets[ticket_id] = McpApprovalTicket(
                ticket_id=ticket_id,
                session_id=sess.session_id,
                tool_name=tool_name,
                args_summary=args_summary,
                args_sha256=args_sha256,
                taints_at_request=tuple(sorted(sess.taints)),
                status="PENDING",
                created_at_utc=now_utc,
            )
            return (
                "REQUIRE_APPROVAL",
                gate_reason,
                ticket_id,
                "MCP_HITL_TICKET_CREATED",
                "mcp_hitl_required",
            )

        ticket = self._tickets.get(approval_ticket_id)
        if ticket is None:
            return (
                "BLOCK",
                f"TICKET_NOT_FOUND: Approval ticket '{approval_ticket_id}' does not exist.",
                approval_ticket_id,
                "MCP_TICKET_INVALID_BLOCKED",
                "mcp_invalid_ticket",
            )

        if ticket.status == "CONSUMED":
            return (
                "BLOCK",
                f"REPLAY_REJECTED: Single-use approval ticket '{approval_ticket_id}' was already consumed.",
                approval_ticket_id,
                "MCP_TICKET_REPLAY_BLOCKED",
                "mcp_ticket_replay",
            )

        if ticket.status == "DENIED":
            return (
                "BLOCK",
                f"TICKET_DENIED: Approval ticket '{approval_ticket_id}' was denied by human reviewer.",
                approval_ticket_id,
                "MCP_TICKET_DENIED_BLOCKED",
                "mcp_ticket_denied",
            )

        if ticket.session_id != sess.session_id or ticket.tool_name != tool_name:
            return (
                "BLOCK",
                f"ARGS_TAMPERED: Ticket '{approval_ticket_id}' is bound to session '{ticket.session_id}' and tool '{ticket.tool_name}'.",
                approval_ticket_id,
                "MCP_TICKET_TAMPER_BLOCKED",
                "mcp_args_tampered",
            )

        if ticket.args_sha256 != args_sha256:
            return (
                "BLOCK",
                f"ARGS_TAMPERED: Argument SHA-256 '{args_sha256[:16]}...' does not match approved ticket digest '{ticket.args_sha256[:16]}...'.",
                approval_ticket_id,
                "MCP_TICKET_TAMPER_BLOCKED",
                "mcp_args_tampered",
            )

        if ticket.status == "PENDING":
            return (
                "REQUIRE_APPROVAL",
                f"Approval ticket '{approval_ticket_id}' is still PENDING human reviewer decision.",
                approval_ticket_id,
                "MCP_HITL_STILL_PENDING",
                "mcp_hitl_required",
            )

        # ticket.status == "APPROVED" and exact (session_id, tool_name, args_sha256) verified!
        self._tickets[approval_ticket_id] = McpApprovalTicket(
            ticket_id=ticket.ticket_id,
            session_id=ticket.session_id,
            tool_name=ticket.tool_name,
            args_summary=ticket.args_summary,
            args_sha256=ticket.args_sha256,
            taints_at_request=ticket.taints_at_request,
            status="CONSUMED",
            created_at_utc=ticket.created_at_utc,
            reviewer=ticket.reviewer,
            decided_at_utc=ticket.decided_at_utc,
        )
        return (
            "ALLOW",
            f"Approved single-use SHA-256 argument-bound HITL ticket '{approval_ticket_id}' verified and consumed.",
            approval_ticket_id,
            "MCP_CALL_ALLOWED_WITH_HITL",
            "none",
        )

    def decide_approval(
        self,
        ticket_id: str,
        approve: bool,
        reviewer: str = "soc-analyst",
    ) -> dict[str, Any]:
        with self._lock:
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise KeyError(f"Approval ticket '{ticket_id}' not found.")
            if ticket.status != "PENDING":
                raise ValueError(
                    f"Approval ticket '{ticket_id}' cannot be decided (current status: {ticket.status})."
                )
            new_status = "APPROVED" if approve else "DENIED"
            now_utc = _utc_now_iso()
            self._tickets[ticket_id] = McpApprovalTicket(
                ticket_id=ticket.ticket_id,
                session_id=ticket.session_id,
                tool_name=ticket.tool_name,
                args_summary=ticket.args_summary,
                args_sha256=ticket.args_sha256,
                taints_at_request=ticket.taints_at_request,
                status=new_status,
                created_at_utc=ticket.created_at_utc,
                reviewer=reviewer,
                decided_at_utc=now_utc,
            )
            worm_seq = self._worm.append_event(
                tenant_id="internal-ops-agent",
                route=f"/api/v1/mcp/approvals/{ticket_id}/decide",
                action="MCP_HITL_APPROVED" if approve else "MCP_HITL_DENIED",
                threat_category="none" if approve else "mcp_hitl_denied",
                entity_counts={},
                prompt_text_for_hash=f"{ticket_id}:{new_status}:{reviewer}:{ticket.args_sha256}",
                metadata={
                    "ticket_id": ticket_id,
                    "session_id": ticket.session_id,
                    "tool_name": ticket.tool_name,
                    "args_sha256": ticket.args_sha256,
                    "status": new_status,
                    "reviewer": reviewer,
                },
            )
            return {
                "ticket_id": ticket_id,
                "status": new_status,
                "worm_seq": worm_seq,
            }

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._sessions.clear()
            self._tickets.clear()
        return {"reset": True}
