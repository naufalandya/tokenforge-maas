"""Ed25519 + SHA-256 Hash-Chained WORM Audit Ledger & SIEM (CEF / ECS) Exporter."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from tokenforge.domain.entities import WormVerificationResult
from tokenforge.domain.policies import validate_indonesian_nik

GENESIS_HASH = "0" * 64
RETENTION_DAYS = 365
_RE_EMAIL_CHECK = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}\b")
_RE_16_DIGITS = re.compile(r"(?<!\d)\d{16}(?!\d)")


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    body = f"{prev_hash}|{_canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def _line_contains_raw_pii(raw_line: str) -> bool:
    if _RE_EMAIL_CHECK.search(raw_line):
        return True
    for m in _RE_16_DIGITS.finditer(raw_line):
        if validate_indonesian_nik(m.group(0)):
            return True
    return False


class WormAuditLedger:
    """Append-only Ed25519 + SHA-256 hash-chained WORM JSONL audit ledger."""

    def __init__(
        self,
        ledger_path: str = "./data/worm_audit.jsonl",
        key_dir: str = "./data/keys",
    ) -> None:
        self.ledger_path = Path(ledger_path)
        self.key_dir = Path(key_dir)
        self._lock = threading.RLock()
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_dir.mkdir(parents=True, exist_ok=True)
        self._private_key, self._public_key = self._load_or_create_keys()
        self._seed_genesis_if_empty()

    def _load_or_create_keys(self) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
        priv_path = self.key_dir / "worm_ed25519_private.pem"
        if priv_path.exists():
            raw = priv_path.read_bytes()
            priv = serialization.load_pem_private_key(raw, password=None)
            assert isinstance(priv, Ed25519PrivateKey)
            return priv, priv.public_key()
        priv = Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        priv_path.write_bytes(pem)
        return priv, priv.public_key()

    def _seed_genesis_if_empty(self) -> None:
        with self._lock:
            if not self.ledger_path.exists() or self.ledger_path.stat().st_size == 0:
                self.append_event(
                    tenant_id="system",
                    route="/control-plane/bootstrap",
                    action="LEDGER_INITIALIZED",
                    threat_category="none",
                    entity_counts={},
                    prompt_text_for_hash="tokenforge-sovereign-worm-genesis",
                    metadata={"retention_days": RETENTION_DAYS, "compliance": "UU-PDP-27-2022"},
                )
                self.append_event(
                    tenant_id="bank-bumn-fsi",
                    route="/v1/chat/completions",
                    action="PII_SCRUBBED_AND_SERVED",
                    threat_category="none",
                    entity_counts={"NIK": 1, "MSISDN": 1},
                    prompt_text_for_hash="seed-fsi-kyc-verification",
                    metadata={"model_id": "llama-3.1-70b-fp8", "cache": "MISS"},
                )
                self.append_event(
                    tenant_id="bank-bumn-fsi",
                    route="/v1/chat/completions",
                    action="GUARDRAIL_BLOCK",
                    threat_category="direct_injection",
                    entity_counts={},
                    prompt_text_for_hash="seed-fsi-prompt-injection-blocked",
                    metadata={"stage": "tier1_rules", "rule": "id_abaikan_instruksi_sebelumnya"},
                )

    def _read_raw_lines(self) -> list[str]:
        if not self.ledger_path.exists():
            return []
        text = self.ledger_path.read_text(encoding="utf-8")
        return [line for line in text.splitlines() if line.strip()]

    def append_event(
        self,
        tenant_id: str,
        route: str,
        action: str,
        threat_category: str,
        entity_counts: dict[str, int],
        prompt_text_for_hash: str,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        """Append a signed, hash-chained, zero-raw-PII audit entry."""
        with self._lock:
            lines = self._read_raw_lines()
            if lines:
                last_obj = json.loads(lines[-1])
                seq = int(last_obj["seq"]) + 1
                prev_hash = str(last_obj["entry_hash"])
            else:
                seq = 1
                prev_hash = GENESIS_HASH

            now = datetime.now(timezone.utc)
            retention_until = now + timedelta(days=RETENTION_DAYS)
            prompt_sha256 = hashlib.sha256(prompt_text_for_hash.encode("utf-8")).hexdigest()

            # Explicitly scrub any forbidden raw keys from metadata
            safe_meta: dict[str, Any] = {}
            if metadata:
                for k, v in metadata.items():
                    if k.lower() in {"raw_prompt", "prompt", "raw_pii", "nik", "npwp", "password", "api_key"}:
                        continue
                    s_val = str(v)
                    if not _line_contains_raw_pii(s_val):
                        safe_meta[k] = v

            payload: dict[str, Any] = {
                "seq": seq,
                "timestamp_utc": now.isoformat().replace("+00:00", "Z"),
                "retention_until_utc": retention_until.isoformat().replace("+00:00", "Z"),
                "tenant_id": tenant_id,
                "route": route,
                "action": action,
                "threat_category": threat_category,
                "entity_counts": entity_counts,
                "prompt_sha256": prompt_sha256,
                "metadata": safe_meta,
            }
            entry_hash = _compute_entry_hash(prev_hash, payload)
            sig_bytes = self._private_key.sign(entry_hash.encode("utf-8"))
            ed25519_sig = base64.b64encode(sig_bytes).decode("ascii")

            record = {
                **payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "ed25519_sig": ed25519_sig,
            }
            serialized = _canonical_json(record)
            with self.ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(serialized + "\n")
            return seq

    def _verify_lines(self, lines: list[str]) -> WormVerificationResult:
        if not lines:
            return WormVerificationResult(
                valid=True,
                total_entries=0,
                retention_compliant=True,
                retention_days=RETENTION_DAYS,
                zero_raw_pii_verified=True,
                corrupted_line=None,
                error_detail=None,
            )

        expected_prev = GENESIS_HASH
        zero_raw_pii = True
        retention_ok = True

        for idx, line in enumerate(lines, start=1):
            if _line_contains_raw_pii(line):
                zero_raw_pii = False
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(lines),
                    retention_compliant=retention_ok,
                    retention_days=RETENTION_DAYS,
                    zero_raw_pii_verified=zero_raw_pii,
                    corrupted_line=idx,
                    error_detail=f"Malformed JSON at line {idx}: {exc}",
                )

            if rec.get("seq") != idx:
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(lines),
                    retention_compliant=retention_ok,
                    retention_days=RETENTION_DAYS,
                    zero_raw_pii_verified=zero_raw_pii,
                    corrupted_line=idx,
                    error_detail=f"Sequence mismatch at line {idx}: expected seq={idx}, got {rec.get('seq')}",
                )

            if rec.get("prev_hash") != expected_prev:
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(lines),
                    retention_compliant=retention_ok,
                    retention_days=RETENTION_DAYS,
                    zero_raw_pii_verified=zero_raw_pii,
                    corrupted_line=idx,
                    error_detail=f"Broken prev_hash chain link at line {idx}",
                )

            payload = {
                k: v
                for k, v in rec.items()
                if k not in ("prev_hash", "entry_hash", "ed25519_sig")
            }
            recomputed = _compute_entry_hash(expected_prev, payload)
            if recomputed != rec.get("entry_hash"):
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(lines),
                    retention_compliant=retention_ok,
                    retention_days=RETENTION_DAYS,
                    zero_raw_pii_verified=zero_raw_pii,
                    corrupted_line=idx,
                    error_detail=(
                        f"SHA-256 hash mismatch at line {idx}: payload modified after signing "
                        f"(expected {rec.get('entry_hash', '')[:16]}..., got {recomputed[:16]}...)"
                    ),
                )

            try:
                sig_bytes = base64.b64decode(rec.get("ed25519_sig", ""))
                self._public_key.verify(sig_bytes, recomputed.encode("utf-8"))
            except (InvalidSignature, ValueError):
                return WormVerificationResult(
                    valid=False,
                    total_entries=len(lines),
                    retention_compliant=retention_ok,
                    retention_days=RETENTION_DAYS,
                    zero_raw_pii_verified=zero_raw_pii,
                    corrupted_line=idx,
                    error_detail=f"Ed25519 signature verification failed at line {idx}",
                )

            try:
                ts = datetime.fromisoformat(str(rec["timestamp_utc"]).replace("Z", "+00:00"))
                ret = datetime.fromisoformat(str(rec["retention_until_utc"]).replace("Z", "+00:00"))
                if (ret - ts).days < RETENTION_DAYS:
                    retention_ok = False
            except Exception:
                retention_ok = False

            expected_prev = recomputed

        return WormVerificationResult(
            valid=True,
            total_entries=len(lines),
            retention_compliant=retention_ok,
            retention_days=RETENTION_DAYS,
            zero_raw_pii_verified=zero_raw_pii,
            corrupted_line=None,
            error_detail=None,
        )

    def verify_chain(self) -> WormVerificationResult:
        with self._lock:
            lines = self._read_raw_lines()
        return self._verify_lines(lines)

    @staticmethod
    def format_cef(entry: dict[str, Any]) -> str:
        action = str(entry.get("action", "AUDIT_EVENT"))
        category = str(entry.get("threat_category", "none"))
        severity = 8 if "BLOCK" in action or "DENIED" in action or "QUARANTINE" in action else 3
        tenant = str(entry.get("tenant_id", "unknown"))
        route = str(entry.get("route", "/"))
        seq = entry.get("seq", 0)
        ts = entry.get("timestamp_utc", "")
        phash = str(entry.get("prompt_sha256", ""))[:16]
        ehash = str(entry.get("entry_hash", ""))[:16]
        return (
            f"CEF:0|TokenForge|MaaSGateway|1.0|{action}|{category}|{severity}|"
            f"seq={seq} rt={ts} suser={tenant} request={route} "
            f"cs1={phash} cs1Label=PromptSHA256 cs2={ehash} cs2Label=WormHash"
        )

    @staticmethod
    def format_ecs(entry: dict[str, Any]) -> str:
        action = str(entry.get("action", "AUDIT_EVENT"))
        is_block = "BLOCK" in action or "DENIED" in action or "QUARANTINE" in action
        ecs_doc = {
            "@timestamp": entry.get("timestamp_utc"),
            "ecs": {"version": "8.11.0"},
            "event": {
                "kind": "alert" if is_block else "event",
                "category": ["intrusion_detection" if is_block else "web"],
                "action": action,
                "outcome": "failure" if is_block else "success",
            },
            "organization": {"id": entry.get("tenant_id")},
            "url": {"path": entry.get("route")},
            "tokenforge": {
                "worm_seq": entry.get("seq"),
                "threat_category": entry.get("threat_category"),
                "entity_counts": entry.get("entity_counts", {}),
                "prompt_sha256": entry.get("prompt_sha256"),
                "entry_hash": entry.get("entry_hash"),
                "retention_until_utc": entry.get("retention_until_utc"),
            },
        }
        return json.dumps(ecs_doc, ensure_ascii=False)

    def list_events(self, fmt: str = "json", limit: int = 50) -> dict[str, Any]:
        with self._lock:
            lines = self._read_raw_lines()
        total = len(lines)
        recent_lines = lines[-max(1, limit) :]
        events = [json.loads(ln) for ln in recent_lines]
        events.reverse()  # newest first for UI

        fmt_norm = fmt.lower().strip()
        if fmt_norm == "cef":
            formatted = [self.format_cef(e) for e in events]
        elif fmt_norm == "ecs":
            formatted = [self.format_ecs(e) for e in events]
        else:
            fmt_norm = "json"
            formatted = [json.dumps(e, ensure_ascii=False) for e in events]

        zero_pii = all(not _line_contains_raw_pii(ln) for ln in lines)
        return {
            "format": fmt_norm,
            "total_entries": total,
            "zero_raw_pii_verified": zero_pii,
            "events": events,
            "formatted_lines": formatted,
        }

    def simulate_tamper(self, target_line: int | None = None) -> dict[str, Any]:
        """Copy ledger in memory, flip 1 byte at target_line, and run full verifier."""
        with self._lock:
            lines = self._read_raw_lines()
        if not lines:
            return {
                "simulated_tamper_line": 0,
                "original_hash": "",
                "tampered_byte_desc": "Ledger is empty",
                "verification": {
                    "valid": True,
                    "corrupted_line": None,
                    "error_detail": "No entries to tamper",
                },
            }

        line_no = target_line if (target_line and 1 <= target_line <= len(lines)) else max(1, len(lines) // 2)
        idx = line_no - 1
        rec = json.loads(lines[idx])
        original_hash = str(rec.get("entry_hash", ""))
        orig_action = str(rec.get("action", "AUDIT"))
        # Flip 1 byte in action field while keeping entry_hash/ed25519_sig unchanged
        flipped_char = "X" if not orig_action.endswith("X") else "Y"
        tampered_action = orig_action[:-1] + flipped_char if orig_action else "X"
        rec["action"] = tampered_action

        tampered_lines = list(lines)
        tampered_lines[idx] = _canonical_json(rec)
        ver = self._verify_lines(tampered_lines)

        return {
            "simulated_tamper_line": line_no,
            "original_hash": original_hash,
            "tampered_byte_desc": f"Flipped 1 byte in line {line_no} action: '{orig_action}' -> '{tampered_action}'",
            "verification": {
                "valid": ver.valid,
                "corrupted_line": ver.corrupted_line,
                "error_detail": ver.error_detail,
            },
        }
