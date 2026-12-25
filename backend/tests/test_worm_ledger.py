"""Tests for Ed25519 + SHA-256 WORM Audit Ledger, SIEM CEF/ECS, and 1-Byte Tamper Simulation."""

from __future__ import annotations

import json
from pathlib import Path

from tokenforge.infrastructure.worm_ledger import WormAuditLedger


def test_worm_ledger_append_verify_siem_and_zero_raw_pii(tmp_path: Path) -> None:
    ledger = WormAuditLedger(
        ledger_path=str(tmp_path / "worm.jsonl"),
        key_dir=str(tmp_path / "keys"),
    )
    seq = ledger.append_event(
        tenant_id="bank-bumn-fsi",
        route="/v1/chat/completions",
        action="PII_SCRUBBED_AND_SERVED",
        threat_category="none",
        entity_counts={"NIK": 1, "EMAIL": 1},
        prompt_text_for_hash="NIK 3174051508900001 email rahasia@bankbumn.co.id",
        metadata={"raw_pii": "3174051508900001", "model_id": "llama3.2:3b"},
    )
    assert seq >= 4

    ver = ledger.verify_chain()
    assert ver.valid is True
    assert ver.retention_compliant is True
    assert ver.retention_days == 365
    assert ver.zero_raw_pii_verified is True
    assert ver.corrupted_line is None

    # Confirm raw PII never landed in the file
    raw_file_text = (tmp_path / "worm.jsonl").read_text(encoding="utf-8")
    assert "3174051508900001" not in raw_file_text
    assert "rahasia@bankbumn.co.id" not in raw_file_text

    # CEF export check
    cef_res = ledger.list_events(fmt="cef", limit=10)
    assert cef_res["format"] == "cef"
    assert cef_res["formatted_lines"][0].startswith("CEF:0|TokenForge|MaaSGateway|1.0|")

    # ECS 8.11 export check
    ecs_res = ledger.list_events(fmt="ecs", limit=10)
    ecs_doc = json.loads(ecs_res["formatted_lines"][0])
    assert ecs_doc["ecs"]["version"] == "8.11.0"
    assert ecs_doc["organization"]["id"] == "bank-bumn-fsi"


def test_worm_sandboxed_1byte_tamper_simulation_does_not_corrupt_live_ledger(tmp_path: Path) -> None:
    ledger = WormAuditLedger(
        ledger_path=str(tmp_path / "worm.jsonl"),
        key_dir=str(tmp_path / "keys"),
    )
    tamper = ledger.simulate_tamper(target_line=2)
    assert tamper["simulated_tamper_line"] == 2
    assert tamper["verification"]["valid"] is False
    assert tamper["verification"]["corrupted_line"] == 2
    assert "SHA-256 hash mismatch" in str(tamper["verification"]["error_detail"])

    # Live ledger remains 100% intact
    live_ver = ledger.verify_chain()
    assert live_ver.valid is True
    assert live_ver.corrupted_line is None
