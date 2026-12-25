"""Tests for 5-Gate Sovereign Model Admission Engine (Clean GO vs Compromised NO_GO)."""

from __future__ import annotations

from tokenforge.domain.enums import AdmissionVerdict, GateStatus, ModelStatus
from tokenforge.infrastructure.admission_engine import FiveGateAdmissionEngine
from tokenforge.infrastructure.db import SqliteRepository


def test_admission_clean_bundle_produces_go_and_signed_release_cert() -> None:
    repo = SqliteRepository(":memory:")
    try:
        model = repo.get_model("deepseek-r1-32b-awq")
        assert model is not None
        engine = FiveGateAdmissionEngine()
        res = engine.run_admission(model, bundle_mode="clean")

        assert res.verdict == AdmissionVerdict.GO
        assert res.new_status == ModelStatus.CERTIFIED
        assert res.merkle_root_sha256 is not None and len(res.merkle_root_sha256) == 64
        assert res.ed25519_signature is not None and len(res.ed25519_signature) > 40
        assert len(res.gates) == 5
        assert all(g.status == GateStatus.PASS for g in res.gates)
        assert res.findings == ()
    finally:
        repo.close()


def test_admission_compromised_bundle_detects_pickle_onnx_lora_and_bom_tamper() -> None:
    repo = SqliteRepository(":memory:")
    try:
        model = repo.get_model("deepseek-r1-32b-awq")
        assert model is not None
        engine = FiveGateAdmissionEngine()
        res = engine.run_admission(model, bundle_mode="compromised")

        assert res.verdict == AdmissionVerdict.NO_GO
        assert res.new_status == ModelStatus.QUARANTINED
        assert res.merkle_root_sha256 is None
        assert res.ed25519_signature is None
        assert len(res.gates) == 5
        assert res.gates[0].status == GateStatus.FAIL
        assert res.gates[1].status == GateStatus.FAIL
        assert res.gates[4].status == GateStatus.FAIL

        joined = "\n".join(res.findings)
        assert "Pickle RCE" in joined
        assert "PyOp" in joined
        assert "path traversal" in joined
        assert "LoRA rank-1 trojan" in joined
        assert "Dataset-BOM" in joined
    finally:
        repo.close()
