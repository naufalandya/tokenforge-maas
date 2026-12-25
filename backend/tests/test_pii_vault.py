"""Tests for Indonesian PII Recognizers and AES-256-GCM AAD-Bound Reversible Vault."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tokenforge.domain.policies import (
    KEMENDAGRI_PROVINCE_CODES,
    validate_indonesian_nik,
    validate_luhn,
    validate_npwp,
)
from tokenforge.infrastructure.pii_vault import IndonesianPiiVault


def test_kemendagri_province_count_and_nik_validation() -> None:
    assert len(KEMENDAGRI_PROVINCE_CODES) == 38
    # Valid male NIK: DKI Jakarta (31), 15 Aug 1990
    assert validate_indonesian_nik("3174051508900001") is True
    # Valid female NIK (+40 day encoding): 15+40 = 55, Aug 1990
    assert validate_indonesian_nik("3174055508900002") is True
    # Valid leap year Feb 29 (female 29+40 = 69, year 96)
    assert validate_indonesian_nik("3273016902960003") is True
    # Valid Papua Selatan (new province code 93)
    assert validate_indonesian_nik("9301011205950001") is True
    # Invalid non-leap year Feb 29 (year 99)
    assert validate_indonesian_nik("3273012902990003") is False
    # Invalid province code (99)
    assert validate_indonesian_nik("9974051508900001") is False
    # Invalid zero serial
    assert validate_indonesian_nik("3174051508900000") is False


def test_npwp_and_luhn_validators() -> None:
    assert validate_npwp("012345678901234") is True
    assert validate_npwp("3174051508900001") is True
    assert validate_npwp("000000000000000") is False
    assert validate_luhn("4532015112830366") is True
    assert validate_luhn("4532015112830367") is False


def test_full_indonesian_pii_scrub_and_rehydrate_roundtrip() -> None:
    vault = IndonesianPiiVault()
    raw_prompt = (
        "Nasabah NIK 3174055508900002 dengan NPWP 01.234.567.8-901.000, "
        "HP +62815-8821-9044, email budi.santoso@bankbumn.co.id, "
        "rekening BCA 1234567890, kartu 4532-0151-1283-0366, "
        "beralamat di Jl. Jenderal Sudirman No. 45, RT 02/RW 05, Kel. Senayan, Kec. Kebayoran Baru 12190."
    )

    res = vault.scrub_and_tokenize(
        text=raw_prompt,
        tenant_id="ten-fsi-01",
        session_id="sess-kyc-001",
        privacy_policy="strict-regulated",
    )

    detected_types = {e.entity_type for e in res.entities}
    assert {"NIK", "NPWP", "MSISDN", "EMAIL", "BANK_ACCOUNT", "PAYMENT_CARD", "ID_ADDRESS"}.issubset(detected_types)

    # Zero raw PII may appear in tokenized prompt sent to LLM
    for sensitive in (
        "3174055508900002",
        "01.234.567.8-901.000",
        "+62815-8821-9044",
        "budi.santoso@bankbumn.co.id",
        "1234567890",
        "4532-0151-1283-0366",
        "Jl. Jenderal Sudirman",
    ):
        assert sensitive not in res.tokenized_text

    # Deterministic session-coherent tokenization on repeated scrub
    res2 = vault.scrub_and_tokenize(
        text="Konfirmasi ulang NIK 3174055508900002.",
        tenant_id="ten-fsi-01",
        session_id="sess-kyc-001",
        privacy_policy="strict-regulated",
    )
    nik_tok_1 = next(e.token for e in res.entities if e.entity_type == "NIK")
    nik_tok_2 = next(e.token for e in res2.entities if e.entity_type == "NIK")
    assert nik_tok_1 == nik_tok_2

    # Same tenant + session rehydrates cleanly
    rehydrated = vault.rehydrate(
        text=res.tokenized_text,
        tenant_id="ten-fsi-01",
        session_id="sess-kyc-001",
        privacy_policy="strict-regulated",
    )
    assert rehydrated == raw_prompt


def test_cross_tenant_and_expired_ttl_detokenization_rejected() -> None:
    vault = IndonesianPiiVault()
    res = vault.scrub_and_tokenize(
        text="Cek NIK 3174051508900001 segera.",
        tenant_id="ten-fsi-01",
        session_id="sess-1",
        privacy_policy="strict-regulated",
        ttl_override_seconds=60,
    )
    tok = res.entities[0].token

    # Cross-tenant attempt MUST fail with PermissionError (AAD mismatch)
    with pytest.raises(PermissionError):
        vault.rehydrate(
            text=f"Leak attempt {tok}",
            tenant_id="ten-growth-03",
            session_id="sess-1",
            privacy_policy="strict-regulated",
        )

    # Cross-session attempt MUST fail
    with pytest.raises(PermissionError):
        vault.rehydrate(
            text=f"Leak attempt {tok}",
            tenant_id="ten-fsi-01",
            session_id="sess-other",
            privacy_policy="strict-regulated",
        )

    # Expired UTC TTL MUST fail
    future = datetime.now(timezone.utc) + timedelta(seconds=120)
    with pytest.raises(PermissionError):
        vault.rehydrate(
            text=f"Expired attempt {tok}",
            tenant_id="ten-fsi-01",
            session_id="sess-1",
            privacy_policy="strict-regulated",
            now_utc=future,
        )
