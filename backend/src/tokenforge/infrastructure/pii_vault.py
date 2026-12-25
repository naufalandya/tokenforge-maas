"""Indonesian PII Recognizer & AES-256-GCM AAD-Bound Reversible Token Vault."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from tokenforge.domain.entities import PiiEntity, PiiScrubResult
from tokenforge.domain.enums import PrivacyPolicy
from tokenforge.domain.policies import (
    PRIVACY_TTL_SECONDS,
    mask_pii_preview,
    validate_indonesian_msisdn,
    validate_indonesian_nik,
    validate_luhn,
    validate_npwp,
)

# Compiled high-precision Indonesian PII patterns
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}\b")
_RE_NPWP_FORMATTED = re.compile(r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b")
_RE_NPWP_LABELED = re.compile(r"(?i)(?:NPWP(?:\s*(?:No\.?|Nomor|:|#))?\s*)(\d{15,16})\b")
_RE_PAYMENT_CARD = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
_RE_NIK_16 = re.compile(r"(?<!\d)(\d{16})(?!\d)")
_RE_MSISDN = re.compile(r"(?<!\w)(?:\+62|62|0)[\s\-]?8\d{1,2}[\s\-]?\d{3,4}[\s\-]?\d{3,5}\b")
_RE_BANK_ACCOUNT = re.compile(
    r"(?i)(?:(?:rekening|no\.?\s*rek(?:ening)?|rek\.?|bri|bca|mandiri|bni|bsi)\s*(?:no\.?|nomor|:|#|-)?\s*)(\d{10,16})\b"
)
_RE_ID_ADDRESS = re.compile(
    r"(?i)\b(?:Jl\.|Jalan|Gg\.|Gang)\s+[A-Za-z0-9.\-]+(?:\s+[A-Za-z0-9.\-]+){0,5}"
    r"(?:(?:,\s*|\s+)(?:No\.?\s*\d+[A-Za-z]?|RT\s*\d{1,3}\s*/\s*RW\s*\d{1,3}|Kel\.?\s*[A-Za-z]+(?:\s+[A-Za-z]+){0,3}|Kec\.?\s*[A-Za-z]+(?:\s+[A-Za-z]+){0,3}|\d{5}))+"
)
_RE_TOKEN = re.compile(r"<TOK:([A-Z_]+):([0-9a-f]{8})>")


@dataclass(frozen=True)
class _VaultEntry:
    tenant_id: str
    session_id: str
    entity_type: str
    token: str
    nonce: bytes
    ciphertext: bytes
    expires_at_utc: datetime


class IndonesianPiiVault:
    """High-precision Indonesian PII recognizer + AES-256-GCM AAD reversible vault."""

    def __init__(self, master_key: bytes | None = None) -> None:
        if master_key is None:
            env_hex = os.environ.get("TOKENFORGE_VAULT_KEY_HEX", "")
            if len(env_hex) == 64:
                master_key = bytes.fromhex(env_hex)
            else:
                master_key = os.urandom(32)
        self._enc_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"tokenforge-sovereign-salt-v1",
            info=b"tokenforge-pii-aes256gcm-v1",
        ).derive(master_key)
        self._mac_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"tokenforge-sovereign-salt-v1",
            info=b"tokenforge-pii-token-mac-v1",
        ).derive(master_key)
        self._aesgcm = AESGCM(self._enc_key)
        self._lock = threading.RLock()
        # Maps token string -> _VaultEntry (strictly verified via tenant_id + session_id AAD)
        self._store: dict[str, _VaultEntry] = {}

    def _make_token(self, tenant_id: str, session_id: str, entity_type: str, raw_value: str) -> str:
        msg = f"{tenant_id}|{session_id}|{entity_type}|{raw_value}".encode("utf-8")
        digest = hmac.new(self._mac_key, msg, hashlib.sha256).hexdigest()[:8]
        return f"<TOK:{entity_type}:{digest}>"

    @staticmethod
    def _build_aad(tenant_id: str, session_id: str, entity_type: str, token: str) -> bytes:
        return f"{tenant_id}|{session_id}|{entity_type}|{token}".encode("utf-8")

    def _detect_spans(self, text: str) -> list[tuple[int, int, str, str]]:
        """Detect non-overlapping Indonesian PII spans in priority order."""
        candidates: list[tuple[int, int, str, str]] = []

        # 1. Email
        for m in _RE_EMAIL.finditer(text):
            candidates.append((m.start(), m.end(), "EMAIL", m.group(0)))

        # 2. Formatted NPWP (XX.XXX.XXX.X-XXX.XXX)
        for m in _RE_NPWP_FORMATTED.finditer(text):
            digits = "".join(ch for ch in m.group(0) if ch.isdigit())
            if validate_npwp(digits):
                candidates.append((m.start(), m.end(), "NPWP", m.group(0)))

        # 3. Labeled NPWP (15/16 digits)
        for m in _RE_NPWP_LABELED.finditer(text):
            digits = m.group(1)
            if validate_npwp(digits):
                candidates.append((m.start(1), m.end(1), "NPWP", digits))

        # 4. Indonesian Address (Jl./Jalan/Gg. + No./RT/RW/Kel./Kec./Postal)
        for m in _RE_ID_ADDRESS.finditer(text):
            raw = m.group(0)
            trimmed = raw.rstrip(" \t")
            candidates.append((m.start(), m.start() + len(trimmed), "ID_ADDRESS", trimmed))

        # 5. Indonesian NIK (16 digits validated against Kemendagri 38 provinces + female +40 + leap-year)
        for m in _RE_NIK_16.finditer(text):
            digits = m.group(1)
            if validate_indonesian_nik(digits):
                candidates.append((m.start(1), m.end(1), "NIK", digits))

        # 6. Payment Card (13-19 digits passing Luhn checksum, excluding valid NIKs)
        for m in _RE_PAYMENT_CARD.finditer(text):
            raw = m.group(0)
            trimmed = raw.strip()
            offset = raw.find(trimmed)
            digits = "".join(ch for ch in trimmed if ch.isdigit())
            if len(digits) == 16 and validate_indonesian_nik(digits):
                continue
            if validate_luhn(digits):
                candidates.append((m.start() + offset, m.start() + offset + len(trimmed), "PAYMENT_CARD", trimmed))

        # 7. Indonesian MSISDN (+62 / 62 / 08 + official carrier prefix)
        for m in _RE_MSISDN.finditer(text):
            raw = m.group(0)
            trimmed = raw.strip()
            offset = raw.find(trimmed)
            if validate_indonesian_msisdn(trimmed):
                candidates.append((m.start() + offset, m.start() + offset + len(trimmed), "MSISDN", trimmed))

        # 8. Contextual Indonesian Bank Account (BRI/BCA/Mandiri/BNI/BSI/rekening)
        for m in _RE_BANK_ACCOUNT.finditer(text):
            digits = m.group(1)
            if len(digits) == 16 and validate_indonesian_nik(digits):
                continue
            candidates.append((m.start(1), m.end(1), "BANK_ACCOUNT", digits))

        # Resolve overlaps: prioritize earlier start, then longer match
        candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        accepted: list[tuple[int, int, str, str]] = []
        last_end = -1
        for start, end, etype, raw in candidates:
            if start >= last_end:
                accepted.append((start, end, etype, raw))
                last_end = end
        return accepted

    def scrub_and_tokenize(
        self,
        text: str,
        tenant_id: str,
        session_id: str,
        privacy_policy: str,
        ttl_override_seconds: int | None = None,
    ) -> PiiScrubResult:
        """Detect Indonesian PII, encrypt in AES-256-GCM AAD vault, return tokenized text."""
        if privacy_policy == PrivacyPolicy.DISABLED.value or not text:
            return PiiScrubResult(
                tokenized_text=text,
                entities=(),
                entity_counts={},
                session_id=session_id,
            )

        spans = self._detect_spans(text)
        if not spans:
            return PiiScrubResult(
                tokenized_text=text,
                entities=(),
                entity_counts={},
                session_id=session_id,
            )

        ttl_sec = (
            ttl_override_seconds
            if ttl_override_seconds is not None
            else PRIVACY_TTL_SECONDS.get(privacy_policy, 900)
        )
        now_utc = datetime.now(timezone.utc)
        expires_at = now_utc + timedelta(seconds=max(0, ttl_sec))

        parts: list[str] = []
        cursor = 0
        entities: list[PiiEntity] = []
        counts: dict[str, int] = {}

        for start, end, etype, raw in spans:
            parts.append(text[cursor:start])
            token = self._make_token(tenant_id, session_id, etype, raw)
            parts.append(token)
            cursor = end

            entities.append(
                PiiEntity(
                    entity_type=etype,
                    masked_preview=mask_pii_preview(etype, raw),
                    token=token,
                    start=start,
                    end=end,
                )
            )
            counts[etype] = counts.get(etype, 0) + 1

            # analytics-anon scrubs permanently without storing reversible ciphertext
            if privacy_policy != PrivacyPolicy.ANALYTICS_ANON.value:
                nonce = os.urandom(12)
                aad = self._build_aad(tenant_id, session_id, etype, token)
                ciphertext = self._aesgcm.encrypt(nonce, raw.encode("utf-8"), aad)
                with self._lock:
                    self._store[token] = _VaultEntry(
                        tenant_id=tenant_id,
                        session_id=session_id,
                        entity_type=etype,
                        token=token,
                        nonce=nonce,
                        ciphertext=ciphertext,
                        expires_at_utc=expires_at,
                    )

        parts.append(text[cursor:])
        return PiiScrubResult(
            tokenized_text="".join(parts),
            entities=tuple(entities),
            entity_counts=counts,
            session_id=session_id,
        )

    def detokenize_single(
        self,
        token: str,
        tenant_id: str,
        session_id: str,
        now_utc: datetime | None = None,
    ) -> str:
        """Decrypt a single vault token verifying tenant_id, session_id, AAD, and UTC TTL."""
        with self._lock:
            entry = self._store.get(token)
        if entry is None:
            raise KeyError(f"Unknown vault token: {token}")
        if entry.tenant_id != tenant_id or entry.session_id != session_id:
            raise PermissionError("Cross-tenant or cross-session detokenization denied (AAD mismatch)")
        check_time = now_utc or datetime.now(timezone.utc)
        if check_time > entry.expires_at_utc:
            raise PermissionError("Vault token TTL expired")
        aad = self._build_aad(tenant_id, session_id, entry.entity_type, token)
        try:
            plaintext = self._aesgcm.decrypt(entry.nonce, entry.ciphertext, aad)
        except Exception as exc:
            raise PermissionError("AES-256-GCM AAD verification failed") from exc
        return plaintext.decode("utf-8")

    def rehydrate(
        self,
        text: str,
        tenant_id: str,
        session_id: str,
        privacy_policy: str,
        now_utc: datetime | None = None,
    ) -> str:
        """Rehydrate opaque tokens for the owning tenant+session within TTL."""
        if not text or privacy_policy in (
            PrivacyPolicy.DISABLED.value,
            PrivacyPolicy.ANALYTICS_ANON.value,
        ):
            return text

        def _replace(match: re.Match[str]) -> str:
            tok = match.group(0)
            with self._lock:
                exists = tok in self._store
            if not exists:
                return tok
            return self.detokenize_single(tok, tenant_id, session_id, now_utc=now_utc)

        return _RE_TOKEN.sub(_replace, text)
