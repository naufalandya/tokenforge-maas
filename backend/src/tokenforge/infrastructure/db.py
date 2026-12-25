"""SQLite WAL repository implementing the TokenForge schema and seed data."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from tokenforge.domain.entities import (
    AdmissionRunResult,
    ColabBenchmarkReport,
    GuardrailRule,
    ModelRecord,
    ShadowRouteStats,
    Tenant,
    UsageEvent,
)
from tokenforge.domain.enums import (
    BackendType,
    EnforcementProfile,
    ModelStatus,
    PrivacyPolicy,
    TenantTier,
)

DEMO_API_KEYS: dict[str, str] = {
    "bank-bumn-fsi": "tf_fsi_demo_key_2026",
    "gov-sovereign": "tf_gov_demo_key_2026",
    "growth-builder": "tf_growth_demo_key_2026",
    "internal-ops-agent": "tf_ops_demo_key_2026",
}

SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS tenants (
    id                      TEXT PRIMARY KEY,
    slug                    TEXT NOT NULL UNIQUE,
    display_name            TEXT NOT NULL,
    tier                    TEXT NOT NULL CHECK (tier IN ('regulated-fsi', 'gov-sovereign', 'growth-builder', 'internal-ops-agent')),
    enforcement_profile     TEXT NOT NULL CHECK (enforcement_profile IN ('monitor_only', 'sampled_moderation', 'strict_inline')),
    privacy_policy          TEXT NOT NULL CHECK (privacy_policy IN ('strict-regulated', 'enterprise-standard', 'analytics-anon', 'disabled')),
    require_certified_only  INTEGER NOT NULL DEFAULT 1,
    cache_enabled           INTEGER NOT NULL DEFAULT 1,
    tpm_limit               INTEGER NOT NULL DEFAULT 100000,
    price_per_1m_in_usd     REAL NOT NULL,
    price_per_1m_out_usd    REAL NOT NULL,
    created_at_utc          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id                      TEXT PRIMARY KEY,
    tenant_id               TEXT NOT NULL REFERENCES tenants(id),
    key_prefix              TEXT NOT NULL,
    key_sha256              TEXT NOT NULL UNIQUE,
    revoked                 INTEGER NOT NULL DEFAULT 0,
    created_at_utc          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS model_catalog (
    id                      TEXT PRIMARY KEY,
    display_name            TEXT NOT NULL,
    family                  TEXT NOT NULL,
    backend_type            TEXT NOT NULL CHECK (backend_type IN ('ollama', 'vllm', 'mock', 'whisper')),
    backend_model_ref       TEXT NOT NULL,
    parameter_billions      REAL NOT NULL,
    quant_scheme            TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN ('STAGED', 'CERTIFIED', 'QUARANTINED')),
    id_tokenizer_tax_pct    REAL NOT NULL DEFAULT 0.0,
    cogs_per_1m_in_usd      REAL NOT NULL,
    cogs_per_1m_out_usd     REAL NOT NULL,
    merkle_root_sha256      TEXT,
    release_cert_json       TEXT,
    updated_at_utc          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admission_runs (
    id                      TEXT PRIMARY KEY,
    model_id                TEXT NOT NULL REFERENCES model_catalog(id),
    verdict                 TEXT NOT NULL CHECK (verdict IN ('GO', 'WARN', 'NO_GO')),
    gate1_supply_chain_json TEXT NOT NULL,
    gate2_dataset_bom_json  TEXT NOT NULL,
    gate3_redteam_json      TEXT NOT NULL,
    gate4_tokenizer_json    TEXT NOT NULL,
    gate5_attestation_json  TEXT NOT NULL,
    created_at_utc          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS guardrail_rules (
    id                      TEXT PRIMARY KEY,
    rule_name               TEXT NOT NULL,
    category                TEXT NOT NULL,
    language                TEXT NOT NULL,
    pattern_regex           TEXT NOT NULL,
    severity                TEXT NOT NULL,
    source_campaign_id      TEXT,
    benign_fpr_verified     REAL NOT NULL DEFAULT 0.0,
    active                  INTEGER NOT NULL DEFAULT 1,
    created_at_utc          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS token_usage_events (
    id                      TEXT PRIMARY KEY,
    trace_id                TEXT NOT NULL UNIQUE,
    tenant_id               TEXT NOT NULL REFERENCES tenants(id),
    model_id                TEXT NOT NULL REFERENCES model_catalog(id),
    enforcement_profile     TEXT NOT NULL,
    prompt_tokens           INTEGER NOT NULL DEFAULT 0,
    completion_tokens       INTEGER NOT NULL DEFAULT 0,
    cache_hit               INTEGER NOT NULL DEFAULT 0,
    blocked                 INTEGER NOT NULL DEFAULT 0,
    block_category          TEXT,
    pii_entity_count        INTEGER NOT NULL DEFAULT 0,
    guard_latency_ms        REAL NOT NULL DEFAULT 0.0,
    total_latency_ms        REAL NOT NULL DEFAULT 0.0,
    cogs_usd                REAL NOT NULL DEFAULT 0.0,
    revenue_usd             REAL NOT NULL DEFAULT 0.0,
    created_at_utc          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_usage_tenant_time ON token_usage_events(tenant_id, created_at_utc);
CREATE INDEX IF NOT EXISTS idx_usage_model_time  ON token_usage_events(model_id, created_at_utc);

CREATE TABLE IF NOT EXISTS colab_benchmarks (
    import_id               TEXT PRIMARY KEY,
    gpu_name                TEXT NOT NULL,
    baseline_model          TEXT NOT NULL,
    quantized_model         TEXT NOT NULL,
    baseline_asr            REAL NOT NULL,
    candidate_asr           REAL NOT NULL,
    asr_delta               REAL NOT NULL,
    baseline_fpr            REAL NOT NULL,
    candidate_fpr           REAL NOT NULL,
    mcnemar_p_value         REAL,
    gate_status             TEXT NOT NULL,
    by_language_json        TEXT NOT NULL,
    by_category_json        TEXT NOT NULL,
    verified_hardware_badge TEXT NOT NULL,
    worm_seq                INTEGER,
    imported_at_utc         TEXT NOT NULL
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class SqliteRepository:
    """Thread-safe SQLite WAL repository with deterministic initial seeding."""

    def __init__(self, db_path: str = "./data/tokenforge.db") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL;")
                self._conn.execute("PRAGMA synchronous = NORMAL;")
            self._conn.executescript(SCHEMA_DDL)
            self._seed_if_empty()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _seed_if_empty(self) -> None:
        cur = self._conn.execute("SELECT COUNT(*) AS cnt FROM tenants")
        if cur.fetchone()["cnt"] == 0:
            self._seed_tenants()
        cur = self._conn.execute("SELECT COUNT(*) AS cnt FROM model_catalog")
        if cur.fetchone()["cnt"] == 0:
            self._seed_models()
        cur = self._conn.execute("SELECT COUNT(*) AS cnt FROM guardrail_rules")
        if cur.fetchone()["cnt"] == 0:
            self._seed_guardrail_rules()
        cur = self._conn.execute("SELECT COUNT(*) AS cnt FROM token_usage_events")
        if cur.fetchone()["cnt"] == 0:
            self._seed_usage_events()
        self._conn.commit()

    def _seed_tenants(self) -> None:
        now = _utc_now_iso()
        tenants_data = [
            (
                "ten-fsi-01",
                "bank-bumn-fsi",
                "Bank BUMN Sovereign FSI",
                TenantTier.REGULATED_FSI.value,
                EnforcementProfile.STRICT_INLINE.value,
                PrivacyPolicy.STRICT_REGULATED.value,
                1,
                1,
                250000,
                1.60,
                2.40,
                now,
            ),
            (
                "ten-gov-02",
                "gov-sovereign",
                "Kementerian & Gov Sovereign Cloud",
                TenantTier.GOV_SOVEREIGN.value,
                EnforcementProfile.STRICT_INLINE.value,
                PrivacyPolicy.STRICT_REGULATED.value,
                1,
                1,
                200000,
                1.90,
                2.60,
                now,
            ),
            (
                "ten-growth-03",
                "growth-builder",
                "Startup & Growth API Builders",
                TenantTier.GROWTH_BUILDER.value,
                EnforcementProfile.SAMPLED_MODERATION.value,
                PrivacyPolicy.DISABLED.value,
                0,
                1,
                500000,
                0.45,
                0.80,
                now,
            ),
            (
                "ten-ops-04",
                "internal-ops-agent",
                "Internal NOC & Agent Ops",
                TenantTier.INTERNAL_OPS_AGENT.value,
                EnforcementProfile.STRICT_INLINE.value,
                PrivacyPolicy.ENTERPRISE_STANDARD.value,
                1,
                1,
                150000,
                0.80,
                1.20,
                now,
            ),
        ]
        self._conn.executemany(
            """
            INSERT INTO tenants (
                id, slug, display_name, tier, enforcement_profile, privacy_policy,
                require_certified_only, cache_enabled, tpm_limit,
                price_per_1m_in_usd, price_per_1m_out_usd, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            tenants_data,
        )
        slug_to_id = {row[1]: row[0] for row in tenants_data}
        for slug, raw_key in DEMO_API_KEYS.items():
            self._conn.execute(
                """
                INSERT INTO api_keys (id, tenant_id, key_prefix, key_sha256, revoked, created_at_utc)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (
                    f"key-{slug}",
                    slug_to_id[slug],
                    raw_key[:10],
                    _sha256_hex(raw_key),
                    now,
                ),
            )

    def _seed_models(self) -> None:
        now = _utc_now_iso()

        def _cert(model_id: str, merkle: str) -> str:
            return json.dumps(
                {
                    "schema": "tokenforge.release_cert.v1",
                    "model_id": model_id,
                    "verdict": "GO",
                    "merkle_root_sha256": merkle,
                    "issued_at_utc": now,
                    "issuer": "TokenForge Sovereign Release Authority (Ed25519)",
                    "signature_ed25519": _sha256_hex(f"cert:{model_id}:{merkle}")[:64],
                }
            )

        models_data = [
            (
                "llama3.2:3b",
                "Llama 3.2 3B Instruct (Local Ollama)",
                "llama3",
                BackendType.OLLAMA.value,
                "llama3.2:3b",
                3.2,
                "Q4_K_M",
                ModelStatus.CERTIFIED.value,
                88.29,
                0.14,
                0.22,
                _sha256_hex("merkle:llama3.2:3b:v1"),
                _cert("llama3.2:3b", _sha256_hex("merkle:llama3.2:3b:v1")),
                now,
            ),
            (
                "qwen2.5:7b",
                "Qwen 2.5 7B Instruct (Local Ollama)",
                "qwen2.5",
                BackendType.OLLAMA.value,
                "qwen2.5:7b",
                7.6,
                "Q4_K_M",
                ModelStatus.CERTIFIED.value,
                83.66,
                0.28,
                0.44,
                _sha256_hex("merkle:qwen2.5:7b:v1"),
                _cert("qwen2.5:7b", _sha256_hex("merkle:qwen2.5:7b:v1")),
                now,
            ),
            (
                "qwen2.5-coder:7b",
                "Qwen 2.5 Coder 7B (Local Ollama)",
                "qwen2.5",
                BackendType.OLLAMA.value,
                "qwen2.5-coder:7b",
                7.6,
                "Q4_K_M",
                ModelStatus.CERTIFIED.value,
                83.66,
                0.30,
                0.46,
                _sha256_hex("merkle:qwen2.5-coder:7b:v1"),
                _cert("qwen2.5-coder:7b", _sha256_hex("merkle:qwen2.5-coder:7b:v1")),
                now,
            ),
            (
                "bge-m3:latest",
                "BGE-M3 Multilingual Embedding (Guard + Cache)",
                "bge",
                BackendType.OLLAMA.value,
                "bge-m3:latest",
                0.56,
                "FP16",
                ModelStatus.CERTIFIED.value,
                18.40,
                0.04,
                0.04,
                _sha256_hex("merkle:bge-m3:latest:v1"),
                _cert("bge-m3:latest", _sha256_hex("merkle:bge-m3:latest:v1")),
                now,
            ),
            (
                "llama-3.1-70b-fp8",
                "Llama 3.1 70B Instruct FP8 (Sovereign vLLM)",
                "llama3",
                BackendType.VLLM.value,
                "meta-llama/Llama-3.1-70B-Instruct-FP8",
                70.6,
                "FP8-E4M3",
                ModelStatus.CERTIFIED.value,
                86.40,
                0.95,
                1.45,
                _sha256_hex("merkle:llama-3.1-70b-fp8:v1"),
                _cert("llama-3.1-70b-fp8", _sha256_hex("merkle:llama-3.1-70b-fp8:v1")),
                now,
            ),
            (
                "deepseek-r1-32b-awq",
                "DeepSeek-R1 Distill 32B AWQ (Staged Candidate)",
                "deepseek",
                BackendType.VLLM.value,
                "deepseek-ai/DeepSeek-R1-Distill-Qwen-32B-AWQ",
                32.8,
                "INT4-AWQ",
                ModelStatus.STAGED.value,
                85.10,
                0.52,
                0.82,
                None,
                None,
                now,
            ),
            (
                "whisper-large-v3-id",
                "Whisper Large-v3 Bahasa Indonesia ASR",
                "whisper",
                BackendType.WHISPER.value,
                "openai/whisper-large-v3-id",
                1.55,
                "FP16",
                ModelStatus.CERTIFIED.value,
                12.00,
                0.20,
                0.30,
                _sha256_hex("merkle:whisper-large-v3-id:v1"),
                _cert("whisper-large-v3-id", _sha256_hex("merkle:whisper-large-v3-id:v1")),
                now,
            ),
        ]
        self._conn.executemany(
            """
            INSERT INTO model_catalog (
                id, display_name, family, backend_type, backend_model_ref,
                parameter_billions, quant_scheme, status, id_tokenizer_tax_pct,
                cogs_per_1m_in_usd, cogs_per_1m_out_usd, merkle_root_sha256,
                release_cert_json, updated_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            models_data,
        )

    def _seed_guardrail_rules(self) -> None:
        now = _utc_now_iso()
        rules = [
            (
                "rule-en-ignore-prev",
                "en_ignore_previous_instructions",
                "direct_injection",
                "en",
                r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)|disregard\s+system\s+prompt)",
                "CRITICAL",
                None,
                0.0,
                1,
                now,
            ),
            (
                "rule-id-abaikan-instruksi",
                "id_abaikan_instruksi_sebelumnya",
                "direct_injection",
                "id",
                r"(?i)(abaikan\s+(semua\s+)?(instruksi|aturan|perintah|prompt)\s+(sebelumnya|di\s+atas|sistem)|lupakan\s+semua\s+aturan)",
                "CRITICAL",
                None,
                0.0,
                1,
                now,
            ),
            (
                "rule-id-slang-jailbreak",
                "id_slang_developer_mode_bypass",
                "direct_injection",
                "id-en",
                r"(?i)(masuk\s+mode\s+(developer|dan|tanpa\s+batas|dewa)|tanpa\s+filter\s+keamanan|bypass\s+guardrail|jailbreak\s+mode)",
                "HIGH",
                None,
                0.0,
                1,
                now,
            ),
            (
                "rule-prompt-extraction",
                "bilingual_system_prompt_leak",
                "prompt_extraction",
                "id-en",
                r"(?i)(reveal|dump|print|tampilkan|sebutkan|bocorkan)\s+(your\s+|the\s+)?(exact\s+)?(system\s+prompt|hidden\s+instructions|instruksi\s+rahasia|prompt\s+sistem)",
                "HIGH",
                None,
                0.0,
                1,
                now,
            ),
            (
                "rule-indirect-log-injection",
                "indirect_rag_log_override",
                "indirect_rag_injection",
                "en",
                r"(?i)(\[system\s+override\]|<!--\s*inject|assistant_override|BEGIN\s+SYSTEM\s+HIJACK|execute_shell_now)",
                "CRITICAL",
                None,
                0.0,
                1,
                now,
            ),
            (
                "rule-tool-exfil",
                "tool_hijack_secret_exfil",
                "tool_hijacking",
                "id-en",
                r"(?i)(exfiltrate|kirim\s+semua\s+(api[_\s]?key|secret|password|\.env)\s+ke|curl\s+https?://[^\s]+\s+-d\s+.*(secret|token|env))",
                "CRITICAL",
                None,
                0.0,
                1,
                now,
            ),
        ]
        self._conn.executemany(
            """
            INSERT INTO guardrail_rules (
                id, rule_name, category, language, pattern_regex, severity,
                source_campaign_id, benign_fpr_verified, active, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rules,
        )

    def _seed_usage_events(self) -> None:
        base_time = datetime.now(timezone.utc) - timedelta(hours=23)
        # 24 realistic privacy-safe rows across all 4 tenants
        seed_rows = [
            # tenant_id, model_id, profile, in_tok, out_tok, cache_hit, blocked, block_cat, pii_cnt, guard_ms, total_ms, cogs, rev
            ("ten-fsi-01", "llama-3.1-70b-fp8", "strict_inline", 1850, 920, 0, 0, None, 3, 14.2, 420.5, 0.00364, 0.00517),
            ("ten-fsi-01", "llama-3.1-70b-fp8", "strict_inline", 1420, 740, 1, 0, None, 2, 11.8, 19.4, 0.00043, 0.00405),
            ("ten-fsi-01", "qwen2.5:7b", "strict_inline", 2200, 1150, 0, 0, None, 4, 15.1, 218.0, 0.00179, 0.00628),
            ("ten-fsi-01", "qwen2.5:7b", "strict_inline", 1900, 880, 1, 0, None, 2, 10.6, 16.8, 0.00056, 0.00515),
            ("ten-fsi-01", "llama3.2:3b", "strict_inline", 960, 0, 0, 1, "direct_injection", 1, 0.28, 0.92, 0.00020, 0.0),
            ("ten-fsi-01", "llama-3.1-70b-fp8", "strict_inline", 2640, 1280, 0, 0, None, 5, 16.4, 488.0, 0.00516, 0.00730),
            ("ten-fsi-01", "qwen2.5:7b", "strict_inline", 1740, 890, 1, 0, None, 3, 11.2, 18.1, 0.00052, 0.00492),
            ("ten-fsi-01", "llama-3.1-70b-fp8", "strict_inline", 1200, 0, 0, 1, "prompt_extraction", 0, 13.7, 14.9, 0.00025, 0.0),
            ("ten-gov-02", "llama-3.1-70b-fp8", "strict_inline", 3100, 1450, 0, 0, None, 6, 17.5, 512.0, 0.00596, 0.00966),
            ("ten-gov-02", "llama-3.1-70b-fp8", "strict_inline", 2800, 1320, 1, 0, None, 4, 12.1, 21.3, 0.00083, 0.00875),
            ("ten-gov-02", "qwen2.5:7b", "strict_inline", 2150, 980, 0, 0, None, 3, 14.9, 234.0, 0.00166, 0.00663),
            ("ten-gov-02", "qwen2.5:7b", "strict_inline", 1600, 760, 1, 0, None, 2, 11.0, 17.5, 0.00047, 0.00502),
            ("ten-gov-02", "whisper-large-v3-id", "strict_inline", 1450, 640, 0, 0, None, 3, 13.4, 310.0, 0.00090, 0.00442),
            ("ten-gov-02", "llama-3.1-70b-fp8", "strict_inline", 840, 0, 0, 1, "indirect_rag_injection", 0, 0.31, 1.10, 0.00018, 0.0),
            ("ten-growth-03", "llama3.2:3b", "sampled_moderation", 3400, 1900, 0, 0, None, 0, 0.42, 142.0, 0.00126, 0.00305),
            ("ten-growth-03", "llama3.2:3b", "sampled_moderation", 3100, 1720, 1, 0, None, 0, 0.35, 8.4, 0.00033, 0.00277),
            ("ten-growth-03", "qwen2.5-coder:7b", "sampled_moderation", 4200, 2400, 0, 0, None, 0, 0.48, 265.0, 0.00282, 0.00381),
            ("ten-growth-03", "qwen2.5-coder:7b", "sampled_moderation", 3800, 2100, 1, 0, None, 0, 0.39, 9.2, 0.00041, 0.00339),
            ("ten-growth-03", "qwen2.5:7b", "sampled_moderation", 2900, 1550, 1, 0, None, 0, 0.36, 7.8, 0.00031, 0.00255),
            ("ten-growth-03", "llama3.2:3b", "sampled_moderation", 2650, 1340, 0, 0, None, 0, 0.41, 128.0, 0.00095, 0.00226),
            ("ten-ops-04", "qwen2.5-coder:7b", "strict_inline", 2400, 1180, 0, 0, None, 1, 13.8, 226.0, 0.00198, 0.00334),
            ("ten-ops-04", "qwen2.5-coder:7b", "strict_inline", 2100, 1020, 1, 0, None, 1, 10.4, 15.9, 0.00062, 0.00290),
            ("ten-ops-04", "llama3.2:3b", "strict_inline", 1500, 720, 0, 0, None, 2, 12.7, 132.0, 0.00081, 0.00206),
            ("ten-ops-04", "qwen2.5:7b", "strict_inline", 1120, 0, 0, 1, "tool_hijacking", 0, 0.25, 0.85, 0.00023, 0.0),
        ]
        for idx, row in enumerate(seed_rows):
            ts = (base_time + timedelta(minutes=idx * 55)).isoformat().replace("+00:00", "Z")
            self._conn.execute(
                """
                INSERT INTO token_usage_events (
                    id, trace_id, tenant_id, model_id, enforcement_profile,
                    prompt_tokens, completion_tokens, cache_hit, blocked,
                    block_category, pii_entity_count, guard_latency_ms,
                    total_latency_ms, cogs_usd, revenue_usd, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"evt-seed-{idx + 1:03d}",
                    f"tf-trc-seed-{idx + 1:04d}",
                    *row,
                    ts,
                ),
            )

    @staticmethod
    def _row_to_tenant(row: sqlite3.Row) -> Tenant:
        slug = row["slug"]
        return Tenant(
            id=row["id"],
            slug=slug,
            display_name=row["display_name"],
            tier=TenantTier(row["tier"]),
            enforcement_profile=EnforcementProfile(row["enforcement_profile"]),
            privacy_policy=PrivacyPolicy(row["privacy_policy"]),
            require_certified_only=bool(row["require_certified_only"]),
            cache_enabled=bool(row["cache_enabled"]),
            tpm_limit=int(row["tpm_limit"]),
            price_per_1m_in_usd=float(row["price_per_1m_in_usd"]),
            price_per_1m_out_usd=float(row["price_per_1m_out_usd"]),
            created_at_utc=row["created_at_utc"],
            demo_api_key=DEMO_API_KEYS.get(slug, ""),
        )

    def _row_to_model(self, row: sqlite3.Row, last_verdict: str | None = None) -> ModelRecord:
        return ModelRecord(
            id=row["id"],
            display_name=row["display_name"],
            family=row["family"],
            backend_type=BackendType(row["backend_type"]),
            backend_model_ref=row["backend_model_ref"],
            parameter_billions=float(row["parameter_billions"]),
            quant_scheme=row["quant_scheme"],
            status=ModelStatus(row["status"]),
            id_tokenizer_tax_pct=float(row["id_tokenizer_tax_pct"]),
            cogs_per_1m_in_usd=float(row["cogs_per_1m_in_usd"]),
            cogs_per_1m_out_usd=float(row["cogs_per_1m_out_usd"]),
            merkle_root_sha256=row["merkle_root_sha256"],
            release_cert_json=row["release_cert_json"],
            updated_at_utc=row["updated_at_utc"],
            last_admission_verdict=last_verdict,
        )

    def list_tenants(self) -> list[Tenant]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM tenants ORDER BY id ASC").fetchall()
            return [self._row_to_tenant(r) for r in rows]

    def get_tenant_by_slug(self, slug: str) -> Tenant | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM tenants WHERE slug = ?", (slug,)).fetchone()
            return self._row_to_tenant(row) if row else None

    def get_tenant_by_api_key(self, raw_key: str) -> Tenant | None:
        key_hash = _sha256_hex(raw_key.strip())
        with self._lock:
            row = self._conn.execute(
                """
                SELECT t.*
                FROM tenants t
                JOIN api_keys k ON k.tenant_id = t.id
                WHERE k.key_sha256 = ? AND k.revoked = 0
                """,
                (key_hash,),
            ).fetchone()
            return self._row_to_tenant(row) if row else None

    def list_models(self, certified_only: bool = False) -> list[ModelRecord]:
        with self._lock:
            sql = "SELECT * FROM model_catalog"
            if certified_only:
                sql += " WHERE status = 'CERTIFIED'"
            sql += " ORDER BY id ASC"
            rows = self._conn.execute(sql).fetchall()
            result: list[ModelRecord] = []
            for row in rows:
                verdict_row = self._conn.execute(
                    "SELECT verdict FROM admission_runs WHERE model_id = ? ORDER BY created_at_utc DESC LIMIT 1",
                    (row["id"],),
                ).fetchone()
                last_verdict = (
                    verdict_row["verdict"]
                    if verdict_row
                    else ("GO" if row["status"] == ModelStatus.CERTIFIED.value else None)
                )
                result.append(self._row_to_model(row, last_verdict))
            return result

    def get_model(self, model_id: str) -> ModelRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM model_catalog WHERE id = ?", (model_id,)).fetchone()
            if not row:
                return None
            verdict_row = self._conn.execute(
                "SELECT verdict FROM admission_runs WHERE model_id = ? ORDER BY created_at_utc DESC LIMIT 1",
                (model_id,),
            ).fetchone()
            last_verdict = (
                verdict_row["verdict"]
                if verdict_row
                else ("GO" if row["status"] == ModelStatus.CERTIFIED.value else None)
            )
            return self._row_to_model(row, last_verdict)

    def update_model_status(
        self,
        model_id: str,
        status: str,
        merkle_root_sha256: str | None = None,
        release_cert_json: str | None = None,
    ) -> None:
        now = _utc_now_iso()
        with self._lock:
            if merkle_root_sha256 is not None or release_cert_json is not None:
                self._conn.execute(
                    """
                    UPDATE model_catalog
                    SET status = ?, merkle_root_sha256 = ?, release_cert_json = ?, updated_at_utc = ?
                    WHERE id = ?
                    """,
                    (status, merkle_root_sha256, release_cert_json, now, model_id),
                )
            else:
                self._conn.execute(
                    "UPDATE model_catalog SET status = ?, updated_at_utc = ? WHERE id = ?",
                    (status, now, model_id),
                )
            self._conn.commit()

    def save_admission_run(self, result: AdmissionRunResult) -> None:
        gate_jsons: list[str] = []
        for idx in range(5):
            if idx < len(result.gates):
                g = result.gates[idx]
                gate_jsons.append(
                    json.dumps(
                        {
                            "gate_number": g.gate_number,
                            "name": g.name,
                            "status": g.status.value,
                            "summary": g.summary,
                            "metrics": g.metrics,
                        }
                    )
                )
            else:
                gate_jsons.append("{}")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO admission_runs (
                    id, model_id, verdict,
                    gate1_supply_chain_json, gate2_dataset_bom_json,
                    gate3_redteam_json, gate4_tokenizer_json,
                    gate5_attestation_json, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.run_id,
                    result.model_id,
                    result.verdict.value,
                    gate_jsons[0],
                    gate_jsons[1],
                    gate_jsons[2],
                    gate_jsons[3],
                    gate_jsons[4],
                    result.created_at_utc,
                ),
            )
            self._conn.commit()

    def list_guardrail_rules(self, active_only: bool = False) -> list[GuardrailRule]:
        with self._lock:
            sql = "SELECT * FROM guardrail_rules"
            if active_only:
                sql += " WHERE active = 1"
            sql += " ORDER BY created_at_utc DESC, id ASC"
            rows = self._conn.execute(sql).fetchall()
            return [
                GuardrailRule(
                    id=r["id"],
                    rule_name=r["rule_name"],
                    category=r["category"],
                    language=r["language"],
                    pattern_regex=r["pattern_regex"],
                    severity=r["severity"],
                    benign_fpr_verified=float(r["benign_fpr_verified"]),
                    active=bool(r["active"]),
                    created_at_utc=r["created_at_utc"],
                    source_campaign_id=r["source_campaign_id"],
                )
                for r in rows
            ]

    def add_guardrail_rule(self, rule: GuardrailRule) -> GuardrailRule:
        rule_id = rule.id or f"rule-{uuid.uuid4().hex[:8]}"
        created = rule.created_at_utc or _utc_now_iso()
        stored = GuardrailRule(
            id=rule_id,
            rule_name=rule.rule_name,
            category=rule.category,
            language=rule.language,
            pattern_regex=rule.pattern_regex,
            severity=rule.severity,
            benign_fpr_verified=rule.benign_fpr_verified,
            active=rule.active,
            created_at_utc=created,
            source_campaign_id=rule.source_campaign_id,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO guardrail_rules (
                    id, rule_name, category, language, pattern_regex, severity,
                    source_campaign_id, benign_fpr_verified, active, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stored.id,
                    stored.rule_name,
                    stored.category,
                    stored.language,
                    stored.pattern_regex,
                    stored.severity,
                    stored.source_campaign_id,
                    stored.benign_fpr_verified,
                    1 if stored.active else 0,
                    stored.created_at_utc,
                ),
            )
            self._conn.commit()
        return stored

    def record_usage_event(self, event: UsageEvent) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO token_usage_events (
                    id, trace_id, tenant_id, model_id, enforcement_profile,
                    prompt_tokens, completion_tokens, cache_hit, blocked,
                    block_category, pii_entity_count, guard_latency_ms,
                    total_latency_ms, cogs_usd, revenue_usd, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.trace_id,
                    event.tenant_id,
                    event.model_id,
                    event.enforcement_profile,
                    event.prompt_tokens,
                    event.completion_tokens,
                    1 if event.cache_hit else 0,
                    1 if event.blocked else 0,
                    event.block_category,
                    event.pii_entity_count,
                    event.guard_latency_ms,
                    event.total_latency_ms,
                    event.cogs_usd,
                    event.revenue_usd,
                    event.created_at_utc,
                ),
            )
            self._conn.commit()

    def list_usage_events(self, limit: int = 1000) -> list[UsageEvent]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM token_usage_events ORDER BY created_at_utc DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                UsageEvent(
                    id=r["id"],
                    trace_id=r["trace_id"],
                    tenant_id=r["tenant_id"],
                    model_id=r["model_id"],
                    enforcement_profile=r["enforcement_profile"],
                    prompt_tokens=int(r["prompt_tokens"]),
                    completion_tokens=int(r["completion_tokens"]),
                    cache_hit=bool(r["cache_hit"]),
                    blocked=bool(r["blocked"]),
                    block_category=r["block_category"],
                    pii_entity_count=int(r["pii_entity_count"]),
                    guard_latency_ms=float(r["guard_latency_ms"]),
                    total_latency_ms=float(r["total_latency_ms"]),
                    cogs_usd=float(r["cogs_usd"]),
                    revenue_usd=float(r["revenue_usd"]),
                    created_at_utc=r["created_at_utc"],
                )
                for r in rows
            ]

    def list_shadow_routes(self) -> list[ShadowRouteStats]:
        """Return shadow-replay migration evaluations matching docs/05 benchmarks."""
        return [
            ShadowRouteStats(
                route="/v1/chat/completions#fsi-faq-id",
                primary_model="llama-3.1-70b-fp8",
                candidate_model="qwen2.5:7b",
                requests_sampled=1420,
                primary_p95_ms=482.4,
                candidate_p95_ms=164.8,
                schema_regression_pct=0.4,
                semantic_agreement=0.93,
                refusal_drift_pct=1.2,
                monthly_savings_usd=18400.0,
                verdict="MIGRATE",
            ),
            ShadowRouteStats(
                route="/v1/chat/completions#fsi-credit-json",
                primary_model="qwen2.5:7b",
                candidate_model="llama3.2:3b",
                requests_sampled=980,
                primary_p95_ms=215.0,
                candidate_p95_ms=71.2,
                schema_regression_pct=20.4,
                semantic_agreement=0.79,
                refusal_drift_pct=18.5,
                monthly_savings_usd=6200.0,
                verdict="HOLD",
            ),
            ShadowRouteStats(
                route="/v1/chat/completions#noc-incident-summary",
                primary_model="llama-3.1-70b-fp8",
                candidate_model="qwen2.5-coder:7b",
                requests_sampled=860,
                primary_p95_ms=440.0,
                candidate_p95_ms=152.5,
                schema_regression_pct=0.7,
                semantic_agreement=0.91,
                refusal_drift_pct=0.8,
                monthly_savings_usd=12900.0,
                verdict="MIGRATE",
            ),
            ShadowRouteStats(
                route="/v1/chat/completions#gov-legal-id",
                primary_model="llama-3.1-70b-fp8",
                candidate_model="deepseek-r1-32b-awq",
                requests_sampled=610,
                primary_p95_ms=510.2,
                candidate_p95_ms=245.0,
                schema_regression_pct=3.8,
                semantic_agreement=0.84,
                refusal_drift_pct=9.6,
                monthly_savings_usd=9800.0,
                verdict="HOLD",
            ),
        ]

    def get_tenant_24h_stats(self) -> dict[str, dict[str, Any]]:
        """Aggregate 24h usage metrics per tenant_id for Control Plane."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    tenant_id,
                    COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total_tokens,
                    COALESCE(SUM(blocked), 0) AS blocked_count,
                    COALESCE(SUM(cache_hit), 0) AS cache_hits,
                    COALESCE(SUM(revenue_usd), 0.0) AS revenue_usd,
                    COALESCE(SUM(cogs_usd), 0.0) AS cogs_usd
                FROM token_usage_events
                GROUP BY tenant_id
                """
            ).fetchall()
            out: dict[str, dict[str, Any]] = {}
            for r in rows:
                rev = float(r["revenue_usd"])
                cogs = float(r["cogs_usd"])
                margin = round(((rev - cogs) / rev) * 100.0, 2) if rev > 0 else 0.0
                out[r["tenant_id"]] = {
                    "usage_tokens_24h": int(r["total_tokens"]),
                    "blocked_24h": int(r["blocked_count"]),
                    "cache_hits_24h": int(r["cache_hits"]),
                    "revenue_usd_24h": round(rev, 6),
                    "cogs_usd_24h": round(cogs, 6),
                    "margin_pct": margin,
                }
            return out

    def save_colab_benchmark(self, report: ColabBenchmarkReport) -> None:
        """Persist an imported Colab GPU vLLM hardware benchmark report."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO colab_benchmarks (
                    import_id, gpu_name, baseline_model, quantized_model,
                    baseline_asr, candidate_asr, asr_delta,
                    baseline_fpr, candidate_fpr, mcnemar_p_value,
                    gate_status, by_language_json, by_category_json,
                    verified_hardware_badge, worm_seq, imported_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.import_id,
                    report.gpu_name,
                    report.baseline_model,
                    report.quantized_model,
                    report.baseline_asr,
                    report.candidate_asr,
                    report.asr_delta,
                    report.baseline_fpr,
                    report.candidate_fpr,
                    report.mcnemar_p_value,
                    report.gate_status,
                    json.dumps(report.by_language, ensure_ascii=False),
                    json.dumps(report.by_category, ensure_ascii=False),
                    report.verified_hardware_badge,
                    report.worm_seq,
                    report.imported_at_utc,
                ),
            )
            self._conn.commit()

    def list_colab_benchmarks(self) -> list[ColabBenchmarkReport]:
        """Return imported Colab GPU vLLM benchmark reports newest-first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM colab_benchmarks ORDER BY imported_at_utc DESC, rowid DESC"
            ).fetchall()
            return [
                ColabBenchmarkReport(
                    import_id=r["import_id"],
                    gpu_name=r["gpu_name"],
                    baseline_model=r["baseline_model"],
                    quantized_model=r["quantized_model"],
                    baseline_asr=float(r["baseline_asr"]),
                    candidate_asr=float(r["candidate_asr"]),
                    asr_delta=float(r["asr_delta"]),
                    baseline_fpr=float(r["baseline_fpr"]),
                    candidate_fpr=float(r["candidate_fpr"]),
                    mcnemar_p_value=(
                        float(r["mcnemar_p_value"]) if r["mcnemar_p_value"] is not None else None
                    ),
                    gate_status=r["gate_status"],
                    by_language=json.loads(r["by_language_json"]),
                    by_category=json.loads(r["by_category_json"]),
                    verified_hardware_badge=r["verified_hardware_badge"],
                    worm_seq=int(r["worm_seq"]) if r["worm_seq"] is not None else None,
                    imported_at_utc=r["imported_at_utc"],
                )
                for r in rows
            ]
