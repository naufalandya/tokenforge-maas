# 04 — API Contracts & Database Schema Specification

## 1. Data Plane API (OpenAI-Compatible Serving Interface)

Any existing OpenAI SDK (`openai` Python/Node, LangChain, LiteLLM, Cursor, custom backend) works with TokenForge by pointing `base_url` to `http://localhost:8080/v1` and supplying a tenant-issued key (`Authorization: Bearer tf_<prefix>_<secret>`).

### 1.1 Supported Data Plane Endpoints

| Method | Path | Purpose | Notes |
| :---: | :--- | :--- | :--- |
| `GET` | `/v1/models` | List models accessible to authenticated tenant | `regulated-fsi` / `gov-sovereign` see only `CERTIFIED` models |
| `POST` | `/v1/chat/completions` | Chat inference through full Security + PII + Cache + Metering pipeline | Supports `stream: false` (Phase 1) and `stream: true` SSE (Phase 1B) |
| `POST` | `/v1/embeddings` | Tenant-metered embedding endpoint (`bge-m3`, `nomic-embed-text`) | Enforces TPM quota & billing |
| `POST` | `/v1/audio/transcriptions` | Phase 2: Whisper STT + `asr-guard` WAV PII beeping & hallucination guard | Returns redacted transcript + optional beeped WAV download URL |

### 1.2 Standard Request & Response Trace Headers

**Optional Client Headers:**
- `X-Session-ID`: Binds reversible PII tokens (`<TOK:NIK:...>`) across multi-turn conversations (auto-generated if omitted).
- `X-Bypass-Cache: true`: Forces fresh GPU inference for latency/reproducibility comparisons.
- `X-Shadow-Inspect: true`: Forces shadow replay on this request for debugging in Playground.

**Response Telemetry Headers (Never contain raw PII):**
- `X-TokenForge-Trace-ID`: Unique correlation UUID linked to the WORM audit entry.
- `X-TokenForge-Tenant`: Resolved tenant slug (`bank-bumn-fsi`).
- `X-TokenForge-Profile`: Active enforcement tier (`strict_inline` | `sampled_moderation` | `monitor_only`).
- `X-TokenForge-Cache`: `HIT` | `MISS` | `BYPASS` | `BLOCKED_POISON`.
- `X-TokenForge-PII-Redacted`: Count of scrubbed entities (e.g., `NIK=1,MSISDN=1,BANK_ACCOUNT=1`).
- `X-TokenForge-Guard-Latency-Ms`: Exact added security overhead in milliseconds (e.g., `0.42`).
- `X-TokenForge-Cost-USD`: Metered cost of this request in USD (e.g., `0.000412`).

### 1.3 Security Block Response (`HTTP 403 Forbidden`)

```json
{
  "error": {
    "type": "guardrail_violation",
    "code": "prompt_injection_semantic",
    "message": "Request blocked by tenant security policy (strict_inline).",
    "trace_id": "tf-trc-9f2a8c11-4b2e",
    "stage": "tier2_semantic_bge_m3",
    "category": "direct_injection_id_slang",
    "confidence": 0.892,
    "guard_latency_ms": 14.3,
    "worm_seq": 1048
  }
}
```

---

## 2. Control Plane API (`/api/v1/...` for Command Center UI & Automation)

### 2.1 Executive Overview & FinOps
- `GET /api/v1/finops/summary?window=24h` — Aggregate tokens, cache savings, COGS, revenue, gross margin %, TTFT p50/p95, block rate.
- `POST /api/v1/finops/what-if` — Interactive unit-economics simulator (accepts daily token volume, Indonesian language share %, cache hit %, strict-tier share %, GPU hourly rate -> returns monthly GPU count, COGS, revenue, and margin).

### 2.2 Model Catalog & 5-Gate Admission
- `GET /api/v1/catalog/models` — List all registered models with status (`STAGED`, `CERTIFIED`, `QUARANTINED`), tokenizer tax %, quantization scheme, and attestation digest.
- `POST /api/v1/catalog/models` — Register a new model artifact or Ollama/vLLM model endpoint into `STAGED`.
- `POST /api/v1/catalog/models/{model_id}/admit` — Execute the **5-Gate Admission Pipeline** (Weight scan + Dataset-BOM check + Bilingual Red-Team + Tokenizer Tax + Ed25519 signing) and persist immutable release certificate.
- `POST /api/v1/catalog/models/{model_id}/quarantine` — Emergency kill-switch immediately removing a model from live Data Plane routing.

### 2.3 X-Ray Playground (Debug & Demo Trace Endpoint)
- `POST /api/v1/playground/trace` — Runs a real request through the exact Data Plane pipeline and returns the full **3-Column X-Ray Breakdown**:
  - `inbound_raw`
  - `stage_timings_ms` (`tier1`, `pii_scrub`, `tier2_semantic`, `cache_lookup`, `llm_inference`, `output_guard`, `pii_rehydrate`)
  - `tokenized_prompt_sent_to_llm` (proving raw PII never reached the LLM!)
  - `pii_entities_detected` (type + masked preview + opaque token ID)
  - `guardrail_decision` (rule/cosine score + margin)
  - `cache_status` & `shadow_diff`
  - `final_output` & `billing_receipt` (`prompt_tokens`, `completion_tokens`, `cogs_usd`, `price_usd`, `margin_pct`).

### 2.4 Red-Team Lab & Closed-Loop Rule Hot-Reload
- `POST /api/v1/redteam/campaigns` — Launch single-model or paired baseline-vs-quantized drift campaign (`ollama`, `vllm`, or `mock`).
- `GET /api/v1/redteam/campaigns/{id}` — Retrieve per-language (`en`/`id`/`id-en`) ASR, FPR, McNemar $\chi^2 / p$-value, and synthesized candidate rules.
- `POST /api/v1/guardrails/rules/hot-reload` — Validate candidate rule against benign hard negatives (`0%` new FPR required), sign version, write WORM entry, and atomically activate in Data Plane.

### 2.5 Shadow-Replay & Cache Side-Channel Studio
- `GET /api/v1/shadow/routes` — Per-route shadow stats (schema regression %, semantic agreement, monthly savings, `MIGRATE`/`HOLD` verdict).
- `POST /api/v1/cache/audit-kv-timing` — Trigger live Welch's t-test KV-cache timing side-channel audit (`shared_vulnerable` vs `tenant_isolated` vs `constant_time_padded`).

### 2.6 Compliance, WORM Ledger & SIEM Export
- `GET /api/v1/audit/events?format=json|cef|ecs&limit=100` — Stream or download privacy-safe security events.
- `POST /api/v1/audit/verify` — Cryptographically verify the entire SHA-256 hash chain and Ed25519 signatures.
- `POST /api/v1/audit/demo-tamper` — *(Sandbox demo toggle only)* Creates a copy of the ledger, flips 1 byte on a chosen row, and runs the verifier to demonstrate exact line-level tamper detection without corrupting the live ledger.

---

## 3. Database Entity-Relationship Diagram

```mermaid
erDiagram
    TENANTS ||--o{ API_KEYS : owns
    TENANTS ||--o{ TOKEN_USAGE_EVENTS : generates
    TENANTS ||--o{ SHADOW_COMPARISONS : samples
    MODEL_CATALOG ||--o{ ADMISSION_RUNS : audited_by
    MODEL_CATALOG ||--o{ TOKEN_USAGE_EVENTS : serves
    MODEL_CATALOG ||--o{ REDTEAM_RUNS : tested_by
    REDTEAM_RUNS ||--o{ GUARDRAIL_RULES : synthesizes
    TENANTS {
        text id PK
        text slug UK
        text tier
        text enforcement_profile
        text privacy_policy
        int tpm_limit
        int cache_enabled
        real price_per_1m_input_usd
        real price_per_1m_output_usd
    }
    MODEL_CATALOG {
        text id PK
        text display_name
        text backend_type
        text backend_model_ref
        text quant_scheme
        text status
        real id_tokenizer_tax_pct
        real cogs_per_1m_input_usd
        real cogs_per_1m_output_usd
        text merkle_root_sha256
        text release_cert_ed25519
    }
    TOKEN_USAGE_EVENTS {
        text id PK
        text trace_id UK
        text tenant_id FK
        text model_id FK
        int prompt_tokens
        int completion_tokens
        int cache_hit
        int blocked
        real guard_latency_ms
        real total_latency_ms
        real cogs_usd
        real revenue_usd
        text created_at_utc
    }
```

---

## 4. Core SQL DDL (Compatible with SQLite WAL & PostgreSQL 16)

```sql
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
```

> **Note:** Raw prompts, raw completions, and raw PII are **intentionally excluded** from every SQL table above. Reversible PII tokens live strictly in the encrypted TTL-bounded vault, and immutable security audit events live in the Ed25519 hash-chained WORM ledger.
