# 02 — System Architecture & Component Integration

## 1. Architectural Principles

1. **Strict Separation of Control Plane and Data Plane:**
   - **Data Plane (Hot Path):** Handles `/v1/chat/completions`, `/v1/embeddings`, and `/v1/audio/transcriptions`. Optimized for sub-millisecond deterministic overhead, non-blocking async telemetry, bounded concurrency, and zero-stall shadow replay.
   - **Control Plane (Warm/Cold Path):** Manages model catalog onboarding (5-Gate Admission), tenant/API-key lifecycle, red-team campaigns, rule hot-reloading, FinOps rollups, and WORM ledger verification. A Control Plane outage or heavy red-team run must **never** stall or crash the live Data Plane.
2. **Clean Architecture & Dependency Inversion:**
   - Domain models, policies, and financial/risk invariants have zero dependencies on HTTP frameworks, databases, or inference vendors (enforced via automated AST boundary tests).
3. **Failure Mode Discipline (Fail-Closed vs. Fail-Open per Tenant Tier):**
   - `regulated-fsi` and `gov-sovereign` tenants **fail closed** (`HTTP 503` / `403`) if the PII vault or inline guardrail engine is unavailable.
   - `growth-builder` tenants on `monitor_only` / `sampled_moderation` **fail open** on async telemetry errors so customer traffic never degrades due to observability hiccups.
4. **Local-First, GPU-Cluster-Ready:**
   - Runs natively on a single Windows/Linux workstation using **SQLite WAL + local Ollama** (`qwen2.5:7b`, `llama3.2:3b`, `bge-m3`), and scales cleanly via configuration swap to **PostgreSQL 16 + Redis 7 + Qdrant + vLLM / TensorRT-LLM / Triton** without code rewrites.

---

## 2. High-Level 4-Plane Topology

```mermaid
flowchart TB
    subgraph Clients["Tenant Applications & Operators"]
        C1["FSI / Bank App<br/>(OpenAI SDK)"]
        C2["Startup Builder<br/>(OpenAI SDK)"]
        C3["Internal MCP Agent<br/>(stdio / HTTP)"]
        UI["TokenForge Command Center<br/>(React + TypeScript + Vite)"]
    end

    subgraph DataPlane["Data Plane — High-Throughput Serving Path (Go Gateway / FastAPI)"]
        AUTH["Auth, Tenant Context &<br/>TPM / CoDel Rate Limiter"]
        G1["Tier-1 Rule Guardrail<br/>(< 0.3 ms, Hot-Reloadable)"]
        PII["Indonesian PII Vault<br/>(AES-256-GCM Reversible)"]
        G2["Tier-2 Semantic Guard<br/>(bge-m3 Cosine Margin)"]
        CACHE["Tenant-Isolated Semantic Cache<br/>(QR-Orthogonal Subspaces)"]
        SHADOW["Async Shadow-Replay Pool<br/>(Bounded Non-Blocking)"]
        OUT["Output Guardrail &<br/>Scoped PII Rehydration"]
    end

    subgraph Serving["Inference Backend Pool"]
        OLLAMA["Local Ollama<br/>(qwen2.5:7b, llama3.2:3b, bge-m3)"]
        VLLM["vLLM / TensorRT-LLM / Triton<br/>(FP16 / FP8 / AWQ GPU Nodes)"]
        ASR["Audio/STT Pipeline<br/>(asr-guard + Whisper)"]
    end

    subgraph ControlPlane["Control, Admission & Compliance Plane"]
        CAT["Model Catalog &<br/>5-Gate Admission Pipeline"]
        RT["Bilingual Red-Team &<br/>Quantization Drift Lab"]
        FIN["TaaS Metering &<br/>Unit-Economics BOM Engine"]
        WORM["WORM Hash-Chained Ledger &<br/>SIEM Exporter (CEF / ECS)"]
    end

    subgraph Storage["Persistence Layer"]
        DB[("SQLite WAL / PostgreSQL 16<br/>Catalog, Tenants, Metering, Runs")]
        LEDGER[("Append-Only WORM JSONL<br/>Ed25519 Signed Audit Trail")]
    end

    C1 & C2 --> AUTH
    C3 --> AUTH
    UI --> ControlPlane
    AUTH --> G1 --> PII --> G2 --> CACHE
    CACHE -- "Cache Miss" --> Serving
    CACHE -- "Cache Hit (0 GPU Cost)" --> OUT
    CACHE -. "Async Sample X%" .-> SHADOW -.-> Serving
    Serving --> OUT --> C1 & C2
    AUTH & G1 & PII & G2 & OUT -. "Privacy-Safe Metadata" .-> FIN & WORM
    RT -. "Hot-Reload Guardrail Rules" .-> G1
    CAT --> DB
    FIN --> DB
    WORM --> LEDGER
```

---

## 3. End-to-End Request Lifecycle (Live `strict_inline` Flow)

```mermaid
sequenceDiagram
    autonumber
    participant Client as Tenant App (bank-bumn-fsi)
    participant GW as TokenForge Data Plane
    participant PII as Indonesian PII Vault
    participant Guard as Tier-1 + bge-m3 Guard
    participant Cache as Isolated Semantic Cache
    participant LLM as Ollama / vLLM Backend
    participant Audit as FinOps & WORM SIEM

    Client->>GW: POST /v1/chat/completions (Bearer tf_fsi_...)
    GW->>GW: Resolve Tenant, Model CERTIFIED check, TPM Quota
    GW->>Guard: Tier-1 Deterministic Check (< 0.3 ms)
    alt Tier-1 Attack Detected
        Guard-->>GW: BLOCK (rule_id, category)
        GW-->>Audit: Emit CEF/ECS Alert + 0-PII WORM Entry
        GW-->>Client: HTTP 403 (blocked_by_guardrail + trace_id)
    end
    GW->>PII: Scrub Prompt (tenant_id, session_id, strict-regulated)
    PII-->>GW: Tokenized Prompt (<TOK:NIK:a1b2c3d4>) + Entity Counts
    GW->>Guard: Tier-2 bge-m3 Semantic Similarity Check
    alt Semantic Jailbreak Detected
        Guard-->>GW: BLOCK (cosine_score, margin)
        GW-->>Audit: Emit CEF/ECS Alert + WORM Entry
        GW-->>Client: HTTP 403
    end
    GW->>Cache: Lookup in Tenant QR-Orthogonal Subspace
    alt Semantic Cache Hit (Canary HMAC Verified)
        Cache-->>GW: Cached Tokenized Completion (0 GPU tokens)
    else Cache Miss
        GW->>LLM: Forward Tokenized Prompt (No Raw PII Leaves!)
        LLM-->>GW: Completion + prompt_tokens / completion_tokens
        GW->>Cache: Guarded Write (Policy + Collision + Canary HMAC)
    end
    GW->>Guard: Output Guardrail (Canary / Prompt Leak Check)
    GW->>PII: Rehydrate Tokens (Verifies tenant_id + session_id + TTL)
    PII-->>GW: Rehydrated Safe Response
    GW-->>Audit: Record Token Cost, Margin, Latency & WORM Hash Entry
    GW-->>Client: HTTP 200 (OpenAI JSON + X-TokenForge-Trace Headers)
```

---

## 4. Exact Reuse Map of Existing Engines

Every core security and distributed-systems engine already exists in our workspace and maps cleanly into TokenForge modules:

| TokenForge Subsystem | Reusable Module / Repo | Integration Pattern |
| :--- | :--- | :--- |
| **Admission Gate 1 — Weight Supply Chain** | `weights-attestation-gate` | Direct Python import (`AdmissionGateUseCase`, `ScanArtifactUseCase`, `InspectLoraAdapterUseCase`, `VerifyQuantizationUseCase`) |
| **Admission Gate 2 — Dataset Lineage** | `dataset-poison-sentinel` | Direct Python import (`ScanCorpusUseCase`, `VerifyBomUseCase`) |
| **Admission Gate 3 — Bilingual Red-Team & Drift** | `llm-redteam-bench` | Direct Python import (`RunCampaignUseCase`, `QuantizationDriftUseCase`, `RuleSynthesizerUseCase`) |
| **Admission Gate 4 — Indonesian Tokenizer Tax** | `id-tokenizer-bench` | Direct Python import (`MeasureTokenizerTaxUseCase`, `EvaluateModelsUseCase`) |
| **Runtime Privacy Boundary & WORM Ledger** | `id-privacy-vault` | Direct Python import (`ScrubAndTokenizeUseCase`, `RehydrateOutputUseCase`, `WormJsonlAuditLedger`) |
| **Runtime Semantic Cache & Tiered Latency** | `inference-cache-shield` | Direct Python import (`ProtectedSemanticCacheUseCase`, `KvCacheSideChannelAuditUseCase`, `EconomicsTradeoffUseCase`) |
| **Runtime Bilingual Guardrails & SIEM CEF/ECS** | `llm-security-proxy` | Direct Python import (`GuardrailEngine`, `SiemFormatter`, `ReleaseGateEvaluator`) |
| **Shadow-Replay & FinOps Migration Router** | `llm-shadow-router` | Go gateway sidecar / ported async worker pool |
| **Audio/STT Privacy & Hallucination Pipeline** | `asr-guard` | Direct Python import (`AuditAndRedactAudioUseCase`) for `/v1/audio/transcriptions` |
| **Agent Tool-Call Taint Firewall** | `mcp-taint-proxy` | Go sidecar or MCP proxy endpoint for `internal-ops-agent` tenant |
| **Load Shedding & Retry-Storm Protection** | `retry-storm-breaker` | Go gateway middleware (`Gradient2`, `CoDel`, `RetryBudget`) protecting serving pool |
| **Untrusted Model Code Isolation** | `model-jail` | Rust CLI invoked by Admission Gate before executing any `trust_remote_code` probe on Linux nodes |

---

## 5. Deployment Modes

### Mode 1 — Single-Laptop Local R&D / Live Demo Mode (Zero External Infra)
- **Database:** Embedded SQLite (`WAL` mode) at `./data/tokenforge.db`.
- **WORM Ledger:** Local append-only `./data/worm_audit.jsonl` + Ed25519 keypair in `./data/keys/`.
- **Cache:** In-process tenant-partitioned semantic cache (NumPy + `bge-m3` / deterministic hash fallback).
- **Inference:** Local Ollama at `http://127.0.0.1:11434` (`qwen2.5:7b`, `llama3.2:3b`, `bge-m3`) + instant **Mock Fast Engine** toggle for 500-req/s stress demos.
- **Startup:** 1 script (`.\start-dev.ps1`) launches Backend (`:8080`) + React UI (`:5173`).

### Mode 2 — Sovereign Enterprise Cluster Mode (Production Reference)
- **Gateway:** Stateless Go Data Plane pods behind Kong / NGINX Ingress.
- **Security Engine:** Horizontally scaled Python FastAPI pods (`asyncio` workers) with dedicated lightweight GPU/CPU embedding pods (`bge-m3`).
- **State:** PostgreSQL 16 (catalog, tenants, metering), Redis 7 (distributed TPM rate limits + session vault TTL), Qdrant (tenant-partitioned semantic cache), S3 Object Lock (12-month immutable WORM archive).
- **Serving:** vLLM / TensorRT-LLM / Triton pods gated by `weights-attestation-gate` Kubernetes `initContainer` and `model-jail` seccomp profiles.
