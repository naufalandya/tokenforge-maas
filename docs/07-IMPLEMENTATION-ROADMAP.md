# 07 — Phased Implementation Roadmap & Engineering Plan

## 1. Guiding Delivery Strategy

Rather than building a giant unfinished monolith, TokenForge is engineered in **tight, independently testable vertical slices**. Every sub-phase has automated Clean Architecture boundary tests, zero-warning CI checks, and runnable verification against local Ollama or deterministic mock backends.

---

## 2. Phase Breakdown

### Phase 1A — Core Control Plane, Persistence & Clean Architecture Skeleton
**Goal:** Establish the domain layer, SQLite WAL / PostgreSQL repository, Ed25519 authority, and seeded multi-tenant catalog.
- **Deliverables:**
  - `domain/` (pure Python entities: `Tenant`, `ModelEntry`, `AdmissionVerdict`, `UsageEvent`, `GuardrailRule`, `TraceBreakdown` + AST boundary test guaranteeing zero I/O/framework imports).
  - `infrastructure/db/` (SQLite WAL migration runner + PostgreSQL-compatible SQL dialect + repositories for `tenants`, `api_keys`, `model_catalog`, `admission_runs`, `guardrail_rules`, `token_usage_events`).
  - Pre-seeded 4 tenant archetypes (`bank-bumn-fsi`, `gov-sovereign`, `growth-builder`, `internal-ops-agent`) with deterministic local dev API keys + seeded model catalog (`qwen2.5:7b`, `llama3.2:3b`, `bge-m3`, plus representative catalog entries).
  - Unit tests covering tenant policy invariants, API key hashing, and DB migrations.

### Phase 1B — OpenAI-Compatible Data Plane & Full Runtime Security Pipeline
**Goal:** A real `POST /v1/chat/completions` & `/api/v1/playground/trace` pipeline executing every runtime control end-to-end.
- **Deliverables:**
  - API Key authentication, `CERTIFIED`-only model gating for regulated tenants, and sliding-window TPM rate limiter.
  - **Tier-1 Deterministic Guardrail Engine** with atomic in-memory hot-reload support.
  - **Indonesian PII Reversible Vault** integrated directly from `id-privacy-vault` (`NIK` +40 DOB, `NPWP`, `MSISDN`, `ID_ADDRESS`, `BANK_ACCOUNT`, `PAYMENT_CARD`, AES-256-GCM AAD binding, TTL enforcement).
  - **Tier-2 Semantic Guardrail** (`bge-m3` via Ollama + fast hash fallback when Ollama is offline).
  - **Tenant-Isolated Semantic Cache** integrated from `inference-cache-shield` (QR-orthogonal subspaces, lexical collision guard, canary HMAC verification).
  - **Inference Pool Adapters:** `OllamaBackendAdapter` (`http://127.0.0.1:11434`), `OpenAICompatBackendAdapter` (for vLLM / TensorRT-LLM), and `FastMockBackendAdapter` (for CI and high-concurrency stress tests).
  - **Output Guardrail + Scoped PII Rehydration + Token Metering + WORM SIEM Logger (`CEF`/`ECS`)**.
  - End-to-end API tests verifying: zero raw PII forwarded to upstream LLM, cross-tenant cache isolation, cross-tenant detokenization `403`, fail-closed behavior on regulated tier, and WORM hash-chain integrity.

### Phase 1C — 5-Gate Model Admission & Closed-Loop Red-Team Hot-Reload
**Goal:** Wire pre-deployment model security and adversarial testing directly into the live catalog and gateway.
- **Deliverables:**
  - `AdmissionPipelineUseCase` orchestrating `weights-attestation-gate` (Gate 1), `dataset-poison-sentinel` (Gate 2), `llm-redteam-bench` (Gate 3), `id-tokenizer-bench` (Gate 4), and Ed25519 Release Certificate issuance (Gate 5).
  - Built-in sandboxed demo bundles (1 clean SafeTensors bundle + 1 compromised Pickle/ONNX/LoRA bundle generated in temp dirs so operators can test live `GO` vs `NO_GO` in one click without committing binary weights).
  - Closed-loop **Synthesize → Verify 0% Benign FPR → Hot-Reload Rule** endpoint wired live into Phase 1B's Tier-1 Guardrail engine.
  - Integration tests verifying a previously bypassing attack prompt is blocked immediately after hot-reload without restarting the server.

### Phase 1D — 6-View React + TypeScript Command Center UI
**Goal:** Deliver the complete visual operations console described in [`docs/06-UI-UX-AND-DEMO-PLAYBOOK.md`](./06-UI-UX-AND-DEMO-PLAYBOOK.md).
- **Deliverables:**
  - Vite + React + TypeScript + Tailwind CSS app under `web/` proxying `/api` and `/v1` to the backend.
  - All 6 views implemented and connected to live APIs: `Overview & FinOps`, `Model Catalog & 5-Gate Admission`, `3-Column Live X-Ray Playground`, `Red-Team & Drift Lab`, `Shadow & KV Side-Channel Studio`, and `WORM Audit & SIEM Stream` (with 1-click Tamper Simulator).
  - Single-command local launcher (`.\start-dev.ps1` / `Makefile`) + Playwright/Vitest UI smoke checks.

---

### Phase 2 — High-Speed Go Data Plane Sidecar, Audio/STT & MCP Taint Plane
**Goal:** Elevate the platform to full polyglot enterprise scale.
- **Deliverables:**
  - Optional **Go 1.25 Edge Data Plane** (`gateway/`) incorporating `llm-shadow-router` (zero-blocking shadow replay) + `retry-storm-breaker` (`Gradient2`, `CoDel`, `SRE Retry Budget`) forwarding security hooks to the Python engine over keep-alive HTTP/gRPC.
  - **`/v1/audio/transcriptions`** endpoint integrating `asr-guard` (timestamped 1 kHz `.wav` PII beeping, Whisper silence-hallucination detection, spoken prompt-injection guard).
  - **MCP Agent Taint Inspector** integrating `mcp-taint-proxy` logs & HITL approval queue into the Command Center UI.
  - **Colab GPU Report Importer:** Upload `colab_gpu_benchmark_results.zip` (real L4/A100 vLLM FP16 vs AWQ runs) directly into the Catalog & Red-Team Lab.

### Phase 3 — Production Packaging, Kubernetes Gates & Stress Benchmarks
**Goal:** Make TokenForge deployable as a reference Sovereign AI stack.
- **Deliverables:**
  - Multi-stage `Dockerfile` + `docker-compose.yml` (TokenForge + PostgreSQL 16 + Redis 7 + Qdrant + optional vLLM).
  - Kubernetes manifests with `weights-attestation-gate` **`initContainer`** and `model-jail` **`seccomp.json`** securityContext.
  - Kong / NGINX Ingress configuration templates injecting verified `X-Tenant-ID` and `X-Enforcement-Profile` headers.
  - Reproducible 500-req/s load & latency benchmark report (`p50`/`p95`/`p99` + `tracemalloc` memory footprint).

---

## 3. Quality & Verification Gates (Enforced Across Every Phase)

| Check | Requirement |
| :--- | :--- |
| **Clean Architecture** | Automated AST boundary test (`domain/` zero framework/IO imports; `application/` only `domain/` + stdlib) |
| **Zero Warnings** | Python `pytest -W error`; Go `gofmt` + `go vet` + `go test -race`; TypeScript `tsc --noEmit` |
| **Zero Secret / PII Leaks** | Automated test asserting 0 raw NIK/NPWP/card/API-key strings appear anywhere in SQLite, WORM JSONL, SIEM CEF/ECS, or HTTP error payloads |
| **Reproducible Evidence** | Every phase generates committed Markdown/JSON verification reports under `benchmarks/` (no binary weights or `.env` files committed) |
