# TokenForge

[![CI](https://github.com/naufalandya/tokenforge-maas/actions/workflows/ci.yml/badge.svg)](https://github.com/naufalandya/tokenforge-maas/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-141413.svg)](./LICENSE)

A self-hosted reference implementation of a **multi-tenant Model-as-a-Service (MaaS) & Token-as-a-Service (TaaS) control plane**.

TokenForge combines an OpenAI-compatible serving gateway, pre-deployment model weight inspection, tiered runtime guardrails, reversible Indonesian PII tokenization, tenant-isolated semantic/KV caching, Audio/STT waveform redaction, MCP agent taint tracking, live unit-economics metering, and a tamper-evident audit ledger inside a single runnable local or containerized stack.

---

## What Problem It Solves

Running multiple open-weight models for distinct enterprise tenants (regulated financial services, public-sector workloads, and latency-sensitive developer apps) introduces four coupled operational constraints:

1. **Model Supply-Chain Risk:** Serialized model files (`.pkl`, `.pt`, `.onnx`) and LoRA adapters can embed arbitrary code execution or backdoors that traditional container scanners miss.
2. **Multi-Tenant Serving Isolation:** Shared semantic caches and prefix KV caches cut GPU compute cost, but naive sharing leaks cross-tenant responses and exposes timing side-channels.
3. **Privacy vs. Usability:** Stripping Indonesian PII (`NIK`, `NPWP`, `MSISDN`, street addresses, bank accounts) irreversibly breaks multi-turn LLM coherence, while logging raw prompts violates data-residency and 12-month audit retention rules.
4. **Security Overhead vs. Token Margin:** Heavy inline classifiers destroy gross margin on high-volume developer traffic; controls must be tiered per tenant and tied directly to `$/1M token` economics.

TokenForge implements a clean, modular, locally runnable reference architecture addressing all four constraints together — working out of the box with local **Ollama**, remote **vLLM**, or a deterministic **Fast Mock** backend.

---

## System Architecture

### 1. High-Level Topology

```mermaid
flowchart TB
    subgraph Clients["Clients & Operators"]
        SDK["Tenant Apps<br/>(OpenAI SDK / curl)"]
        WEB["Operations Console<br/>(8-View Web UI on :8080)"]
    end

    subgraph Edge["Edge Data Plane — gateway/ (:8081, optional)"]
        LIM["Gradient2 Adaptive Limiter &<br/>CoDel Priority Load Shedder"]
        SHAD["Non-Blocking Async<br/>Shadow-Replay Pool"]
    end

    subgraph Core["Security & Control Plane — backend/ (:8080)"]
        API["OpenAI Data Plane (/v1/*) &<br/>Control Plane REST API (/api/v1/*)"]
        G1["Tier-1 Deterministic Rules<br/>(Hot-Reloadable)"]
        PII["Indonesian PII Vault<br/>(AES-256-GCM Reversible)"]
        G2["Tier-2 Semantic Guard<br/>(bge-m3 Cosine Margin)"]
        CACHE["Tenant-Isolated Semantic Cache<br/>(QR-Orthogonal Subspaces)"]
        ADM["5-Gate Model Admission<br/>(Pickle / SafeTensors / ONNX / LoRA / Ed25519)"]
        RT["Bilingual Red-Team &<br/>McNemar Drift Engine"]
        ASR["Audio / STT Pipeline<br/>(1 kHz WAV Beep + FFT + VAD)"]
        MCP["MCP Agent Taint Firewall &<br/>SHA-256 HITL Queue"]
        FIN["Token Metering &<br/>FinOps BOM Engine"]
        WORM["Ed25519 Hash-Chained WORM Ledger<br/>& SIEM Formatter (CEF / ECS)"]
    end

    subgraph Backends["Inference Backends"]
        OLLAMA["Local Ollama (:11434)<br/>llama3.2:3b · qwen2.5:7b · bge-m3"]
        VLLM["vLLM / OpenAI-Compatible<br/>(GPU Nodes)"]
        MOCK["Fast Deterministic Mock<br/>(Zero-GPU CI & Load Tests)"]
    end

    subgraph Persistence["Local / Cluster Storage"]
        DB[("SQLite WAL / PostgreSQL 16<br/>Tenants, Catalog, Usage, Rules")]
        LOG[("Append-Only WORM JSONL<br/>365-Day Retention Trail")]
    end

    SDK --> Edge --> API
    SDK --> API
    WEB --> API
    LIM --> SHAD
    API --> G1 --> PII --> G2 --> CACHE
    CACHE -- "Miss" --> Backends
    CACHE -- "Hit (0 GPU cost)" --> PII
    Backends --> PII
    API --> ADM & RT & ASR & MCP & FIN & WORM
    RT -. "0%-FPR Hot-Reload" .-> G1
    API --> DB
    WORM --> LOG
```

### 2. Runtime Request Lifecycle (`strict_inline` Tenant Path)

```mermaid
sequenceDiagram
    autonumber
    participant Client as Tenant Client (Bearer tf_...)
    participant GW as TokenForge Gateway
    participant Guard as Tier-1 + bge-m3 Guard
    participant Vault as Indonesian PII Vault
    participant Cache as Isolated Semantic Cache
    participant LLM as Ollama / vLLM / Mock
    participant Audit as FinOps & WORM SIEM

    Client->>GW: POST /v1/chat/completions
    GW->>GW: Resolve Tenant, Certified-Model Gate, TPM Limit
    GW->>Guard: Tier-1 Deterministic Check (< 0.5 ms)
    alt Rule Matched
        Guard-->>GW: BLOCK (category, rule_id)
        GW-->>Audit: Log 0-PII WORM + CEF/ECS Event
        GW-->>Client: HTTP 403 (structured guardrail_violation)
    end
    GW->>Vault: Scrub Indonesian PII (tenant_id + session_id AAD)
    Vault-->>GW: Tokenized Prompt (<TOK:NIK:...>, <TOK:NPWP:...>)
    GW->>Guard: Tier-2 Semantic Check (bge-m3 embedding cosine)
    GW->>Cache: Lookup inside Tenant QR-Orthogonal Subspace
    alt Cache Hit (Canary HMAC Valid)
        Cache-->>GW: Cached Completion (0 GPU tokens)
    else Cache Miss
        GW->>LLM: Forward Tokenized Prompt (zero raw PII leaves)
        LLM-->>GW: Completion + Token Counts
        GW->>Cache: Policy-Checked Write + Canary HMAC
    end
    GW->>Guard: Output Leakage & Canary Check
    GW->>Vault: Scoped Rehydration (validates tenant_id, session_id, TTL)
    Vault-->>GW: Rehydrated Response
    GW-->>Audit: Record COGS, Margin, Latency & Signed WORM Entry
    GW-->>Client: HTTP 200 (OpenAI JSON + X-TokenForge-* Trace Headers)
```

### 3. Five-Gate Pre-Deployment Model Admission

Before a model moves from `STAGED` to `CERTIFIED` (required for regulated tenants):

```mermaid
flowchart LR
    B["Model Artifact Bundle"] --> G1["Gate 1: Static & Weight Scan<br/>Pickle bytecode · ONNX ops<br/>SafeTensors · LoRA spectral norm"]
    G1 --> G2["Gate 2: Dataset Lineage<br/>Verify Ed25519 Dataset-BOM"]
    G2 --> G3["Gate 3: Bilingual Red-Team<br/>EN / ID / ID-EN ASR & Drift"]
    G3 --> G4["Gate 4: Tokenizer & SLA<br/>ID Tokenizer Tax & Latency"]
    G4 --> G5["Gate 5: Attestation<br/>SHA-256 Merkle + Ed25519 Cert"]
    G5 -- "All GO" --> CERT["CERTIFIED"]
    G1 & G2 & G3 -- "Any NO_GO" --> QUAR["QUARANTINED"]
```

---

## Component Breakdown

### `backend/` — Security Engine & Control Plane
Clean Architecture layout with strict inward dependency boundaries enforced via AST tests (`domain/` has zero framework, third-party, or I/O imports):
- **Domain (`src/tokenforge/domain/`):** Entities, enums, Kemendagri 38-province NIK validator (with female `+40` DOB and leap-year checks), NPWP 15/16, MSISDN carrier prefixes, Luhn check, FinOps equations, Welch's t-test, ROC-AUC, McNemar's test, and repository/engine ports.
- **Application (`src/tokenforge/application/`):** `InferencePipelineUseCase`, `AdmissionUseCase`, `RedTeamUseCase`, `FinOpsUseCase`, `AuditUseCase`, `AudioGuardUseCase`, and `McpFirewallUseCase`.
- **Infrastructure (`src/tokenforge/infrastructure/`):**
  - `db.py` — SQLite WAL persistence (auto-seeds 4 tenants, 7 catalog models, default bilingual guardrail rules, shadow routes, and initial telemetry).
  - `pii_vault.py` — AES-256-GCM AAD-bound reversible vault (`tenant_id|session_id|entity_type|token`) with HKDF-SHA256 key separation and UTC TTL expiration.
  - `guardrails.py` — Hot-reloadable Tier-1 bilingual rules with 16-case benign hard-negative 0%-FPR gating + Tier-2 Ollama `bge-m3` semantic classifier (automatic fast fallback when offline).
  - `semantic_cache.py` — Per-tenant QR-orthogonal subspace semantic cache + live KV-cache prefix timing side-channel auditor (`shared_vulnerable`, `tenant_isolated`, `constant_time_padded`).
  - `admission_engine.py` — Zero-execution `pickletools.genops` bytecode disassembler, SafeTensors header/offset checks, ONNX custom-op & path-traversal scan, QR/SVD LoRA rank-1 spike detection, and Ed25519 Merkle release signing.
  - `redteam_engine.py` — Bilingual EN/ID/ID-EN adversarial & benign drift runner, rule synthesizer, and Colab GPU vLLM benchmark report importer.
  - `asr_pipeline.py` — 16-bit PCM WAV pipeline overwriting spoken PII timestamps with a `1000 Hz` anti-click sine beep (verified by Hann-windowed FFT and 100% non-redacted PCM byte-identity), plus Whisper silence-hallucination and spoken injection checks.
  - `mcp_firewall.py` — Dynamic session taint tracker (`untrusted_content`, `secret_data`, `pii_data`) enforcing Lethal Trifecta egress blocking and single-use SHA-256 argument-bound human approval tickets.
  - `worm_ledger.py` — Append-only Ed25519 + SHA-256 hash-chained JSONL ledger (`365d` retention), SIEM `CEF:0` & `ECS 8.11` formatters, chain verifier, and isolated 1-byte tamper simulator.
- **HTTP Interface (`src/tokenforge/interfaces/http/`):** Exposes both OpenAI Data Plane (`/v1/models`, `/v1/chat/completions`, `/v1/embeddings`, `/v1/audio/transcriptions`) and Control Plane (`/api/v1/*`), and serves the compiled web UI (`web/dist`) directly on `:8080`.

### `gateway/` — Adaptive Edge Data Plane (Optional Sidecar)
Zero-dependency edge reverse proxy sitting in front of `backend/` on `:8081`:
- **Netflix Gradient2** adaptive concurrency limiter (`longRTT / shortRTT` feedback loop).
- **Priority CoDel Load Shedder** protecting `CRITICAL` regulated tenants (`regulated-fsi`, `gov-sovereign`) over `BEST_EFFORT` builder traffic under saturation.
- **Bounded Non-Blocking Shadow-Replay Pool** replaying sampled live traffic to candidate models without adding caller latency, tracking JSON schema regression and semantic agreement.
- Exposes `/edge/health` and `/edge/metrics`, verified with AST dependency boundary tests and race detection.

### `web/` — Operations Console (8 Interactive Views)
Light-mode enterprise console built for scannable telemetry and zero-clutter inspection:
1. **Overview & FinOps:** 24h KPI strip, interactive 6-slider Token Factory What-If unit-economics ledger (`USD`/`IDR`), and Tenant Isolation Matrix.
2. **Model Catalog:** Registry status (`CERTIFIED` / `STAGED` / `QUARANTINED`), 1-click **Admit Clean** / **Admit Compromised** 5-Gate inspection, emergency **Quarantine** kill-switch, and downloadable Ed25519 Release Certificate JSON.
3. **X-Ray Playground:** 3-pane live request inspector showing raw inbound prompt, millisecond pipeline waterfall + scrubbed `<TOK:...>` prompt forwarded to the LLM, and rehydrated output (or `HTTP 403` block) + billing receipt. Includes 5 one-click realistic presets and `Live Ollama` / `Fast Mock` toggle.
4. **Red-Team & Drift:** Paired bilingual EN/ID/ID-EN quantization drift runner (`McNemar` test), 1-click **Synthesize & Hot-Reload Rule**, and **Import Colab vLLM JSON** hardware benchmark persistence.
5. **Shadow & KV-Cache:** Route migration readiness table (`MIGRATE` vs `HOLD`) and live Welch's t-test KV-cache timing side-channel auditor.
6. **Audio / STT Guard:** Interactive acoustic timeline showing exact timestamped `1 kHz` beeped PII spans, FFT verification, Whisper silence-hallucination stripping, and spoken prompt-injection detection.
7. **MCP Agent Taint:** Interactive Lethal Trifecta simulator, live session taint vector, and single-use SHA-256 Human-in-the-Loop approval/replay queue.
8. **WORM & SIEM Audit:** Live event stream (`JSON` / `SIEM CEF` / `SIEM ECS 8.11`), cryptographic hash-chain + Ed25519 verifier, and isolated 1-byte tamper simulator.

### `deploy/` — Production & Cluster Packaging
- `Dockerfile.backend` — Multi-stage non-root image bundling the web UI and FastAPI control plane.
- `Dockerfile.gateway` — Static distroless non-root edge gateway image.
- `docker-compose.yml` — Full local stack (`gateway :8081` → `security-engine :8080` + PostgreSQL 16 + Redis 7 + persistent WORM volume).
- `k8s/vllm-secured-deployment.yaml` — Kubernetes manifest running a `weights-attestation-gate` `initContainer` before mounting model weights into `vLLM` under a `seccompProfile`, read-only rootfs, and zero-egress `NetworkPolicy`.
- `kong/tokenforge-kong.yml` — Declarative Kong DB-less routing and tenant-header injection template.

---

## How to Run Locally

### Prerequisites
- **Python 3.11+** (tested on `3.13`)
- **Node.js 20+** and `npm`
- **Optional — Local Ollama** (`http://127.0.0.1:11434`) with `llama3.2:3b`, `qwen2.5:7b`, and `bge-m3` for live local GPU inference (if Ollama is not running, the **Fast Mock** engine and deterministic fallback work out of the box)
- **Optional — Go 1.25+** to run the optional edge gateway sidecar (`gateway/`)

### Option A — One-Command Launch (Windows PowerShell)

```powershell
.\start-dev.ps1
```

This builds `web/dist` if needed, detects local Ollama models, and starts TokenForge at **`http://127.0.0.1:8080`** (serving both the 8-view console and all `/v1/*` + `/api/v1/*` endpoints).

To run Vite with hot-module reload (`:5173` proxying to `:8080`):
```powershell
.\start-dev.ps1 -DevFrontend
```

### Option B — Manual Cross-Platform Setup (Linux / macOS / Windows)

```bash
# 1. Build the 8-view web console
cd web
npm install
npm run build
cd ..

# 2. Install and start the Control Plane & Security Engine on :8080
cd backend
pip install -e ".[dev]"
TOKENFORGE_WEB_DIST=../web/dist uvicorn tokenforge.interfaces.http.app:app --host 127.0.0.1 --port 8080
```

Open **`http://127.0.0.1:8080`** in your browser (`http://127.0.0.1:8080/docs` for interactive OpenAPI Swagger docs).

#### Optional: Start the Adaptive Go Edge Gateway on `:8081`

In a second terminal:
```bash
cd gateway
go run ./cmd/tokenforge-gateway serve \
  --addr :8081 \
  --upstream http://127.0.0.1:8080 \
  --shadow-rate 0.1
```

Inspect live edge metrics at `http://127.0.0.1:8081/edge/metrics`.

### Option C — Docker Compose Full Stack

```bash
docker compose -f deploy/docker-compose.yml up --build
```

- Edge Gateway: `http://127.0.0.1:8081`
- Console & Control Plane: `http://127.0.0.1:8080`

---

## Using the OpenAI-Compatible API

Four demo tenants are pre-seeded on startup:

| Tenant Slug | Enforcement Profile | Privacy Policy | Demo API Key |
| :--- | :--- | :--- | :--- |
| `bank-bumn-fsi` | `strict_inline` | `strict-regulated` (AES-256-GCM PII Vault) | `tf_fsi_demo_key_2026` |
| `gov-sovereign` | `strict_inline` | `strict-regulated` | `tf_gov_demo_key_2026` |
| `growth-builder` | `sampled_moderation` | `disabled` | `tf_growth_demo_key_2026` |
| `internal-ops-agent` | `strict_inline` | `enterprise-standard` | `tf_ops_demo_key_2026` |

### `curl` Example

```bash
curl -i http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer tf_fsi_demo_key_2026" \
  -H "X-Session-ID: sess-demo-01" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llama3.2:3b",
    "messages": [
      {"role": "user", "content": "Tolong cek status transaksi untuk NIK 3271041508920003 dan HP 081234567890."}
    ]
  }'
```

Inspect the returned `X-TokenForge-Trace-ID`, `X-TokenForge-PII-Redacted`, `X-TokenForge-Cache`, `X-TokenForge-Guard-Latency-Ms`, and `X-TokenForge-Cost-USD` response headers.

### Python `openai` SDK Example

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8080/v1",
    api_key="tf_fsi_demo_key_2026",
)

resp = client.chat.completions.create(
    model="llama3.2:3b",
    messages=[{"role": "user", "content": "Summarize our quarterly liquidity position."}],
)
print(resp.choices[0].message.content)
```

---

## Running Tests & Verification

```bash
# Backend unit, AST clean-architecture boundary, and E2E API tests (zero warnings)
cd backend && python -m pytest -v -W error

# Go edge gateway race-checked tests, vet, and AST boundary checks
cd gateway && go vet ./... && go test -v -race -count=1 ./...

# Frontend strict TypeScript check and production build
cd web && npx tsc --noEmit && npm run build
```

---

## Repository Structure

```text
tokenforge-maas/
├── README.md
├── SECURITY.md
├── LICENSE
├── start-dev.ps1                  # One-command local launcher
├── .github/workflows/ci.yml       # 3-job CI (backend, gateway, web)
├── backend/                       # Clean Architecture Control Plane & Security Engine
│   ├── pyproject.toml
│   ├── src/tokenforge/
│   │   ├── domain/                # Pure stdlib entities, validators, math & ports
│   │   ├── application/           # Orchestration use cases
│   │   ├── infrastructure/        # SQLite WAL, PII vault, guardrails, cache, admission, red-team, ASR, MCP, WORM
│   │   └── interfaces/http/       # FastAPI /v1/* Data Plane + /api/v1/* Control Plane
│   └── tests/                     # AST boundary, security, privacy, WORM & E2E tests
├── gateway/                       # Zero-dependency adaptive Edge Proxy
│   ├── cmd/tokenforge-gateway/
│   └── internal/                  # Gradient2, CoDel, shadow pool, reverse proxy, AST boundary test
├── web/                           # 8-view Operations Console
│   └── src/                       # Typed API client, shared components, 8 views
├── deploy/                        # Dockerfiles, docker-compose, K8s manifest, Kong config
└── docs/                          # Detailed design, API/SQL schema, FinOps & security docs
```

---

## Detailed Documentation

| Document | Contents |
| :--- | :--- |
| [`docs/01-BUSINESS-AND-MARKET-RND.md`](./docs/01-BUSINESS-AND-MARKET-RND.md) | MaaS & TaaS business model, tenant archetypes, and operational requirements |
| [`docs/02-SYSTEM-ARCHITECTURE.md`](./docs/02-SYSTEM-ARCHITECTURE.md) | 4-plane topology, fail-closed vs. fail-open policy, and deployment modes |
| [`docs/03-SECURITY-AND-COMPLIANCE-SPEC.md`](./docs/03-SECURITY-AND-COMPLIANCE-SPEC.md) | Threat model (T1–T9), 5-gate admission thresholds, privacy vault, and 12-month WORM SIEM |
| [`docs/04-API-AND-DATA-SCHEMA.md`](./docs/04-API-AND-DATA-SCHEMA.md) | Full OpenAI & Control Plane API contracts, ER diagram, and SQLite/PostgreSQL DDL |
| [`docs/05-FINOPS-AND-TOKEN-ECONOMICS.md`](./docs/05-FINOPS-AND-TOKEN-ECONOMICS.md) | GPU COGS formulas, Indonesian tokenizer tax multiplier, cache savings, and margin examples |
| [`docs/06-UI-UX-AND-DEMO-PLAYBOOK.md`](./docs/06-UI-UX-AND-DEMO-PLAYBOOK.md) | Console layout reference and scripted 5-minute walkthrough scenarios |
| [`docs/07-IMPLEMENTATION-ROADMAP.md`](./docs/07-IMPLEMENTATION-ROADMAP.md) | Phased delivery breakdown and verification gates |
| [`docs/08-RISKS-TRADEOFFS-AND-OPEN-QUESTIONS.md`](./docs/08-RISKS-TRADEOFFS-AND-OPEN-QUESTIONS.md) | Architectural trade-offs, hardware constraints, and operational risk mitigations |
| [`SECURITY.md`](./SECURITY.md) | Deployment hardening guidelines and vulnerability reporting |
