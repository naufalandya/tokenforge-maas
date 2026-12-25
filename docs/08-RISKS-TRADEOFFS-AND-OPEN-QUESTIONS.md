# 08 — Architectural Trade-Offs, Risks & Open Design Decisions

This document captures honest engineering trade-offs, hardware constraints, and explicit design decisions to lock before Phase 1A coding starts.

---

## 1. Key Architectural Trade-Offs

### Decision D-01: Unified Python FastAPI vs. Hybrid Go Gateway + Python Security Engine

| Criterion | Option A: Hybrid (`Go` Gateway + `Python` Security Engine) | Option B: Unified (`Python FastAPI` Async Monolith for Phase 1 → Go Edge in Phase 2) |
| :--- | :--- | :--- |
| **Hot-Path Overhead** | Lowest (`~50–500 µs` for auth, TPM, shadow, cache) | Fast (`~0.3–1.5 ms` on Tier-1 deterministic path via `asyncio`) |
| **Reuse of Existing Python Engines** | Requires HTTP/gRPC bridge between Go and Python for PII Vault, `bge-m3`, Admission Gate, and Red-Team | **Direct in-process import** of all 7 Python engines (`weights-attestation-gate`, `id-privacy-vault`, `llm-redteam-bench`, `inference-cache-shield`, `dataset-poison-sentinel`, `id-tokenizer-bench`, `asr-guard`) |
| **Phase 1 Time-to-Working-Demo** | Higher complexity (2 runtimes, dual config, inter-service tracing) | **Fastest** — 1 backend process + 1 React dev server, zero network hop debugging |
| **Production Realism** | Mirrors real Kong/Envoy/Go edge + Python ML worker topology | Cleanly separable later because Data Plane & Control Plane live behind strict Domain Ports |

> **R&D Recommendation:** Build **Phase 1 as Option B (Unified Clean-Architecture Python FastAPI + React)** so all 6 views and live Ollama demos run cleanly within one build cycle, then introduce the **Go Edge Data Plane (`gateway/`) in Phase 2** without changing any domain contracts or UI APIs.

---

### Decision D-02: Local Persistence (`SQLite WAL` vs. `PostgreSQL 16`)
- **Trade-off:** Requiring Docker + PostgreSQL + Redis just to demo locally adds friction on Windows laptops, while SQLite alone lacks multi-node write concurrency for enterprise clusters.
- **Resolution:** Support **SQLite in `WAL` mode by default** (zero-setup instant demo) using strict standard SQL (`04-API-AND-DATA-SCHEMA.md`) behind repository ports so switching `DATABASE_URL` to PostgreSQL 16 is a pure infrastructure adapter swap.

---

### Decision D-03: 6 GB Local GPU VRAM Constraint (RTX 4050) vs. Multi-GPU Cluster
- **Real Constraint:** On the local development workstation (RTX 4050, 6 GB VRAM), simultaneously loading `qwen2.5:7b` (~4.7 GB) and `bge-m3` (~1.2 GB) can trigger Ollama VRAM swapping and latency spikes if alternated rapidly.
- **Mitigations Built Into Architecture:**
  1. **Batch-order / sequential execution** in Red-Team and Quantization Drift runs (finish all Model A probes before loading Model B).
  2. **Default interactive Playground model:** `llama3.2:3b` (~2.0 GB VRAM) co-resides effortlessly alongside `bge-m3` (~1.2 GB VRAM) inside 6 GB VRAM with **zero model eviction**!
  3. **Fast Mock Engine toggle:** Allows 500-req/s concurrency and FinOps load testing even without touching the GPU.
  4. **Colab L4/A100 vLLM Bridge:** Import real `vllm_quantization_drift_report.json` and `weights_gate_hf_scan.json` from `../colab-gpu-bench/results/` directly into TokenForge's Catalog & Red-Team Lab.

---

## 2. Operational Risks & Failure Modes

| Risk | Failure Scenario | Concrete Mitigation |
| :--- | :--- | :--- |
| **R1 — Reversible Vault Key Loss / Compromise** | Master AES-256-GCM key leaked or lost mid-session | HKDF per-purpose key derivation, env/KMS injection (never hardcoded), short TTL (`900 s` FSI), AAD binding to `tenant_id + session_id` so stolen ciphertext is useless across tenants |
| **R2 — Guardrail False-Positive Outage** | A newly synthesized regex rule accidentally blocks legitimate Indonesian banking prompts | Mandatory pre-activation gate running every candidate rule against all `14+` benign hard-negative controls (`0%` new FPR required) + instant rollback to prior rule version |
| **R3 — Semantic Cache Poisoning** | Attacker crafts an adversarial prompt embedding close to a frequent benign query to poison cached answers | Per-tenant QR-orthogonal subspaces + lexical Jaccard collision guard + pre-write output policy scan + per-entry canary HMAC verification on read |
| **R4 — Streaming Response PII Rehydration** | In SSE streaming mode (`stream: true`), a `<TOK:NIK:a1b2c3d4>` token can be split across two chunk boundaries (`<TOK:NI` + `K:a1b2c3d4>`) | Sliding lookahead token buffer (holds back partial `<TOK:` prefix up to 32 chars until `>` closes or mismatches, adding `< 1` token jitter while preventing partial-token leaks) |
| **R5 — WORM Ledger Disk Exhaustion** | High-volume tenants generate gigabytes of JSONL audit events over 12 months | Daily hash-chained segment rotation (`worm_YYYYMMDD.jsonl` linked via previous day's closing Merkle/tail hash) + archival to gzipped S3 Object Lock / WORM cold storage |
| **R6 — Serving Backend Brownout / Retry Storm** | Downstream Ollama/vLLM stalls, causing clients to retry 3× and trigger a metastable outage | Bounded concurrency (`Gradient2`), `CoDel` priority load shedding (`regulated-fsi` protected over `growth-builder`), and `<= 10%` retry budget (reusing `retry-storm-breaker`) |

---

## 3. Open Questions to Confirm Before Phase 1A Kickoff

1. **Brand Name Confirmation:** Lock **`TokenForge`** or pick another custom name?
2. **Backend Path for Phase 1:** Confirm **Option B (Unified Python FastAPI + React for fast Phase 1 MVP, Go Edge in Phase 2)** or jump straight to **Option A (Go Gateway + Python Engine simultaneously)**?
3. **UI Aesthetic:** **Tactical Light Enterprise Console** (Stripe/Cloudflare clean light mode, crisp borders, high contrast for screen-sharing/presentations) or **Dark SOC Console**?
4. **Repository Packaging:** Keep `tokenforge-maas` as its own standalone **PUBLIC** GitHub repository showcasing the unified Sovereign MaaS/TaaS platform (linking cleanly to the modular engines), or keep **PRIVATE** during R&D?
