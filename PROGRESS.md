# TokenForge — R&D & Engineering Progress Tracker

**Project:** `tokenforge-maas`  
**Owner:** Naufal Andya Faiz  
**Last Updated:** 2026-12-26 05:39 WIB  
**Current Stage:** `Phase 1 + Phase 2 + Phase 3 Complete` (Full MaaS & TaaS Platform + Go Edge Gateway + Audio/STT + MCP Taint + K8s/Docker/Kong Packaging)

---

## 1. Master Phase Board

| Phase | Milestone | Status | Target Deliverable | Exit Gate / Definition of Done |
| :---: | :--- | :---: | :--- | :--- |
| **0** | **R&D, Architecture & Economic Spec** | ✅ **Done** | 8 deep R&D docs (`docs/01`..`08`), `README.md`, `PROGRESS.md` | Complete threat model, DDL schema, API contracts, FinOps formulas, UI wireframes, and phased roadmap |
| **1A** | **Core Control Plane & Persistence** | ✅ **Done** | SQLite WAL schema, 4 tenants, 7-model catalog, Token Ledger, AST boundary tests | 100% pass (`pytest -W error`, 0 warnings) |
| **1B** | **OpenAI-Compatible Data Plane & Security Pipeline** | ✅ **Done** | `/v1/chat/completions`, `/v1/models`, `/v1/embeddings`, Tier-1 + `bge-m3`, Indonesian PII Vault, QR-orthogonal Cache, WORM SIEM | Live Ollama `llama3.2:3b` verified (`<TOK:NIK:...>` scrubbed & rehydrated; `HTTP 403` block in `0.05 ms`, 0 raw PII in logs) |
| **1C** | **5-Gate Admission & Closed-Loop Red-Team** | ✅ **Done** | Automated 5-Gate onboarding (`GO`+Ed25519 / `NO_GO`+Quarantine), Bilingual Drift runner, 1-click hot-reload rule | Compromised Pickle/ONNX/LoRA blocked; synthesized rule live-activated (`0.0% FPR` on 16 benign controls) |
| **1D** | **6-View React Command Center UI** | ✅ **Done** | Tactical Light Console (`Overview`, `Catalog`, `3-Column X-Ray Playground`, `Red-Team`, `Shadow/KV`, `Audit/SIEM`) | 0 TS errors, 0 console errors, 0 failed API calls across all 6 views verified live at `http://127.0.0.1:8080` |
| **2** | **Advanced Planes (Go Edge, Audio/STT, MCP Taint, Colab Importer)** | ✅ **Done** | Go 1.25 Edge Gateway (`Gradient2` + `CoDel` + non-blocking shadow pool), `/v1/audio/transcriptions` + 1 kHz WAV beep FFT, MCP Taint Firewall + SHA-256 HITL queue, Colab vLLM importer, 8-View Command Center | `go test -race` 12/12 + `pytest -W error` 31/31 + `tsc --noEmit && vite build` 0 errors |
| **3** | **Production Hardening & K8s/Docker/Kong Packaging** | ✅ **Done** | Multi-stage `Dockerfile.backend` & `Dockerfile.gateway`, `docker-compose.yml`, K8s `weights-attestation-gate` `initContainer` + `seccomp` + zero-egress `NetworkPolicy`, Kong DB-less config, GitHub Actions CI | All YAML & Dockerfiles validated; 3-job CI workflow (`backend-python`, `gateway-go`, `web-frontend`) ready |

---

## 2. Reusable Engine Inventory (Already Built & Verified Locally)

TokenForge does **not** start from zero. It orchestrates and unifies **12 existing, tested repositories** already built in our workspace:

| Capability inside TokenForge | Source Engine Repo | Local Path | Current Verification |
| :--- | :--- | :--- | :---: |
| Weight & LoRA / Quantization Supply-Chain Gate | `weights-attestation-gate` | `../ai-security-suite/weights-attestation-gate` | ✅ 27 tests |
| SFT/DPO Fine-Tuning Corpus Poisoning & Dataset-BOM | `dataset-poison-sentinel` | `../ai-security-suite/dataset-poison-sentinel` | ✅ 21 tests |
| Bilingual Red-Team & McNemar Quantization Drift | `llm-redteam-bench` | `../ai-security-suite/llm-redteam-bench` | ✅ 24 tests + live Ollama |
| Indonesian Reversible PII Vault & WORM Ledger | `id-privacy-vault` | `../ai-security-suite/id-privacy-vault` | ✅ 29 tests (232-case bench) |
| Semantic Cache Isolation & KV Side-Channel Audit | `inference-cache-shield` | `../ai-security-suite/inference-cache-shield` | ✅ 27 tests |
| Runtime Guardrails, SIEM CEF/ECS & Release Cert | `llm-security-proxy` | `../llm-security-proxy` | ✅ 13 tests + live Ollama |
| Zero-Latency Shadow-Replay & Migration FinOps | `llm-shadow-router` | `../ai-systems-suite/llm-shadow-router` | ✅ 19 Go tests (`-race`) |
| Indonesian Tokenizer Fertility Tax & GPU Throughput | `id-tokenizer-bench` | `../ai-systems-suite/id-tokenizer-bench` | ✅ 29 tests + live RTX 4050 |
| Speech-to-Text WAV PII Beeping & Hallucination Guard | `asr-guard` | `../ai-systems-suite/asr-guard` | ✅ 22 tests (FFT verified) |
| MCP Agent Tool-Call Dynamic Taint Firewall | `mcp-taint-proxy` | `../ai-systems-suite/mcp-taint-proxy` | ✅ 28 Go tests (`-race`) |
| Zero-Egress `trust_remote_code` Sandbox & Seccomp | `model-jail` | `../ai-systems-suite/model-jail` | ✅ 31 Rust tests |
| Metastable Retry-Storm & CoDel Load Shedding | `retry-storm-breaker` | `../distributed-systems-suite/retry-storm-breaker` | ✅ 15 Go tests (`-race`) |

---

## 3. Open Design Decisions (Lock Before Phase 1A)

See [`docs/08-RISKS-TRADEOFFS-AND-OPEN-QUESTIONS.md`](./docs/08-RISKS-TRADEOFFS-AND-OPEN-QUESTIONS.md) for detailed trade-off analysis:

- [ ] **D-01 Backend Topology:** Hybrid (**Go Gateway Data Plane + Python Security/ML Control Plane**) vs. Unified (**Single Python FastAPI modular backend** for fastest Phase 1 MVP).
- [ ] **D-02 Primary Database:** Embedded **SQLite WAL** by default (zero-setup local demo) with drop-in **PostgreSQL 16** DSN support.
- [ ] **D-03 Default Local Inference Backend:** Local **Ollama** (`qwen2.5:7b`, `llama3.2:3b`, `bge-m3`) + optional remote **vLLM** OpenAI-compatible URL + deterministic **Mock Fast Engine** for CI/load tests.
- [ ] **D-04 UI Theme:** Tactical Light Enterprise Console (high information density, crisp borders, monospace telemetry) vs. Dark SOC Console.

---

## 4. R&D Log

- **2026-12-26 05:06 WIB** — Created `tokenforge-maas` R&D workspace.
- **2026-12-26 05:10 WIB** — Completed full Phase 0 R&D documentation suite (`README.md`, `PROGRESS.md`, `docs/01` through `docs/08`).
- **2026-12-26 05:27 WIB** — Completed & live-verified **Phase 1 (1A–1D)**: Clean Architecture Python 3.13 FastAPI + SQLite WAL backend (`26/26 pytest -W error`), 6-View React + TypeScript Command Center (`0` TS errors, `0` console errors across 50 live requests), live Ollama `llama3.2:3b` PII tokenization/rehydration, `0.05 ms` Tier-1 prompt-injection block, 5-Gate Ed25519 admission, closed-loop Red-Team rule hot-reload, KV-cache timing audit, and WORM 1-byte tamper detection running live on `http://127.0.0.1:8080`.
