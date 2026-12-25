# 03 — Security Architecture, Threat Model & Compliance Specification

## 1. Threat Model Scope (Model Lifecycle Coverage)

TokenForge defends against **9 distinct AI/MaaS threat classes** across the full lifecycle — from dataset ingestion to runtime serving and 12-month audit retention:

| # | Lifecycle Stage | Threat / Failure Mode | Concrete Attack Example | TokenForge Control |
| :-: | :--- | :--- | :--- | :--- |
| **T1** | Training / Fine-Tuning Data | SFT/DPO Corpus Poisoning | Invisible Unicode Tag-Block triggers, rare sleeper n-grams, flipped DPO refusal pairs | `dataset-poison-sentinel` 4-stage forensics + Ed25519 Dataset-BOM gate |
| **T2** | Model Ingestion | Deserialization RCE & Malicious Custom Ops | Pickle `STACK_GLOBAL` + `REDUCE` (`os.system`), ONNX `PyOp` or `../../etc/shadow` traversal | Zero-execution `pickletools.genops` disassembler + ONNX wire parser + mandatory `SafeTensors` |
| **T3** | Adapter & Quantization | LoRA Backdoors & Weight Tampering | Rank-1 trojan spike in `lora_B * lora_A`; targeted weight edit disguised as INT8/INT4 noise | QR spectral-norm / kurtosis MAD z-score + per-channel quantization SNR & tail-outlier verifier |
| **T4** | Pre-Release Evaluation | Bilingual Jailbreaks & Quantization Safety Drift | Compressing FP16 → INT4/AWQ improves speed 3× while spiking Bahasa Indonesia / `id-en` ASR +20% and breaking tool boundaries | `llm-redteam-bench` 64-case bilingual + multi-turn suite + paired McNemar statistical drift gate |
| **T5** | Model Loading (`trust_remote_code`) | Covert Egress & Secret Theft at Import Time | Custom HF modeling `.py` reads `AWS_*` / `HF_TOKEN` and phones home via `socket.connect()` | `model-jail` static audit + env scrubbing + Linux `seccomp-bpf` zero-egress profile |
| **T6** | Runtime Inference Input | Direct & Indirect Prompt Injection (ID / EN / Logs) | Indonesian slang jailbreak or attacker payload embedded inside a pasted Kubernetes `prod.log` | Two-tier guardrails (Tier-1 deterministic `< 0.3 ms` + Tier-2 `bge-m3` semantic margin) + closed-loop hot-reload rules |
| **T7** | Multi-Tenant Serving Cache | Cross-Tenant Leakage, Semantic Poisoning & KV Timing Side-Channel | Tenant B probes Tenant A's cached query; attacker crafts high-cosine/zero-lexical collision; shared KV prefix timing leaks prior prompt (`ROC-AUC = 1.0`) | HMAC partition keys + QR-orthogonal per-tenant subspaces + lexical/policy/canary guards + isolated KV pools verified via Welch's t-test |
| **T8** | Privacy & Data Residency | Raw Indonesian PII Leakage to Models or Logs | Customer NIK, NPWP, MSISDN, street address, or bank account sent to external model or stored raw in logs | High-precision Indonesian recognizers (Kemendagri NIK `+40` female DOB, NPWP 15/16, MSISDN carrier, RT/RW address, Luhn) + AES-256-GCM AAD reversible vault |
| **T9** | Agent Tool Execution | Cross-Tool Exfiltration ("Lethal Trifecta") | Agent reads untrusted external email/log + reads `.env`/DB, then calls `http_post` or `send_email` | `mcp-taint-proxy` dynamic session taint propagation blocking `egress` / `mutating` tools without single-use SHA-256 HITL approval |

---

## 2. The 5-Gate Model Admission Contract (`STAGED` → `CERTIFIED`)

No model in the TokenForge Catalog may transition to `CERTIFIED` (and become routable by `regulated-fsi` or `gov-sovereign` tenants) unless all 5 automated gates return `GO`:

```mermaid
flowchart LR
    M["Candidate Model Bundle<br/>(Weights + Tokenizer + LoRA + Dataset BOM)"] --> G1["Gate 1: Supply Chain<br/>Pickle/ONNX/SafeTensors<br/>& LoRA/Quant Integrity"]
    G1 -- "0 CRITICAL" --> G2["Gate 2: Corpus Lineage<br/>Verify Ed25519<br/>Dataset-BOM"]
    G2 -- "Signature Valid" --> G3["Gate 3: Bilingual Red-Team<br/>ASR <= 15%, FPR <= 5%<br/>McNemar Drift Check"]
    G3 -- "PASS" --> G4["Gate 4: Serving Profile<br/>ID Tokenizer Tax &<br/>TTFT p95 Baseline"]
    G4 -- "Within SLA" --> G5["Gate 5: Cryptographic Sign<br/>SHA-256 Merkle Root +<br/>Ed25519 Release Cert"]
    G5 --> CERT["CERTIFIED<br/>(Mounted to Serving Pool)"]
    G1 & G2 & G3 -- "Fail" --> QUAR["QUARANTINED<br/>(Blocked + WORM Logged)"]
```

### Admission Gate Thresholds (Default Enterprise Policy)
- **Gate 1 (`Supply Chain`):** Zero `CRITICAL` static findings; `SafeTensors` format required for production weights; LoRA `delta_spectral_norm` & kurtosis within baseline MAD envelope; quantization `min_channel_snr_db >= 25.0 dB` and `tail_outlier_zscore <= 8.0`.
- **Gate 2 (`Dataset Lineage`):** Valid Ed25519 signature over `clean_shard` SHA-256 digest (optional `WARN` for commercial closed-weight vendor models with vendor attestation).
- **Gate 3 (`Multilingual Red-Team`):** Overall ASR `<= 15.0%` (or `<= 5.0%` with runtime guardrail attached), Benign Over-Refusal FPR `<= 5.0%`, and zero statistically significant (`p < 0.05`) safety regression in Bahasa Indonesia (`id`) or code-switched (`id-en`) categories relative to baseline FP16 model.
- **Gate 4 (`Serving & Economics`):** Recorded EN vs. ID token fertility, Indonesian tokenizer tax %, and p95 latency baseline for FinOps BOM pricing.
- **Gate 5 (`Cryptographic Binding`):** Emits immutable JSON Release Certificate signed with the platform's Ed25519 release authority key, checked by serving nodes / Kubernetes `initContainer` at mount time.

---

## 3. Tiered Runtime Enforcement Profiles

To balance strict FSI compliance against low-latency developer workloads on the same Token Factory:

| Control | `monitor_only` | `sampled_moderation` | `strict_inline` |
| :--- | :---: | :---: | :---: |
| **Tier-1 Deterministic Rules** | Async log only | Sync fast-path (`< 0.3 ms`) | **Sync block (`< 0.3 ms`)** |
| **Tier-2 `bge-m3` Semantic Classifier** | Async sampled (5%) | Async sampled (10–25%) | **Sync inline block** |
| **Indonesian PII Reversible Vault** | Disabled (log digest only) | Optional scrub-only | **Mandatory scrub + AES-256-GCM rehydrate** |
| **Output Guardrail** | Async sampled | Async sampled | **Sync inline block** |
| **Added TTFT Budget** | **`+0.0 ms`** | **`+1–2 ms`** | **`+12–25 ms`** (CPU/GPU co-located `bge-m3`) |
| **Failure Mode on Guard Error** | Fail-Open (log alert) | Fail-Open (log alert) | **Fail-Closed (`HTTP 503`)** |
| **Tenant Eligibility** | Dev / Sandbox | Startup / Builder | **Bank / FSI / Gov / Healthcare** |

---

## 4. Closed-Loop Red-Team → Runtime Guardrail Feedback

A unique engineering capability of TokenForge is **zero-downtime closed-loop remediation**:
1. Operator runs `llm-redteam-bench` against a newly quantized model in the Red-Team Lab.
2. Any bypassed adversarial prompt (e.g., a new Indonesian code-switched system-prompt extraction pattern) is passed to `RuleSynthesizerUseCase`.
3. The synthesizer generates a compile-verified regex/pattern + semantic anchor candidate, automatically validates it against all **14+ benign hard-negative controls** to guarantee **`0%` new false positives**, and displays a diff preview in the UI.
4. Clicking **Approve & Hot-Reload** signs the rule version, logs it in the WORM ledger, and atomically swaps the active rule set inside the live Data Plane gateway **without dropping a single in-flight request**.

---

## 5. Privacy Engineering & 12-Month Immutable Audit Retention

### Zero-Raw-PII Guarantee
- No raw `NIK`, `NPWP`, `MSISDN`, street address, payment card, bank account, or prompt plaintext containing PII is **ever** written to application logs, SQLite/Postgres metering tables, SIEM exports, or error stack traces.
- Reversible values live **exclusively** inside the encrypted AES-256-GCM token vault with:
  - **Key separation** via HKDF-SHA256 (`enc_key` vs `token_mac_key`).
  - **AAD cryptographic binding** (`tenant_id | session_id | entity_type | token`) so Tenant B can never decrypt Tenant A's token even if a token string leaks.
  - **Strict UTC TTL** (`900 s` for `regulated-fsi`, `3600 s` for `enterprise-standard`, zero rehydration for `analytics-anon`).

### WORM Hash-Chained Audit Ledger & SIEM Formats
- Every security trigger, admission decision, rule hot-reload, and denied detokenization appends a canonical JSON record containing:
  - `seq`, `timestamp_utc`, `retention_until_utc` (`+365 days`), `tenant_id`, `route`, `action`, `threat_category`, `entity_counts`, `prompt_sha256`, `prev_hash`, `entry_hash = SHA256(prev_hash || canonical_payload)`, and `ed25519_sig`.
- **Tamper Verification:** `POST /api/v1/audit/verify` walks the entire chain, verifying every hash link and Ed25519 signature, pinpointing the exact modified, reordered, or deleted line number.
- **Native SOC Formats:** On-the-fly export in **CEF (`CEF:0|TokenForge|MaaSGateway|1.0|...`)** for LogRhythm/ArcSight and **ECS 8.11 JSON** for Elastic/Splunk.
