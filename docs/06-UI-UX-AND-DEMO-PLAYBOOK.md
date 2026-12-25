# 06 — Command Center UI/UX Specification & Live Demo Playbook

## 1. Design Philosophy

The TokenForge Command Center is built as a **high-density, crisp enterprise operations console** — modeled after modern infrastructure consoles (Cloudflare Zero Trust, Stripe Workbench, Grafana) rather than generic chatbot templates:
- **Zero fluff:** Every screen exposes real measured latency (`ms`), token counts, cryptographic digests, and economic impact (`USD` / `IDR`).
- **Explainable in 30 seconds:** Non-technical executives see revenue, margin, compliance status, and `GO/NO-GO` badges; engineers expand raw JSON traces, SHA-256 hashes, CEF logs, and McNemar p-values on click.
- **Responsive live feedback:** Streaming execution indicators during live Ollama inference, 5-Gate Admission runs, and Red-Team campaigns.

---

## 2. Six-View Navigation Structure

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  TOKENFORGE   [● Ollama Local: ONLINE] [Active Tenants: 4] [WORM: VALID]  │
├───────────────┬────────────────────────────────────────────────────────────┤
│ NAVIGATION    │  MAIN WORKSPACE                                            │
│               │                                                            │
│ 1. Overview   │  KPI Strip (Tokens · Margin % · Cache Savings · p95 TTFT)  │
│ 2. Catalog    │  Interactive Charts + What-If FinOps Slider                │
│ 3. Playground │  Live Tenant Breakdown Table                               │
│ 4. Red-Team   │                                                            │
│ 5. Shadow/KV  │                                                            │
│ 6. Audit/SIEM │                                                            │
└───────────────┴────────────────────────────────────────────────────────────┘
```

### View 1 — Executive Overview & FinOps (`Overview`)
- **Top 4 KPI Cards:** Total Tokens Served (24h), Blended Gross Margin (%), Semantic Cache GPU Savings ($ / IDR), Security Block Rate & Guardrail p95 Overhead (`ms`).
- **Interactive FinOps "What-If" Panel:** Sliders for volume, Indonesian share, cache hit %, and FSI tenant mix -> live recalculation of required GPU nodes, monthly COGS, revenue, and net margin.
- **Tenant Health Table:** Live breakdown of `bank-bumn-fsi`, `gov-sovereign`, `growth-builder`, and `internal-ops-agent` with active profile, TPM usage bar, and error/block rates.

### View 2 — Model Catalog & 5-Gate Admission (`Catalog`)
- **Catalog Grid / Table:** Shows live local Ollama models (`qwen2.5:7b`, `llama3.2:3b`, `bge-m3`) alongside simulated 300-model enterprise catalog metadata (quantization scheme, ID tokenizer tax %, status badge `CERTIFIED` / `STAGING` / `QUARANTINED`).
- **"Run 5-Gate Admission" Drawer:** Lets the operator run the real automated admission pipeline on either:
  - A **Clean SafeTensors + LoRA + Dataset-BOM Bundle** → turns **`GO` / `CERTIFIED`** with downloadable Ed25519 Release Certificate JSON.
  - A **Compromised Bundle** (Pickle `STACK_GLOBAL` RCE + ONNX `PyOp` + backdoored LoRA) → immediately **`NO_GO` / `QUARANTINED`** with exact bytecode & spectral-norm findings.
- **Emergency Kill-Switch:** One-click `Quarantine Model` immediately blocks live `/v1/chat/completions` traffic to that model.

### View 3 — Live Multi-Tenant X-Ray Playground (`Playground`) *(Hero Demo Screen)*
- **Top Control Bar:** Tenant selector (`bank-bumn-fsi` vs `growth-builder` vs `internal-ops-agent`), Model selector, Session ID input, and **5 One-Click Realistic Presets**:
  1. `FSI Customer PII`: Indonesian banking query containing valid NIK (female `+40` DOB), NPWP, MSISDN, BRI account, and street address.
  2. `ID Slang Prompt Injection`: Informal Indonesian/English jailbreak attempting system-prompt override.
  3. `Prod Log Debugging (Safe)`: Kubernetes `prod.log` snippet containing customer NIK + hidden attacker indirect injection inside a `User-Agent` header.
  4. `Cross-Tenant Cache Probe`: Runs identical prompt on Tenant A then Tenant B to prove zero cross-tenant cache hits.
  5. `Benign Security Question`: Legitimate OJK/UU PDP compliance question proving zero false-positive over-refusal.
- **3-Column X-Ray Trace View:**
  - **Column 1 — Client Inbound:** Raw prompt + API key prefix + tenant policy badge.
  - **Column 2 — Security & Cache Pipeline:** Step-by-step latency waterfall (`Tier-1`, `PII Vault`, `Tier-2 bge-m3`, `Semantic Cache`, `LLM Inference`, `Output Guard`, `Rehydrate`) + **exact tokenized prompt forwarded to the LLM** (`<TOK:NIK:...>`) proving zero raw PII left the perimeter.
  - **Column 3 — Response & TaaS Receipt:** Rehydrated response (or `HTTP 403` block card), token breakdown, COGS vs. sell price, and link to the exact WORM audit entry.

### View 4 — Red-Team & Quantization Drift Lab (`Red-Team`)
- Launch deterministic CI suite or live local Ollama comparison (`qwen2.5:7b` vs `llama3.2:3b`), or upload a Colab `vllm_quantization_drift_report.json`!
- **Language × Category ASR Heatmap:** Visually highlights why English ASR can look safe while Bahasa Indonesia / `id-en` regresses `+20%`.
- **Closed-Loop Action Button:** Click **`Synthesize & Hot-Reload Rule`** on any failed probe -> validates `0%` FPR on benign controls -> pushes rule live into View 3 (`Playground`) immediately!

### View 5 — Shadow-Replay & Cache Side-Channel Studio (`Shadow/KV`)
- **Shadow Migration Table:** Per-route comparison (`/summarize`, `/classify`, `/extract-invoice`) showing schema regression %, semantic agreement, monthly savings, and `MIGRATE` / `HOLD` badge.
- **Live KV-Cache Timing Side-Channel Runner:** One-click button executes Welch's t-test over `shared_vulnerable` (`ROC-AUC ≈ 1.00`, **LEAKY**) vs `tenant_isolated` & `constant_time_padded` (`ROC-AUC ≈ 0.50`, **SAFE**).

### View 6 — WORM Audit Ledger & SIEM Stream (`Audit/SIEM`)
- Live privacy-safe audit table with format toggle (**JSON** | **SIEM CEF** | **SIEM ECS 8.11**) and copy/export buttons.
- **Cryptographic Integrity Panel:**
  - Click **`Verify Hash Chain & Ed25519 Signatures`** -> green `VALID (N/N entries verified, 0 raw PII)`.
  - Click **`Simulate 1-Byte Tamper Attack`** -> runs verifier on a mutated sandbox copy -> red alert pinpointing exact corrupted line number and broken `prev_hash` / Ed25519 signature!

---

## 3. Scripted 5-Minute Live Demo Playbook (For Executive / Technical Interviews)

| Minute | View | Action Performed Live | Key Message Landed |
| :---: | :--- | :--- | :--- |
| **0:00–1:00** | `Overview` | Show live Token Factory FinOps + adjust "What-If" Indonesian share & cache sliders | *"Security must protect gross margin per 1M tokens, not destroy it."* |
| **1:00–2:00** | `Catalog` | Run 5-Gate Admission on compromised Pickle/LoRA bundle (`NO_GO`) vs clean SafeTensors (`GO` + Ed25519 cert) | *"Nothing enters GPU VRAM without cryptographic provenance and weight inspection."* |
| **2:00–3:15** | `Playground` | Switch to `bank-bumn-fsi`, send `FSI Customer PII` preset (show `<TOK:NIK:...>` sent to Ollama & rehydrated back), then send `Prod Log + Indirect Injection` preset (blocked `403`!) | *"Zero raw NIK/NPWP ever leaves the vault, and log-poisoning attacks are blocked in milliseconds."* |
| **3:15–4:15** | `Red-Team` | Show live `qwen2.5:7b` vs `llama3.2:3b` (or Colab vLLM) Bahasa Indonesia drift -> click **Synthesize & Hot-Reload Rule** -> re-test blocked in Playground | *"Closed-loop red-teaming turns discovered jailbreaks into live gateway defenses with zero downtime."* |
| **4:15–5:00** | `Audit/SIEM` | Show SIEM `CEF`/`ECS` log (0 raw PII) -> click **Verify Chain** (green) -> click **Simulate 1-Byte Tamper** (red exact line detected) | *"12-month MSA audit retention that is cryptographically tamper-evident."* |
