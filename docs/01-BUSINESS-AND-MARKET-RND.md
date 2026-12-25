# 01 — Business Model, Market Context & Product R&D

## 1. The Sovereign MaaS & TaaS Shift

Enterprise AI adoption in Southeast Asia — particularly Indonesia — is shifting from ad-hoc calls to foreign consumer APIs toward **Sovereign AI Infrastructure** operated by national telcos, cloud providers, and large financial groups. Two intertwined business models drive this shift:

1. **Model-as-a-Service (MaaS) — The Product Catalog:**
   - Hosting a curated catalog of **50 to 300+ open-weight, domain-tuned, and localized models** (text LLMs, vision-language models, embeddings, localized Bahasa Indonesia Speech-to-Text) on domestic GPU clusters.
   - Customers consume any certified model through a unified OpenAI-compatible endpoint without provisioning H100/L4 GPUs or managing MLOps teams.
2. **Token-as-a-Service (TaaS) — The Commercial & Metering Engine:**
   - Selling metered AI compute per **1,000,000 input/output tokens** (or per audio minute for STT), backed by formal **Master Service Agreements (MSAs)** specifying uptime, Time-To-First-Token (TTFT) SLAs, data residency, and **12-month immutable security audit retention**.
   - Structurally similar to utility power generation: revenue scales with token volume, while gross margin depends on **GPU utilization, quantization efficiency, cache hit ratios, and low-overhead security enforcement**.

---

## 2. Real Enterprise Pain Points TokenForge Solves

### Pain Point A — Regulated Buyers Refuse Unprotected MaaS
- **Banking / FSI (OJK / BI / UU PDP)** and **Government / BUMN** tenants cannot adopt a shared Token Factory if:
  - Raw NIK, NPWP, phone numbers, account numbers, or addresses leak into upstream model logs or third-party clouds.
  - Shared GPU KV-caches or semantic caches allow cross-tenant data leakage or timing side-channels.
  - Security teams lack verifiable 12-month SIEM/WORM audit logs proving who triggered what control and when.

### Pain Point B — Shadow AI & Production Log Debugging Leaks
- A pervasive real-world failure mode inside banks and tech firms: engineers and managers download raw Kubernetes pod logs (`prod.log`) during outages and paste them alongside internal source code into external AI tools.
- This creates simultaneous **PII/IP exfiltration** and **log-poisoning indirect prompt injection** (attacker-controlled strings inside HTTP logs hijacking the engineer's AI assistant).
- TokenForge provides a **sanctioned sovereign path**: logs are scrubbed with **session-coherent reversible tokens** (`<TOK:NIK:a1b2c3d4>`) so debugging stays accurate without exposing real customer data, while agent sessions touching untrusted logs have egress tools locked via dynamic taint tracking.

### Pain Point C — The "300-Model Catalog" Supply-Chain Bottleneck
- Onboarding vendor or Hugging Face models manually does not scale to 300+ models across base, LoRA, and quantized (`FP8`, `AWQ`, `GPTQ`, `INT4`) variants.
- Traditional container/SCA scanners (Trivy, Snyk) treat `.pt`, `.bin`, `.onnx`, and `.safetensors` files as opaque blobs, missing Pickle `STACK_GLOBAL` RCE, ONNX `PyOp` / external-data traversal, trojaned LoRA adapters, and safety degradation after quantization.

### Pain Point D — Security Controls Eroding TaaS Gross Margin
- Running a heavy 8B–70B LLM-as-a-Judge inline on every single request can add **300–800 ms TTFT** and consume **25–40% of GPU capacity**, destroying TaaS unit economics for price-sensitive startup/developer tenants.
- TokenForge solves this with **tiered per-tenant enforcement profiles** (`monitor_only`, `sampled_moderation`, `strict_inline`), **deterministic Tier-1 fast paths (`< 0.5 ms`)**, **lightweight `bge-m3` semantic classification**, **tenant-isolated semantic caching**, and **shadow-replay migration** from expensive large models to cheaper quantized models.

---

## 3. Target Personas & Tenant Tiers

TokenForge ships with **4 canonical tenant archetypes** representing real Sovereign AI customers:

| Tenant Archetype | Example Customer | Security Profile | Privacy Policy | Model Access | Commercial Positioning |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`regulated-fsi`** | Corporate Bank, Payment Gateway, Insurance | `strict_inline` (Tier-1 + `bge-m3` + Output Filter) | Reversible AES-256-GCM Indonesian PII Vault + 12-mo WORM SIEM | `CERTIFIED` models only (Ed25519 verified) | High-margin enterprise MSA (`$1.80 / 1M tok` blended) |
| **`gov-sovereign`** | Ministry, BUMN, Healthcare | `strict_inline` + Zero-External-Egress + Isolated KV Pool | Reversible PII Vault + Permanent Card/Secret Redaction | `CERTIFIED` sovereign/local models only | Dedicated compliance SLA (`$2.10 / 1M tok`) |
| **`growth-builder`** | SaaS Startup, E-Commerce Dev Team | `sampled_moderation` (10% async audit, `0 ms` added TTFT) | Lightweight masking on audit logs only | `CERTIFIED` + opt-in `STAGING` preview models | Competitive volume pricing (`$0.55 / 1M tok`), high cache margin |
| **`internal-ops-agent`** | Internal DevSecOps, SRE Log Auditing, MCP Agents | `strict_inline` + Indirect Log-Injection + MCP Taint Firewall | Session-coherent PII tokenization for `prod.log` debugging | Internal coding & reasoning models | Internal chargeback / cost-center metering |

---

## 4. Product Value Proposition by Stakeholder

| Stakeholder | What They Care About | What TokenForge Shows Them in 60 Seconds |
| :--- | :--- | :--- |
| **VP / Head of TechCo Product** | Revenue per GPU, Gross Margin %, Catalog breadth, Time-to-Onboard new models | Live Token Factory FinOps dashboard (`$/1M tokens`, cache savings, Indonesian tokenizer tax impact, shadow-migration savings) |
| **CISO / Head of AI Security** | Zero RCE from model weights, bilingual prompt-injection defense, zero PII in logs, 12-mo audit proof | 5-Gate Admission `GO/NO-GO` certificate, live X-Ray attack blocking, Ed25519 WORM tamper-detection proof, SIEM `CEF`/`ECS` export |
| **AI Foundation / GPU Infra Lead** | TTFT p95 overhead, VRAM co-residency impact, KV-cache isolation, avoiding cascading retry storms | Microsecond gateway overhead, tiered profile latency comparison, Welch's t-test KV side-channel audit, CoDel/Gradient2 backpressure |
| **Application Developer (Tenant)** | Drop-in OpenAI SDK compatibility, low latency, no false-positive over-refusals | Standard `POST /v1/chat/completions` with `Bearer tf_...` key, transparent `X-TokenForge-*` trace headers, zero broken JSON schemas |

---

## 5. Differentiation vs. Point Solutions

| Approach | What It Covers | What It Misses |
| :--- | :--- | :--- |
| **API Gateways (LiteLLM / Kong alone)** | Routing, API keys, basic spend tracking | No model-weight supply-chain scanning, no Indonesian PII reversible vault, no KV/semantic cache poisoning defense, no red-team drift gate |
| **Guardrail Libraries (NeMo / Llama Guard alone)** | Content moderation | Heavy inline GPU overhead, weak Indonesian slang/code-switching coverage, no TaaS billing/FinOps, no Ed25519 weight attestation |
| **Red-Team Tools (garak / PyRIT alone)** | Offline vulnerability discovery | Disconnected from runtime gateway (no closed-loop rule hot-reload, no model catalog admission enforcement) |
| **TokenForge (Unified R&D Platform)** | **Full lifecycle in one Control + Data Plane** | Designed specifically as a sovereign multi-tenant **Token Factory** linking Security Controls ↔ Latency ↔ Unit Economics |
