# 05 — FinOps & Token Factory Unit-Economics Model

A Sovereign AI Token Factory succeeds or fails on **unit economics per 1,000,000 tokens**. Security controls cannot be designed in a vacuum — every inline classifier, cache tier, quantization format, and Indonesian tokenizer inefficiency directly alters GPU capacity requirements and gross margin.

---

## 1. Fundamental Token Factory Cost Equations

### 1.1 Effective GPU Serving COGS per 1M Tokens

Let:
- $C_{\text{gpu}}$ = amortized all-in GPU hourly cost (hardware CapEx depreciation over 36 months + datacenter power/cooling + rack ops), e.g., **$2.80/hr** for an NVIDIA L4 node or **$9.50/hr** for an H100 SXM GPU.
- $T_{\text{eff}}$ = effective sustained output + prefill token throughput per GPU (tokens/sec) at target utilization $U$ (typically `0.55`–`0.70` to preserve TTFT p95 SLA).

$$\text{COGS}_{\text{raw}}(\$/1\text{M tok}) = \frac{C_{\text{gpu}}}{T_{\text{eff}} \times 3600 \times U} \times 10^6$$

### 1.2 The Indonesian Tokenizer Tax Multiplier

From our real live measurements in `id-tokenizer-bench` across `Qwen2.5-7B` and `Llama-3.2-3B`, semantically equivalent Bahasa Indonesia text consumes **`+83.7%` to `+88.3%`** more tokens than English — peaking at **`+105.9%` (`2.06×`)** on legal, banking, and technical Indonesian prose:

$$M_{\text{tok}}(\text{ID}) = \frac{\text{Tokens}_{\text{ID}}}{\text{Tokens}_{\text{EN}}} \approx 1.84\text{ to }2.06$$

**Business Consequence:** If a TaaS provider prices or plans GPU capacity assuming English token fertility (`~1.16 tok/word`), serving Indonesian banking/enterprise workloads requires **nearly 2× the KV-cache VRAM and decode GPU-seconds per document**. TokenForge explicitly tracks `id_tokenizer_tax_pct` in `model_catalog` and surfaces **Effective Cost per 1,000 Indonesian Words** in the FinOps console.

### 1.3 Net Unit Cost with Security Controls & Semantic Caching

Let:
- $h \in [0, 1]$ = tenant-isolated semantic cache hit rate (cache hits avoid GPU inference completely).
- $b \in [0, 1]$ = inbound guardrail block rate (blocked attacks avoid downstream GPU generation).
- $C_{\text{sec}}(p)$ = security control overhead per 1M tokens for enforcement profile $p$:
  - `monitor_only`: `$0.02 / 1M tok` (async telemetry & WORM digesting only)
  - `sampled_moderation` (10%): `$0.05 / 1M tok`
  - `strict_inline` (Tier-1 + `bge-m3` + AES-256-GCM PII Vault + Output Filter + WORM): `$0.18 / 1M tok`
- $C_{\text{cache}}$ = semantic cache lookup/embedding overhead (`~$0.03 / 1M tok`).

$$\text{COGS}_{\text{net}}(p) = (1 - h)(1 - b) \cdot \text{COGS}_{\text{raw}} + C_{\text{sec}}(p) + C_{\text{cache}}$$

$$\text{Gross Margin (\%)} = \frac{P_{\text{sell}} - \text{COGS}_{\text{net}}(p)}{P_{\text{sell}}} \times 100\%$$

---

## 2. Worked Enterprise Economics Comparison (Per 100M Monthly Tokens)

Assuming a self-hosted **7B–8B AWQ/FP8** serving pool with $\text{COGS}_{\text{raw}} = \$0.48 / 1\text{M tok}$ (blended in/out) vs. a **70B FP8** pool with $\text{COGS}_{\text{raw}} = \$1.45 / 1\text{M tok}$:

| Scenario / Tenant Tier | Model Tier | Security Profile | Cache Hit ($h$) | Net COGS ($/1M) | TaaS Sell Price ($/1M) | Gross Margin | Monthly Profit (100M tok) |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`regulated-fsi` (Uncached)** | 70B FP8 | `strict_inline` | `0%` | `$1.63` | `$2.40` | `32.1%` | `$77.00` |
| **`regulated-fsi` (Isolated Cache)** | 70B FP8 | `strict_inline` | `35%` | **`$1.15`** | `$2.40` | **`52.1%`** | **`$125.00`** |
| **`regulated-fsi` (Shadow-Routed 7B)** | 7B AWQ *(verified safe)* | `strict_inline` | `35%` | **`$0.52`** | `$1.80` | **`71.1%`** | **`$128.00`** |
| **`growth-builder` (High Cache)** | 7B AWQ | `sampled_moderation` | `55%` | **`$0.30`** | `$0.65` | **`53.8%`** | **`$35.00`** |
| **Anti-Pattern: Heavy 8B Judge on Every Req** | 7B AWQ | Naive Inline LLM-Judge | `0%` | `$0.96` *(2× GPU!)* | `$0.65` | **`-47.7%` (LOSS)** | **`-$31.00`** |

> **Key Executive Takeaway:** Putting a heavy LLM-as-a-Judge inline on low-margin developer traffic turns TaaS **margin-negative (`-47.7%`)**. Combining **tiered profiles** + **Tier-1 `< 0.3 ms` rules** + **lightweight `bge-m3`** + **tenant-isolated semantic caching** delivers **both stronger FSI compliance AND `52%–71%` gross margin**.

---

## 3. Quantization & Shadow-Routing Migration Economics

TokenForge integrates `llm-shadow-router` directly into FinOps decisions:
- **Never migrate blindly on cost alone:** Our real Ollama benchmark (`qwen2.5:7b` vs `llama3.2:3b`) and `llm-shadow-router` benchmark proved that shrinking a model can cut cost **88%** and speed up latency **3×**, **while simultaneously breaking structured JSON schemas (+20% regression) or causing +20% Bahasa Indonesia safety drift**.
- **Automated Per-Route Verdict:**
  - `MIGRATE`: Schema regression `<= 1.0%`, semantic agreement `>= 0.85`, and Bahasa Indonesia red-team drift `PASS` -> safely move route to 7B/AWQ and capture 70–88% COGS savings.
  - `HOLD`: Schema or safety regression detected -> keep route on larger model (or attach synthesized guardrail rules first and re-test).

---

## 4. What-If FinOps Calculator Inputs (Command Center Page 1)

The interactive UI calculator exposes 6 real-time levers for Product & Finance stakeholders:
1. **Monthly Token Volume** (`10M` → `10B` tokens/month)
2. **Indonesian Traffic Share** (`0%` → `100%`, dynamically applying measured tokenizer fertility multiplier)
3. **Tenant Mix** (`% regulated-fsi` vs `% growth-builder` vs `% internal-agent`)
4. **Target Semantic Cache Hit Rate** (`0%` → `75%`)
5. **Quantization / Shadow-Downgrade Share** (`% routed to 7B/AWQ vs 70B/FP8`)
6. **GPU Cluster Cost Baseline** (`L4 24GB`, `A100 80GB`, `H100 80GB`, or custom `$/GPU-hr` + IDR exchange rate toggle `USD / IDR`)
