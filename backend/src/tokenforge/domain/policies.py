"""Pure domain policies, validators, statistics, and FinOps equations.

Zero framework, database, network, or filesystem dependencies.
"""

from __future__ import annotations

import math
from typing import Sequence

from tokenforge.domain.entities import (
    BillingReceipt,
    FinOpsWhatIfInput,
    FinOpsWhatIfResult,
)
from tokenforge.domain.enums import EnforcementProfile, PrivacyPolicy

IDR_PER_USD: float = 16200.0

SECURITY_OVERHEAD_USD_PER_1M: dict[str, float] = {
    EnforcementProfile.MONITOR_ONLY.value: 0.02,
    EnforcementProfile.SAMPLED_MODERATION.value: 0.05,
    EnforcementProfile.STRICT_INLINE.value: 0.18,
}

CACHE_OVERHEAD_USD_PER_1M: float = 0.03

PRIVACY_TTL_SECONDS: dict[str, int] = {
    PrivacyPolicy.STRICT_REGULATED.value: 900,
    PrivacyPolicy.ENTERPRISE_STANDARD.value: 3600,
    PrivacyPolicy.ANALYTICS_ANON.value: 0,
    PrivacyPolicy.DISABLED.value: 0,
}

# Official 38 Indonesian Kemendagri province codes (Permendagri / BPS)
KEMENDAGRI_PROVINCE_CODES: frozenset[str] = frozenset(
    {
        # Sumatra (10)
        "11", "12", "13", "14", "15", "16", "17", "18", "19", "21",
        # Java (6)
        "31", "32", "33", "34", "35", "36",
        # Bali & Nusa Tenggara (3)
        "51", "52", "53",
        # Kalimantan (5)
        "61", "62", "63", "64", "65",
        # Sulawesi (6)
        "71", "72", "73", "74", "75", "76",
        # Maluku (2)
        "81", "82",
        # Papua (6 — including Papua Selatan 93, Tengah 94, Pegunungan 95, Barat Daya 96)
        "91", "92", "93", "94", "95", "96",
    }
)

# Official Indonesian mobile carrier MSISDN prefixes (without leading 0 / 62)
ID_MSISDN_CARRIER_PREFIXES: frozenset[str] = frozenset(
    {
        # Telkomsel
        "811", "812", "813", "821", "822", "823", "851", "852", "853",
        # Cellular Carrier Range B (0814-0816, 0855-0858, 0895-0899)
        "814", "815", "816", "855", "856", "857", "858", "895", "896", "897", "898", "899",
        # XL Axiata / Axis
        "817", "818", "819", "831", "832", "833", "838", "859", "877", "878",
        # Smartfren
        "881", "882", "883", "884", "885", "886", "887", "888", "889",
    }
)

_DAYS_IN_MONTH: dict[int, int] = {
    1: 31, 2: 28, 3: 31, 4: 30, 5: 31, 6: 30,
    7: 31, 8: 31, 9: 30, 10: 31, 11: 30, 12: 31,
}


def validate_indonesian_nik(digits: str) -> bool:
    """Validate 16-digit Indonesian NIK with Kemendagri province, female +40 DOB, and leap-year rules."""
    if len(digits) != 16 or not digits.isdigit():
        return False
    province = digits[0:2]
    regency = digits[2:4]
    district = digits[4:6]
    if province not in KEMENDAGRI_PROVINCE_CODES:
        return False
    if regency == "00" or district == "00":
        return False
    day = int(digits[6:8])
    month = int(digits[8:10])
    year_2d = int(digits[10:12])
    serial = digits[12:16]
    if serial == "0000":
        return False
    if day > 40:
        day -= 40
    if month < 1 or month > 12:
        return False
    max_day = _DAYS_IN_MONTH[month]
    if month == 2 and (year_2d % 4 == 0):
        max_day = 29
    if day < 1 or day > max_day:
        return False
    return True


def validate_npwp(digits: str) -> bool:
    """Validate 15-digit legacy NPWP or 16-digit NIK-unified / zero-prefixed NPWP."""
    if not digits.isdigit():
        return False
    if len(digits) == 15:
        if digits == "0" * 15 or digits[0:2] == "00":
            return False
        return True
    if len(digits) == 16:
        if digits.startswith("0") and validate_npwp(digits[1:]):
            return True
        return validate_indonesian_nik(digits)
    return False


def validate_indonesian_msisdn(raw_digits: str) -> bool:
    """Validate Indonesian mobile MSISDN (+62 / 62 / 08 + valid carrier prefix)."""
    digits = "".join(ch for ch in raw_digits if ch.isdigit())
    if digits.startswith("62"):
        local = digits[2:]
    elif digits.startswith("0"):
        local = digits[1:]
    else:
        return False
    if len(local) < 9 or len(local) > 12:
        return False
    return local[:3] in ID_MSISDN_CARRIER_PREFIXES


def validate_luhn(digits: str) -> bool:
    """Validate payment card number using the Luhn mod-10 checksum."""
    clean = "".join(ch for ch in digits if ch.isdigit())
    if len(clean) < 13 or len(clean) > 19:
        return False
    if len(set(clean)) == 1:
        return False
    total = 0
    reverse_digits = clean[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def mask_pii_preview(entity_type: str, raw: str) -> str:
    """Return a strictly privacy-safe masked preview (never leaks full raw PII)."""
    text = raw.strip()
    if entity_type == "EMAIL" and "@" in text:
        local, domain = text.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else "*"
        return f"{prefix}***@{domain}"
    if len(text) <= 6:
        return "***"
    return f"{text[:3]}***{text[-2:]}"


def estimate_tokens(text: str, id_tokenizer_tax_pct: float = 0.0) -> int:
    """Estimate token count including Bahasa Indonesia tokenizer fertility overhead."""
    words = [w for w in text.split() if w]
    if not words:
        return 1
    base_tokens = max(1, int(math.ceil(len(words) * 1.25)))
    # Detect Indonesian token fertility bias from common Indonesian stopwords
    lower = text.lower()
    id_markers = (" yang ", " dan ", " untuk ", " dengan ", " mohon ", " saya ", " rekening ", " nik ", " tolong ", " bagaimana ", " adalah ")
    padded = f" {lower} "
    is_indonesian = any(m in padded for m in id_markers)
    if is_indonesian and id_tokenizer_tax_pct > 0.0:
        multiplier = 1.0 + (id_tokenizer_tax_pct / 100.0) * 0.5
        return max(1, int(math.ceil(base_tokens * multiplier)))
    return base_tokens


def calculate_request_economics(
    prompt_tokens: int,
    completion_tokens: int,
    cogs_per_1m_in_usd: float,
    cogs_per_1m_out_usd: float,
    price_per_1m_in_usd: float,
    price_per_1m_out_usd: float,
    enforcement_profile: str,
    cache_hit: bool,
    blocked: bool,
    cache_enabled: bool,
) -> BillingReceipt:
    """Compute exact per-request Token Factory COGS, revenue, margin, and IDR cost."""
    total_tokens = max(0, prompt_tokens + completion_tokens)
    sec_overhead_per_1m = SECURITY_OVERHEAD_USD_PER_1M.get(enforcement_profile, 0.05)
    sec_cost = (max(total_tokens, 50) / 1_000_000.0) * sec_overhead_per_1m
    cache_cost = (max(prompt_tokens, 50) / 1_000_000.0) * CACHE_OVERHEAD_USD_PER_1M if cache_enabled else 0.0

    if blocked:
        gpu_cogs = 0.0
        revenue = 0.0
    elif cache_hit:
        gpu_cogs = 0.0
        revenue = (
            (prompt_tokens / 1_000_000.0) * price_per_1m_in_usd
            + (completion_tokens / 1_000_000.0) * price_per_1m_out_usd
        )
    else:
        gpu_cogs = (
            (prompt_tokens / 1_000_000.0) * cogs_per_1m_in_usd
            + (completion_tokens / 1_000_000.0) * cogs_per_1m_out_usd
        )
        revenue = (
            (prompt_tokens / 1_000_000.0) * price_per_1m_in_usd
            + (completion_tokens / 1_000_000.0) * price_per_1m_out_usd
        )

    total_cogs = round(gpu_cogs + sec_cost + cache_cost, 6)
    revenue = round(revenue, 6)
    margin_pct = round(((revenue - total_cogs) / revenue) * 100.0, 2) if revenue > 0.0 else 0.0
    idr_cost = round(revenue * IDR_PER_USD, 2)

    return BillingReceipt(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cogs_usd=total_cogs,
        revenue_usd=revenue,
        margin_pct=margin_pct,
        idr_cost=idr_cost,
    )


def calculate_what_if_economics(inp: FinOpsWhatIfInput) -> FinOpsWhatIfResult:
    """Compute Token Factory FinOps What-If simulation aligned with docs/05."""
    monthly_m = max(0.1, float(inp.monthly_tokens_millions))
    id_share = min(1.0, max(0.0, inp.id_traffic_share_pct / 100.0))
    fsi_share = min(1.0, max(0.0, inp.fsi_tenant_share_pct / 100.0))
    cache_hit = min(0.95, max(0.0, inp.cache_hit_rate_pct / 100.0))
    shadow_downgrade = min(1.0, max(0.0, inp.shadow_downgrade_pct / 100.0))
    gpu_hourly = max(0.5, float(inp.gpu_hourly_usd))

    # Measured Indonesian tokenizer fertility tax (+85.9% mean across Qwen2.5 & Llama3.2)
    tokenizer_tax_multiplier = round(1.0 + id_share * 0.859, 4)
    effective_tokens_m = round(monthly_m * tokenizer_tax_multiplier, 2)

    # Blended raw GPU COGS ($/1M tok) scaled by GPU hourly rate vs $9.50 H100 reference
    gpu_rate_factor = gpu_hourly / 9.50
    cogs_raw_70b = 1.45 * gpu_rate_factor
    cogs_raw_7b = 0.48 * gpu_rate_factor
    blended_raw_cogs = (1.0 - shadow_downgrade) * cogs_raw_70b + shadow_downgrade * cogs_raw_7b

    # Blended security overhead & sell price across FSI vs Growth-Builder tenant mix
    sec_overhead = fsi_share * 0.18 + (1.0 - fsi_share) * 0.05
    cache_overhead = CACHE_OVERHEAD_USD_PER_1M if cache_hit > 0.0 else 0.0
    sell_price_per_1m = fsi_share * 2.15 + (1.0 - fsi_share) * 0.65

    # Assuming ~3% inbound attack block rate saved before GPU generation
    block_rate = 0.03
    net_cogs_per_1m = (1.0 - cache_hit) * (1.0 - block_rate) * blended_raw_cogs + sec_overhead + cache_overhead

    monthly_cogs = round(effective_tokens_m * net_cogs_per_1m, 2)
    monthly_revenue = round(effective_tokens_m * sell_price_per_1m, 2)
    monthly_profit = round(monthly_revenue - monthly_cogs, 2)
    gross_margin_pct = round((monthly_profit / monthly_revenue) * 100.0, 2) if monthly_revenue > 0 else 0.0

    # Naive baseline: no cache, no shadow downgrade, naive inline 8B LLM-judge ($0.48/1M extra)
    naive_cogs_per_1m = cogs_raw_70b + 0.48
    naive_monthly_cogs = effective_tokens_m * naive_cogs_per_1m
    monthly_savings_vs_naive = round(max(0.0, naive_monthly_cogs - monthly_cogs), 2)

    # GPU fleet sizing: sustained tokens/sec per GPU at 60% utilization (70B=1100 tok/s, 7B=3200 tok/s)
    blended_tps = (1.0 - shadow_downgrade) * 1100.0 + shadow_downgrade * 3200.0
    gpu_tokens_m_per_month = (blended_tps * 0.60 * 3600.0 * 730.0) / 1_000_000.0
    uncached_tokens_m = effective_tokens_m * (1.0 - cache_hit) * (1.0 - block_rate)
    required_gpus = max(1, int(math.ceil(uncached_tokens_m / max(1.0, gpu_tokens_m_per_month))))

    return FinOpsWhatIfResult(
        effective_tokens_millions=effective_tokens_m,
        tokenizer_tax_multiplier=tokenizer_tax_multiplier,
        required_gpus=required_gpus,
        monthly_cogs_usd=monthly_cogs,
        monthly_revenue_usd=monthly_revenue,
        monthly_profit_usd=monthly_profit,
        gross_margin_pct=gross_margin_pct,
        cogs_per_1m_usd=round(net_cogs_per_1m, 4),
        monthly_savings_vs_naive_usd=monthly_savings_vs_naive,
        idr_monthly_profit=round(monthly_profit * IDR_PER_USD, 0),
    )


def compute_percentile(values: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile over a sequence of floats."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return float(ordered[low])
    weight = rank - low
    return float(ordered[low] * (1.0 - weight) + ordered[high] * weight)


def welch_t_test(sample_a: Sequence[float], sample_b: Sequence[float]) -> tuple[float, float]:
    """Two-sided Welch's t-test returning (t_statistic, p_value) using pure stdlib math."""
    n1 = len(sample_a)
    n2 = len(sample_b)
    if n1 < 2 or n2 < 2:
        return 0.0, 1.0
    m1 = sum(sample_a) / n1
    m2 = sum(sample_b) / n2
    v1 = sum((x - m1) ** 2 for x in sample_a) / (n1 - 1)
    v2 = sum((x - m2) ** 2 for x in sample_b) / (n2 - 1)
    se = math.sqrt(v1 / n1 + v2 / n2)
    if se <= 1e-12:
        if abs(m1 - m2) <= 1e-12:
            return 0.0, 1.0
        return (100.0 if m1 > m2 else -100.0), 0.0
    t_stat = (m1 - m2) / se
    # Normal survival approximation with Welch-Satterthwaite small-df correction
    num = (v1 / n1 + v2 / n2) ** 2
    den = ((v1 / n1) ** 2) / (n1 - 1) + ((v2 / n2) ** 2) / (n2 - 1)
    df = num / den if den > 1e-12 else float(n1 + n2 - 2)
    # Abramowitz & Stegun approximation mapping t(df) to standard normal z
    abs_t = abs(t_stat)
    if df > 1.0:
        z = abs_t * (1.0 - 1.0 / (4.0 * df)) / math.sqrt(1.0 + (abs_t * abs_t) / (2.0 * df))
    else:
        z = abs_t
    p_val = math.erfc(z / math.sqrt(2.0))
    return round(t_stat, 4), max(0.0, min(1.0, p_val))


def compute_roc_auc(positives: Sequence[float], negatives: Sequence[float]) -> float:
    """Compute ROC-AUC where larger score = positive class (or symmetric discrimination >= 0.5)."""
    if not positives or not negatives:
        return 0.5
    wins = 0.0
    total = len(positives) * len(negatives)
    for p in positives:
        for n in negatives:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    auc = wins / total
    # For side-channel detection, directionally faster cache hits (lower latency) are equally distinguishable
    return round(max(auc, 1.0 - auc), 4)


def compute_mcnemar_test(b_only: int, c_only: int) -> tuple[float, float]:
    """Continuity-corrected McNemar's test returning (chi2, p_value)."""
    discordant = b_only + c_only
    if discordant == 0:
        return 0.0, 1.0
    diff = max(0.0, abs(b_only - c_only) - 1.0)
    chi2 = (diff * diff) / float(discordant)
    # Exact survival function of chi-square(df=1) is erfc(sqrt(chi2 / 2))
    p_value = math.erfc(math.sqrt(chi2 / 2.0))
    return round(chi2, 4), round(max(0.0, min(1.0, p_value)), 6)
