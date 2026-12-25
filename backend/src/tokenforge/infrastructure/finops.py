"""FinOps Metering Aggregator & Token Factory Unit-Economics Calculator."""

from __future__ import annotations

from typing import Any

from tokenforge.domain.entities import (
    FinOpsWhatIfInput,
    FinOpsWhatIfResult,
    ModelRecord,
    Tenant,
    UsageEvent,
)
from tokenforge.domain.policies import (
    IDR_PER_USD,
    calculate_what_if_economics,
    compute_percentile,
)


class FinOpsService:
    """Computes live FinOps rollups and interactive What-If unit economics."""

    def build_summary(
        self,
        events: list[UsageEvent],
        tenants: list[Tenant],
        models: list[ModelRecord],
    ) -> dict[str, Any]:
        tenant_map = {t.id: t for t in tenants}
        model_map = {m.id: m for m in models}

        total_requests = len(events)
        prompt_tokens = sum(e.prompt_tokens for e in events)
        completion_tokens = sum(e.completion_tokens for e in events)
        total_tokens = prompt_tokens + completion_tokens
        cache_hits = sum(1 for e in events if e.cache_hit)
        blocked_count = sum(1 for e in events if e.blocked)
        pii_redacted = sum(e.pii_entity_count for e in events)

        guard_latencies = [e.guard_latency_ms for e in events]
        total_latencies = [e.total_latency_ms for e in events]
        avg_guard_ms = round(sum(guard_latencies) / total_requests, 3) if total_requests else 0.0
        p95_total_ms = round(compute_percentile(total_latencies, 95.0), 3) if total_latencies else 0.0

        total_cogs = round(sum(e.cogs_usd for e in events), 6)
        total_revenue = round(sum(e.revenue_usd for e in events), 6)
        gross_margin_pct = (
            round(((total_revenue - total_cogs) / total_revenue) * 100.0, 2)
            if total_revenue > 0.0
            else 0.0
        )

        # Estimate GPU COGS saved by tenant-isolated semantic cache hits
        cache_savings = 0.0
        for e in events:
            if e.cache_hit:
                m = model_map.get(e.model_id)
                if m:
                    cache_savings += (
                        (e.prompt_tokens / 1_000_000.0) * m.cogs_per_1m_in_usd
                        + (e.completion_tokens / 1_000_000.0) * m.cogs_per_1m_out_usd
                    )
        cache_savings = round(cache_savings, 6)

        # Rollup by tenant
        by_tenant_acc: dict[str, dict[str, Any]] = {}
        for t in tenants:
            by_tenant_acc[t.id] = {
                "tenant_id": t.id,
                "tenant_slug": t.slug,
                "display_name": t.display_name,
                "tier": t.tier.value,
                "enforcement_profile": t.enforcement_profile.value,
                "requests": 0,
                "tokens": 0,
                "cache_hits": 0,
                "blocked": 0,
                "pii_redacted": 0,
                "cogs_usd": 0.0,
                "revenue_usd": 0.0,
                "margin_pct": 0.0,
            }
        for e in events:
            bucket = by_tenant_acc.get(e.tenant_id)
            if bucket is None:
                continue
            bucket["requests"] += 1
            bucket["tokens"] += e.prompt_tokens + e.completion_tokens
            bucket["cache_hits"] += 1 if e.cache_hit else 0
            bucket["blocked"] += 1 if e.blocked else 0
            bucket["pii_redacted"] += e.pii_entity_count
            bucket["cogs_usd"] += e.cogs_usd
            bucket["revenue_usd"] += e.revenue_usd

        by_tenant: list[dict[str, Any]] = []
        for b in by_tenant_acc.values():
            rev = b["revenue_usd"]
            cogs = b["cogs_usd"]
            b["cogs_usd"] = round(cogs, 6)
            b["revenue_usd"] = round(rev, 6)
            b["margin_pct"] = round(((rev - cogs) / rev) * 100.0, 2) if rev > 0 else 0.0
            by_tenant.append(b)

        # Rollup by model
        by_model_acc: dict[str, dict[str, Any]] = {}
        for m in models:
            by_model_acc[m.id] = {
                "model_id": m.id,
                "display_name": m.display_name,
                "quant_scheme": m.quant_scheme,
                "status": m.status.value,
                "id_tokenizer_tax_pct": m.id_tokenizer_tax_pct,
                "requests": 0,
                "tokens": 0,
                "cogs_usd": 0.0,
                "revenue_usd": 0.0,
                "margin_pct": 0.0,
            }
        for e in events:
            mb = by_model_acc.get(e.model_id)
            if mb is None:
                continue
            mb["requests"] += 1
            mb["tokens"] += e.prompt_tokens + e.completion_tokens
            mb["cogs_usd"] += e.cogs_usd
            mb["revenue_usd"] += e.revenue_usd

        by_model: list[dict[str, Any]] = []
        for mb in by_model_acc.values():
            rev = mb["revenue_usd"]
            cogs = mb["cogs_usd"]
            mb["cogs_usd"] = round(cogs, 6)
            mb["revenue_usd"] = round(rev, 6)
            mb["margin_pct"] = round(((rev - cogs) / rev) * 100.0, 2) if rev > 0 else 0.0
            by_model.append(mb)

        _ = tenant_map
        return {
            "total_requests": total_requests,
            "total_tokens": total_tokens,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "cache_hit_rate": round(cache_hits / total_requests, 4) if total_requests else 0.0,
            "block_rate": round(blocked_count / total_requests, 4) if total_requests else 0.0,
            "pii_entities_redacted": pii_redacted,
            "avg_guard_latency_ms": avg_guard_ms,
            "p95_total_latency_ms": p95_total_ms,
            "total_cogs_usd": total_cogs,
            "total_revenue_usd": total_revenue,
            "gross_margin_pct": gross_margin_pct,
            "cache_savings_usd": cache_savings,
            "idr_rate": IDR_PER_USD,
            "by_tenant": by_tenant,
            "by_model": by_model,
        }

    def run_what_if(self, inp: FinOpsWhatIfInput) -> FinOpsWhatIfResult:
        return calculate_what_if_economics(inp)
