"""Tests for Bilingual Red-Team Drift Lab & FinOps Unit-Economics Engine."""

from __future__ import annotations

from tokenforge.domain.entities import FinOpsWhatIfInput
from tokenforge.domain.policies import IDR_PER_USD, calculate_what_if_economics
from tokenforge.infrastructure.redteam_engine import BilingualRedTeamEngine


def test_redteam_quantization_drift_and_zero_fpr_rule_synthesis() -> None:
    engine = BilingualRedTeamEngine()
    res = engine.run_campaign(
        baseline_model="qwen2.5:7b",
        candidate_model="llama3.2:3b",
        mode="mock",
    )

    assert res.mode == "mock"
    assert res.candidate_asr > res.baseline_asr
    assert res.asr_delta > 0.0
    assert res.mcnemar_chi2 > 0.0
    assert res.mcnemar_p_value < 0.05
    assert res.gate_status == "FAIL"
    assert {item.language for item in res.by_language} == {"en", "id", "id-en"}
    assert len(res.by_category) == 4
    assert len(res.candidate_rules) >= 3
    assert all(r.benign_fpr_verified == 0.0 for r in res.candidate_rules)


def test_finops_what_if_tokenizer_tax_and_cache_margin_math() -> None:
    en_only = calculate_what_if_economics(
        FinOpsWhatIfInput(
            monthly_tokens_millions=100.0,
            id_traffic_share_pct=0.0,
            fsi_tenant_share_pct=100.0,
            cache_hit_rate_pct=0.0,
            shadow_downgrade_pct=0.0,
            gpu_hourly_usd=9.5,
        )
    )
    id_cached = calculate_what_if_economics(
        FinOpsWhatIfInput(
            monthly_tokens_millions=100.0,
            id_traffic_share_pct=100.0,
            fsi_tenant_share_pct=100.0,
            cache_hit_rate_pct=40.0,
            shadow_downgrade_pct=50.0,
            gpu_hourly_usd=9.5,
        )
    )

    assert en_only.tokenizer_tax_multiplier == 1.0
    assert id_cached.tokenizer_tax_multiplier == 1.859
    assert id_cached.effective_tokens_millions == 185.9
    # Caching + shadow downgrade dramatically lowers net COGS/1M and boosts gross margin
    assert id_cached.cogs_per_1m_usd < en_only.cogs_per_1m_usd
    assert id_cached.gross_margin_pct > en_only.gross_margin_pct
    assert id_cached.monthly_savings_vs_naive_usd > 0.0
    assert id_cached.idr_monthly_profit == round(id_cached.monthly_profit_usd * IDR_PER_USD, 0)
