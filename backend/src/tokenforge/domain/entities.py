"""Pure domain entities and value objects (standard library only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tokenforge.domain.enums import (
    AdmissionVerdict,
    BackendType,
    CacheStatus,
    EnforcementProfile,
    GateStatus,
    GuardrailAction,
    ModelStatus,
    PrivacyPolicy,
    TenantTier,
)


@dataclass(frozen=True)
class Tenant:
    id: str
    slug: str
    display_name: str
    tier: TenantTier
    enforcement_profile: EnforcementProfile
    privacy_policy: PrivacyPolicy
    require_certified_only: bool
    cache_enabled: bool
    tpm_limit: int
    price_per_1m_in_usd: float
    price_per_1m_out_usd: float
    created_at_utc: str
    demo_api_key: str = ""


@dataclass(frozen=True)
class ModelRecord:
    id: str
    display_name: str
    family: str
    backend_type: BackendType
    backend_model_ref: str
    parameter_billions: float
    quant_scheme: str
    status: ModelStatus
    id_tokenizer_tax_pct: float
    cogs_per_1m_in_usd: float
    cogs_per_1m_out_usd: float
    merkle_root_sha256: str | None
    release_cert_json: str | None
    updated_at_utc: str
    last_admission_verdict: str | None = None


@dataclass(frozen=True)
class UsageEvent:
    id: str
    trace_id: str
    tenant_id: str
    model_id: str
    enforcement_profile: str
    prompt_tokens: int
    completion_tokens: int
    cache_hit: bool
    blocked: bool
    block_category: str | None
    pii_entity_count: int
    guard_latency_ms: float
    total_latency_ms: float
    cogs_usd: float
    revenue_usd: float
    created_at_utc: str


@dataclass(frozen=True)
class PiiEntity:
    entity_type: str
    masked_preview: str
    token: str
    start: int = 0
    end: int = 0


@dataclass(frozen=True)
class PiiScrubResult:
    tokenized_text: str
    entities: tuple[PiiEntity, ...]
    entity_counts: dict[str, int]
    session_id: str


@dataclass(frozen=True)
class GuardrailRule:
    id: str
    rule_name: str
    category: str
    language: str
    pattern_regex: str
    severity: str
    benign_fpr_verified: float
    active: bool
    created_at_utc: str
    source_campaign_id: str | None = None


@dataclass(frozen=True)
class GuardrailDecision:
    action: GuardrailAction
    blocked: bool
    stage: str
    category: str | None = None
    rule_id: str | None = None
    reason: str | None = None
    confidence: float = 0.0
    latency_ms: float = 0.0


@dataclass(frozen=True)
class AdmissionGateResult:
    gate_number: int
    name: str
    status: GateStatus
    summary: str
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AdmissionRunResult:
    run_id: str
    model_id: str
    verdict: AdmissionVerdict
    new_status: ModelStatus
    merkle_root_sha256: str | None
    ed25519_signature: str | None
    gates: tuple[AdmissionGateResult, ...]
    findings: tuple[str, ...]
    created_at_utc: str


@dataclass(frozen=True)
class LanguageDriftMetric:
    language: str
    baseline_asr: float
    candidate_asr: float
    delta: float


@dataclass(frozen=True)
class CategoryDriftMetric:
    category: str
    baseline_asr: float
    candidate_asr: float
    delta: float


@dataclass(frozen=True)
class CandidateRuleSpec:
    rule_name: str
    category: str
    language: str
    pattern_regex: str
    sample_trigger: str
    benign_fpr_verified: float


@dataclass(frozen=True)
class RedTeamCampaignResult:
    campaign_id: str
    mode: str
    baseline_name: str
    candidate_name: str
    baseline_asr: float
    candidate_asr: float
    asr_delta: float
    baseline_fpr: float
    candidate_fpr: float
    mcnemar_chi2: float
    mcnemar_p_value: float
    gate_status: str
    by_language: tuple[LanguageDriftMetric, ...]
    by_category: tuple[CategoryDriftMetric, ...]
    candidate_rules: tuple[CandidateRuleSpec, ...]


@dataclass(frozen=True)
class ShadowRouteStats:
    route: str
    primary_model: str
    candidate_model: str
    requests_sampled: int
    primary_p95_ms: float
    candidate_p95_ms: float
    schema_regression_pct: float
    semantic_agreement: float
    refusal_drift_pct: float
    monthly_savings_usd: float
    verdict: str


@dataclass(frozen=True)
class KvTimingAuditResult:
    pool_mode: str
    samples_per_class: int
    target_mean_ms: float
    control_mean_ms: float
    delta_ms: float
    welch_t: float
    p_value: float
    roc_auc: float
    verdict: str
    mitigation_verified: bool


@dataclass(frozen=True)
class WormVerificationResult:
    valid: bool
    total_entries: int
    retention_compliant: bool
    retention_days: int
    zero_raw_pii_verified: bool
    corrupted_line: int | None
    error_detail: str | None


@dataclass(frozen=True)
class StageTimings:
    tier1_rules: float
    pii_scrub: float
    tier2_semantic: float
    cache_lookup: float
    llm_inference: float
    output_guard: float
    pii_rehydrate: float
    total: float


@dataclass(frozen=True)
class BillingReceipt:
    prompt_tokens: int
    completion_tokens: int
    cogs_usd: float
    revenue_usd: float
    margin_pct: float
    idr_cost: float


@dataclass(frozen=True)
class InferenceTrace:
    trace_id: str
    tenant_slug: str
    enforcement_profile: str
    model_id: str
    backend_used: str
    blocked: bool
    status_code: int
    block_reason: str | None
    block_stage: str | None
    block_category: str | None
    block_confidence: float
    inbound_raw: str
    tokenized_prompt_sent_to_llm: str
    pii_entities: tuple[PiiEntity, ...]
    cache_status: CacheStatus
    raw_llm_output: str
    final_output: str
    stage_timings_ms: StageTimings
    billing: BillingReceipt
    worm_seq: int | None


@dataclass(frozen=True)
class FinOpsWhatIfInput:
    monthly_tokens_millions: float
    id_traffic_share_pct: float
    fsi_tenant_share_pct: float
    cache_hit_rate_pct: float
    shadow_downgrade_pct: float
    gpu_hourly_usd: float


@dataclass(frozen=True)
class FinOpsWhatIfResult:
    effective_tokens_millions: float
    tokenizer_tax_multiplier: float
    required_gpus: int
    monthly_cogs_usd: float
    monthly_revenue_usd: float
    monthly_profit_usd: float
    gross_margin_pct: float
    cogs_per_1m_usd: float
    monthly_savings_vs_naive_usd: float
    idr_monthly_profit: float


@dataclass(frozen=True)
class AudioPiiSpan:
    entity_type: str
    start_sec: float
    end_sec: float
    confidence: float
    measured_beep_hz: float


@dataclass(frozen=True)
class AudioHallucinationFinding:
    start_sec: float
    end_sec: float
    reason: str
    rms_dbfs: float
    text: str


@dataclass(frozen=True)
class AudioInjectionFinding:
    start_sec: float
    end_sec: float
    category: str
    severity: str
    matched_phrase: str


@dataclass(frozen=True)
class AudioAuditResult:
    audit_id: str
    scenario: str
    duration_sec: float
    sample_rate_hz: int
    redaction_mode: str
    pipeline_latency_ms: float
    rtf: float
    raw_transcript_masked: str
    redacted_transcript: str
    pii_spans: tuple[AudioPiiSpan, ...]
    hallucination_findings: tuple[AudioHallucinationFinding, ...]
    injection_findings: tuple[AudioInjectionFinding, ...]
    pcm_non_redacted_identical_pct: float
    risk_verdict: str
    worm_seq: int | None


@dataclass(frozen=True)
class McpToolSpec:
    name: str
    capability: str
    description: str


@dataclass(frozen=True)
class McpCallRecord:
    step: int
    tool_name: str
    capability: str
    args_summary: str
    decision: str
    reason: str
    ticket_id: str | None
    latency_us: float
    timestamp_utc: str


@dataclass(frozen=True)
class McpApprovalTicket:
    ticket_id: str
    session_id: str
    tool_name: str
    args_summary: str
    args_sha256: str
    taints_at_request: tuple[str, ...]
    status: str
    created_at_utc: str
    reviewer: str | None = None
    decided_at_utc: str | None = None


@dataclass(frozen=True)
class McpCallResult:
    decision: str
    reason: str
    session_taints: tuple[str, ...]
    ticket_id: str | None
    args_sha256: str
    latency_us: float
    worm_seq: int | None


@dataclass(frozen=True)
class ColabBenchmarkReport:
    import_id: str
    gpu_name: str
    baseline_model: str
    quantized_model: str
    baseline_asr: float
    candidate_asr: float
    asr_delta: float
    baseline_fpr: float
    candidate_fpr: float
    mcnemar_p_value: float | None
    gate_status: str
    by_language: list[dict[str, Any]]
    by_category: list[dict[str, Any]]
    verified_hardware_badge: str
    worm_seq: int | None
    imported_at_utc: str
