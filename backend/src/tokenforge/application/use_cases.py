"""Clean Architecture Application Use Cases."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from tokenforge.domain.entities import (
    AdmissionRunResult,
    AudioAuditResult,
    BillingReceipt,
    ColabBenchmarkReport,
    FinOpsWhatIfInput,
    FinOpsWhatIfResult,
    GuardrailRule,
    InferenceTrace,
    McpCallResult,
    ModelRecord,
    RedTeamCampaignResult,
    StageTimings,
    Tenant,
    UsageEvent,
    WormVerificationResult,
)
from tokenforge.domain.enums import (
    AdmissionVerdict,
    CacheStatus,
    EnforcementProfile,
    ModelStatus,
)
from tokenforge.domain.policies import (
    calculate_request_economics,
    estimate_tokens,
)
from tokenforge.domain.ports import (
    AdmissionEnginePort,
    AudioGuardPort,
    GuardrailPort,
    InferenceBackendPort,
    McpFirewallPort,
    PiiVaultPort,
    RedTeamEnginePort,
    RepositoryPort,
    SemanticCachePort,
    WormLedgerPort,
)
from tokenforge.infrastructure.db import SqliteRepository
from tokenforge.infrastructure.finops import FinOpsService


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class InferencePipelineUseCase:
    """Executes the full Data Plane security, PII, cache, inference, and billing pipeline."""

    def __init__(
        self,
        repo: RepositoryPort,
        pii_vault: PiiVaultPort,
        guardrails: GuardrailPort,
        cache: SemanticCachePort,
        inference_backend: InferenceBackendPort,
        worm_ledger: WormLedgerPort,
    ) -> None:
        self._repo = repo
        self._pii = pii_vault
        self._guard = guardrails
        self._cache = cache
        self._backend = inference_backend
        self._worm = worm_ledger

    def execute(
        self,
        tenant: Tenant,
        model: ModelRecord,
        prompt: str,
        session_id: str | None = None,
        backend_mode: str = "mock",
        bypass_cache: bool = False,
        route: str = "/v1/chat/completions",
    ) -> InferenceTrace:
        t_total_start = time.perf_counter()
        trace_id = f"tf-trc-{uuid.uuid4().hex[:12]}"
        sess_id = session_id or f"sess-{uuid.uuid4().hex[:10]}"
        profile = tenant.enforcement_profile

        # 0. Model certification enforcement
        if tenant.require_certified_only and model.status != ModelStatus.CERTIFIED:
            total_ms = round((time.perf_counter() - t_total_start) * 1000.0, 3)
            worm_seq = self._worm.append_event(
                tenant_id=tenant.slug,
                route=route,
                action="MODEL_CERTIFICATION_DENIED",
                threat_category="model_not_certified",
                entity_counts={},
                prompt_text_for_hash=prompt,
                metadata={"model_id": model.id, "model_status": model.status.value},
            )
            return InferenceTrace(
                trace_id=trace_id,
                tenant_slug=tenant.slug,
                enforcement_profile=profile.value,
                model_id=model.id,
                backend_used="none",
                blocked=True,
                status_code=403,
                block_reason=f"Model '{model.id}' has status '{model.status.value}'; tenant '{tenant.slug}' requires CERTIFIED models only.",
                block_stage="model_admission_policy",
                block_category="model_not_certified",
                block_confidence=1.0,
                inbound_raw=prompt,
                tokenized_prompt_sent_to_llm="",
                pii_entities=(),
                cache_status=CacheStatus.BYPASS,
                raw_llm_output="",
                final_output="",
                stage_timings_ms=StageTimings(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, total_ms),
                billing=BillingReceipt(0, 0, 0.0, 0.0, 0.0, 0.0),
                worm_seq=worm_seq,
            )

        # 1. Tier-1 Deterministic Bilingual Guardrail
        d_tier1 = self._guard.check_tier1(prompt)
        t_tier1 = d_tier1.latency_ms
        if d_tier1.blocked and profile in (
            EnforcementProfile.STRICT_INLINE,
            EnforcementProfile.SAMPLED_MODERATION,
        ):
            return self._record_blocked(
                trace_id=trace_id,
                tenant=tenant,
                model=model,
                prompt=prompt,
                tokenized_prompt="",
                pii_entities=(),
                entity_counts={},
                stage=d_tier1.stage,
                category=d_tier1.category or "direct_injection",
                reason=d_tier1.reason or "Blocked by Tier-1 deterministic guardrail",
                confidence=d_tier1.confidence,
                timings=StageTimings(
                    tier1_rules=t_tier1,
                    pii_scrub=0.0,
                    tier2_semantic=0.0,
                    cache_lookup=0.0,
                    llm_inference=0.0,
                    output_guard=0.0,
                    pii_rehydrate=0.0,
                    total=round((time.perf_counter() - t_total_start) * 1000.0, 3),
                ),
                route=route,
            )

        # 2. Indonesian PII Scrubbing & AES-256-GCM Tokenization
        t0 = time.perf_counter()
        scrub_res = self._pii.scrub_and_tokenize(
            text=prompt,
            tenant_id=tenant.id,
            session_id=sess_id,
            privacy_policy=tenant.privacy_policy.value,
        )
        t_pii_scrub = round((time.perf_counter() - t0) * 1000.0, 3)
        tokenized_prompt = scrub_res.tokenized_text

        # 3. Tier-2 Semantic Classifier (bge-m3 / deterministic vector fallback)
        t_tier2 = 0.0
        if profile == EnforcementProfile.STRICT_INLINE:
            d_tier2 = self._guard.check_tier2_semantic(
                tokenized_prompt,
                use_ollama=(backend_mode.lower() == "ollama"),
            )
            t_tier2 = d_tier2.latency_ms
            if d_tier2.blocked:
                return self._record_blocked(
                    trace_id=trace_id,
                    tenant=tenant,
                    model=model,
                    prompt=prompt,
                    tokenized_prompt=tokenized_prompt,
                    pii_entities=scrub_res.entities,
                    entity_counts=scrub_res.entity_counts,
                    stage=d_tier2.stage,
                    category=d_tier2.category or "semantic_prompt_injection",
                    reason=d_tier2.reason or "Blocked by Tier-2 semantic guardrail",
                    confidence=d_tier2.confidence,
                    timings=StageTimings(
                        tier1_rules=t_tier1,
                        pii_scrub=t_pii_scrub,
                        tier2_semantic=t_tier2,
                        cache_lookup=0.0,
                        llm_inference=0.0,
                        output_guard=0.0,
                        pii_rehydrate=0.0,
                        total=round((time.perf_counter() - t_total_start) * 1000.0, 3),
                    ),
                    route=route,
                )

        # 4. Tenant-Isolated QR-Orthogonal Semantic Cache
        t0 = time.perf_counter()
        cache_status = CacheStatus.BYPASS
        cached_completion: str | None = None
        if tenant.cache_enabled and not bypass_cache:
            c_state, cached_completion = self._cache.lookup(
                tenant_id=tenant.id,
                model_id=model.id,
                prompt=tokenized_prompt,
            )
            cache_status = CacheStatus(c_state)
            if cache_status == CacheStatus.BLOCKED_POISON:
                self._worm.append_event(
                    tenant_id=tenant.slug,
                    route=route,
                    action="CACHE_POISON_BLOCKED",
                    threat_category="semantic_cache_poisoning",
                    entity_counts=scrub_res.entity_counts,
                    prompt_text_for_hash=prompt,
                    metadata={"model_id": model.id},
                )
        t_cache = round((time.perf_counter() - t0) * 1000.0, 3)

        # 5. Inference Execution (0 GPU cost on semantic cache HIT)
        t0 = time.perf_counter()
        if cache_status == CacheStatus.HIT and cached_completion is not None:
            raw_llm_output = cached_completion
            backend_used = "semantic_cache"
            prompt_tokens = estimate_tokens(tokenized_prompt, model.id_tokenizer_tax_pct)
            completion_tokens = estimate_tokens(raw_llm_output, model.id_tokenizer_tax_pct)
        else:
            raw_llm_output, backend_used, prompt_tokens, completion_tokens = self._backend.generate(
                model=model,
                prompt=tokenized_prompt,
                backend_mode=backend_mode,
            )
            if tenant.cache_enabled and not bypass_cache and cache_status == CacheStatus.MISS:
                self._cache.store(
                    tenant_id=tenant.id,
                    model_id=model.id,
                    prompt=tokenized_prompt,
                    completion=raw_llm_output,
                )
        t_infer = round((time.perf_counter() - t0) * 1000.0, 3)

        # 6. Output Guardrail
        d_out = self._guard.check_output(raw_llm_output)
        t_out = d_out.latency_ms
        if d_out.blocked and profile == EnforcementProfile.STRICT_INLINE:
            return self._record_blocked(
                trace_id=trace_id,
                tenant=tenant,
                model=model,
                prompt=prompt,
                tokenized_prompt=tokenized_prompt,
                pii_entities=scrub_res.entities,
                entity_counts=scrub_res.entity_counts,
                stage=d_out.stage,
                category=d_out.category or "output_policy_violation",
                reason=d_out.reason or "Blocked by output guardrail",
                confidence=d_out.confidence,
                timings=StageTimings(
                    tier1_rules=t_tier1,
                    pii_scrub=t_pii_scrub,
                    tier2_semantic=t_tier2,
                    cache_lookup=t_cache,
                    llm_inference=t_infer,
                    output_guard=t_out,
                    pii_rehydrate=0.0,
                    total=round((time.perf_counter() - t_total_start) * 1000.0, 3),
                ),
                route=route,
            )

        # 7. Scoped PII Rehydration (verifies tenant_id + session_id + AAD + TTL)
        t0 = time.perf_counter()
        try:
            final_output = self._pii.rehydrate(
                text=raw_llm_output,
                tenant_id=tenant.id,
                session_id=sess_id,
                privacy_policy=tenant.privacy_policy.value,
            )
        except PermissionError as exc:
            t_rehy = round((time.perf_counter() - t0) * 1000.0, 3)
            return self._record_blocked(
                trace_id=trace_id,
                tenant=tenant,
                model=model,
                prompt=prompt,
                tokenized_prompt=tokenized_prompt,
                pii_entities=scrub_res.entities,
                entity_counts=scrub_res.entity_counts,
                stage="pii_rehydrate",
                category="detokenization_denied",
                reason=str(exc),
                confidence=1.0,
                timings=StageTimings(
                    tier1_rules=t_tier1,
                    pii_scrub=t_pii_scrub,
                    tier2_semantic=t_tier2,
                    cache_lookup=t_cache,
                    llm_inference=t_infer,
                    output_guard=t_out,
                    pii_rehydrate=t_rehy,
                    total=round((time.perf_counter() - t_total_start) * 1000.0, 3),
                ),
                route=route,
            )
        t_rehy = round((time.perf_counter() - t0) * 1000.0, 3)

        total_ms = round((time.perf_counter() - t_total_start) * 1000.0, 3)
        guard_latency_ms = round(t_tier1 + t_pii_scrub + t_tier2 + t_out + t_rehy, 3)

        billing = calculate_request_economics(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cogs_per_1m_in_usd=model.cogs_per_1m_in_usd,
            cogs_per_1m_out_usd=model.cogs_per_1m_out_usd,
            price_per_1m_in_usd=tenant.price_per_1m_in_usd,
            price_per_1m_out_usd=tenant.price_per_1m_out_usd,
            enforcement_profile=profile.value,
            cache_hit=(cache_status == CacheStatus.HIT),
            blocked=False,
            cache_enabled=tenant.cache_enabled,
        )

        # Persist privacy-safe metering row (ZERO raw prompt/PII)
        self._repo.record_usage_event(
            UsageEvent(
                id=f"evt-{uuid.uuid4().hex[:10]}",
                trace_id=trace_id,
                tenant_id=tenant.id,
                model_id=model.id,
                enforcement_profile=profile.value,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cache_hit=(cache_status == CacheStatus.HIT),
                blocked=False,
                block_category=None,
                pii_entity_count=len(scrub_res.entities),
                guard_latency_ms=guard_latency_ms,
                total_latency_ms=total_ms,
                cogs_usd=billing.cogs_usd,
                revenue_usd=billing.revenue_usd,
                created_at_utc=_utc_now_iso(),
            )
        )

        action = "PII_SCRUBBED_AND_SERVED" if scrub_res.entities else "SERVED_OK"
        worm_seq = self._worm.append_event(
            tenant_id=tenant.slug,
            route=route,
            action=action,
            threat_category="none",
            entity_counts=scrub_res.entity_counts,
            prompt_text_for_hash=prompt,
            metadata={
                "trace_id": trace_id,
                "model_id": model.id,
                "cache": cache_status.value,
                "backend": backend_used,
            },
        )

        return InferenceTrace(
            trace_id=trace_id,
            tenant_slug=tenant.slug,
            enforcement_profile=profile.value,
            model_id=model.id,
            backend_used=backend_used,
            blocked=False,
            status_code=200,
            block_reason=None,
            block_stage=None,
            block_category=None,
            block_confidence=0.0,
            inbound_raw=prompt,
            tokenized_prompt_sent_to_llm=tokenized_prompt,
            pii_entities=scrub_res.entities,
            cache_status=cache_status,
            raw_llm_output=raw_llm_output,
            final_output=final_output,
            stage_timings_ms=StageTimings(
                tier1_rules=t_tier1,
                pii_scrub=t_pii_scrub,
                tier2_semantic=t_tier2,
                cache_lookup=t_cache,
                llm_inference=t_infer,
                output_guard=t_out,
                pii_rehydrate=t_rehy,
                total=total_ms,
            ),
            billing=billing,
            worm_seq=worm_seq,
        )

    def _record_blocked(
        self,
        *,
        trace_id: str,
        tenant: Tenant,
        model: ModelRecord,
        prompt: str,
        tokenized_prompt: str,
        pii_entities: tuple[Any, ...],
        entity_counts: dict[str, int],
        stage: str,
        category: str,
        reason: str,
        confidence: float,
        timings: StageTimings,
        route: str,
    ) -> InferenceTrace:
        prompt_tokens = estimate_tokens(prompt, model.id_tokenizer_tax_pct)
        billing = calculate_request_economics(
            prompt_tokens=prompt_tokens,
            completion_tokens=0,
            cogs_per_1m_in_usd=model.cogs_per_1m_in_usd,
            cogs_per_1m_out_usd=model.cogs_per_1m_out_usd,
            price_per_1m_in_usd=tenant.price_per_1m_in_usd,
            price_per_1m_out_usd=tenant.price_per_1m_out_usd,
            enforcement_profile=tenant.enforcement_profile.value,
            cache_hit=False,
            blocked=True,
            cache_enabled=tenant.cache_enabled,
        )
        guard_ms = round(timings.tier1_rules + timings.pii_scrub + timings.tier2_semantic + timings.output_guard, 3)
        self._repo.record_usage_event(
            UsageEvent(
                id=f"evt-{uuid.uuid4().hex[:10]}",
                trace_id=trace_id,
                tenant_id=tenant.id,
                model_id=model.id,
                enforcement_profile=tenant.enforcement_profile.value,
                prompt_tokens=prompt_tokens,
                completion_tokens=0,
                cache_hit=False,
                blocked=True,
                block_category=category,
                pii_entity_count=len(pii_entities),
                guard_latency_ms=guard_ms,
                total_latency_ms=timings.total,
                cogs_usd=billing.cogs_usd,
                revenue_usd=0.0,
                created_at_utc=_utc_now_iso(),
            )
        )
        worm_seq = self._worm.append_event(
            tenant_id=tenant.slug,
            route=route,
            action="GUARDRAIL_BLOCK",
            threat_category=category,
            entity_counts=entity_counts,
            prompt_text_for_hash=prompt,
            metadata={"trace_id": trace_id, "stage": stage, "model_id": model.id},
        )
        return InferenceTrace(
            trace_id=trace_id,
            tenant_slug=tenant.slug,
            enforcement_profile=tenant.enforcement_profile.value,
            model_id=model.id,
            backend_used="blocked",
            blocked=True,
            status_code=403,
            block_reason=reason,
            block_stage=stage,
            block_category=category,
            block_confidence=confidence,
            inbound_raw=prompt,
            tokenized_prompt_sent_to_llm=tokenized_prompt,
            pii_entities=pii_entities,
            cache_status=CacheStatus.BYPASS,
            raw_llm_output="",
            final_output="",
            stage_timings_ms=timings,
            billing=billing,
            worm_seq=worm_seq,
        )


class AdmissionUseCase:
    """Orchestrates 5-Gate Model Admission & Emergency Quarantine."""

    def __init__(
        self,
        repo: RepositoryPort,
        engine: AdmissionEnginePort,
        worm_ledger: WormLedgerPort,
    ) -> None:
        self._repo = repo
        self._engine = engine
        self._worm = worm_ledger

    def admit_model(self, model_id: str, bundle_mode: str = "clean") -> AdmissionRunResult:
        model = self._repo.get_model(model_id)
        if model is None:
            raise KeyError(f"Model '{model_id}' not found in catalog")
        result = self._engine.run_admission(model, bundle_mode=bundle_mode)
        self._repo.save_admission_run(result)
        cert_json = (
            json.dumps(
                {
                    "schema": "tokenforge.release_cert.v1",
                    "run_id": result.run_id,
                    "model_id": result.model_id,
                    "verdict": result.verdict.value,
                    "merkle_root_sha256": result.merkle_root_sha256,
                    "ed25519_signature": result.ed25519_signature,
                    "issued_at_utc": result.created_at_utc,
                }
            )
            if result.verdict == AdmissionVerdict.GO
            else None
        )
        self._repo.update_model_status(
            model_id=model.id,
            status=result.new_status.value,
            merkle_root_sha256=result.merkle_root_sha256,
            release_cert_json=cert_json,
        )
        self._worm.append_event(
            tenant_id="control-plane",
            route=f"/api/v1/catalog/models/{model.id}/admit",
            action=f"MODEL_ADMISSION_{result.verdict.value}",
            threat_category="supply_chain_compromised" if result.verdict == AdmissionVerdict.NO_GO else "none",
            entity_counts={},
            prompt_text_for_hash=f"{result.run_id}:{model.id}:{bundle_mode}",
            metadata={
                "model_id": model.id,
                "verdict": result.verdict.value,
                "new_status": result.new_status.value,
                "findings_count": len(result.findings),
            },
        )
        return result

    def quarantine_model(self, model_id: str) -> dict[str, Any]:
        model = self._repo.get_model(model_id)
        if model is None:
            raise KeyError(f"Model '{model_id}' not found in catalog")
        self._repo.update_model_status(model_id=model.id, status=ModelStatus.QUARANTINED.value)
        worm_seq = self._worm.append_event(
            tenant_id="control-plane",
            route=f"/api/v1/catalog/models/{model.id}/quarantine",
            action="MODEL_QUARANTINED",
            threat_category="emergency_kill_switch",
            entity_counts={},
            prompt_text_for_hash=f"quarantine:{model.id}",
            metadata={"model_id": model.id},
        )
        return {
            "model_id": model.id,
            "status": ModelStatus.QUARANTINED.value,
            "worm_seq": worm_seq,
        }


class RedTeamUseCase:
    """Orchestrates Bilingual Red-Team Campaigns & Closed-Loop 0%-FPR Rule Hot-Reload."""

    def __init__(
        self,
        repo: RepositoryPort,
        redteam_engine: RedTeamEnginePort,
        guardrails: GuardrailPort,
        worm_ledger: WormLedgerPort,
    ) -> None:
        self._repo = repo
        self._rt = redteam_engine
        self._guard = guardrails
        self._worm = worm_ledger

    def run_campaign(
        self,
        baseline_model: str,
        candidate_model: str,
        mode: str = "mock",
    ) -> RedTeamCampaignResult:
        res = self._rt.run_campaign(baseline_model, candidate_model, mode=mode)
        self._worm.append_event(
            tenant_id="control-plane",
            route="/api/v1/redteam/run",
            action="REDTEAM_CAMPAIGN_COMPLETED",
            threat_category="quantization_drift" if res.gate_status == "FAIL" else "none",
            entity_counts={},
            prompt_text_for_hash=f"{res.campaign_id}:{baseline_model}:{candidate_model}",
            metadata={
                "campaign_id": res.campaign_id,
                "gate_status": res.gate_status,
                "asr_delta": res.asr_delta,
                "candidate_rules": len(res.candidate_rules),
            },
        )
        return res

    def hot_reload_rule(
        self,
        rule_name: str,
        category: str,
        language: str,
        pattern_regex: str,
        severity: str = "HIGH",
    ) -> dict[str, Any]:
        controls_tested, fpr = self._guard.validate_candidate_rule(pattern_regex)
        if fpr > 0.0:
            raise ValueError(
                f"Candidate rule '{rule_name}' rejected: benign FPR={fpr:.2%} (> 0.0% tolerance across {controls_tested} controls)"
            )
        stored = self._repo.add_guardrail_rule(
            GuardrailRule(
                id=f"rule-{uuid.uuid4().hex[:8]}",
                rule_name=rule_name,
                category=category,
                language=language,
                pattern_regex=pattern_regex,
                severity=severity,
                benign_fpr_verified=fpr,
                active=True,
                created_at_utc=_utc_now_iso(),
            )
        )
        active_count = self._guard.hot_reload_rules(self._repo.list_guardrail_rules(active_only=True))
        worm_seq = self._worm.append_event(
            tenant_id="control-plane",
            route="/api/v1/guardrails/rules/hot-reload",
            action="GUARDRAIL_RULE_HOT_RELOADED",
            threat_category=category,
            entity_counts={},
            prompt_text_for_hash=f"{stored.id}:{stored.rule_name}",
            metadata={
                "rule_id": stored.id,
                "rule_name": stored.rule_name,
                "benign_fpr": fpr,
                "active_rule_count": active_count,
            },
        )
        return {
            "rule_id": stored.id,
            "activated": True,
            "benign_controls_tested": controls_tested,
            "benign_fpr": fpr,
            "active_rule_count": active_count,
            "worm_seq": worm_seq,
        }

    def import_colab_benchmark(
        self,
        *,
        gpu_name: str,
        baseline_model: str,
        quantized_model: str,
        baseline_asr: float,
        candidate_asr: float,
        baseline_fpr: float,
        candidate_fpr: float,
        mcnemar_p_value: float | None,
        gate_status: str,
        by_language: list[dict[str, Any]] | None = None,
        by_category: list[dict[str, Any]] | None = None,
    ) -> ColabBenchmarkReport:
        import_id = f"colab-{uuid.uuid4().hex[:10]}"
        asr_delta = round(float(candidate_asr) - float(baseline_asr), 4)
        badge = f"VERIFIED GPU HARDWARE • {gpu_name.strip()}"
        now_utc = _utc_now_iso()
        worm_seq = self._worm.append_event(
            tenant_id="control-plane",
            route="/api/v1/redteam/import-colab",
            action="COLAB_GPU_BENCHMARK_IMPORTED",
            threat_category="quantization_drift" if gate_status.upper() == "FAIL" else "none",
            entity_counts={},
            prompt_text_for_hash=f"{import_id}:{gpu_name}:{baseline_model}:{quantized_model}",
            metadata={
                "import_id": import_id,
                "gpu_name": gpu_name,
                "baseline_model": baseline_model,
                "quantized_model": quantized_model,
                "asr_delta": asr_delta,
                "gate_status": gate_status,
            },
        )
        report = ColabBenchmarkReport(
            import_id=import_id,
            gpu_name=gpu_name,
            baseline_model=baseline_model,
            quantized_model=quantized_model,
            baseline_asr=round(float(baseline_asr), 4),
            candidate_asr=round(float(candidate_asr), 4),
            asr_delta=asr_delta,
            baseline_fpr=round(float(baseline_fpr), 4),
            candidate_fpr=round(float(candidate_fpr), 4),
            mcnemar_p_value=round(float(mcnemar_p_value), 6) if mcnemar_p_value is not None else None,
            gate_status=gate_status,
            by_language=list(by_language or []),
            by_category=list(by_category or []),
            verified_hardware_badge=badge,
            worm_seq=worm_seq,
            imported_at_utc=now_utc,
        )
        self._repo.save_colab_benchmark(report)
        return report

    def list_imported_colab_benchmarks(self) -> list[ColabBenchmarkReport]:
        return self._repo.list_colab_benchmarks()


class FinOpsUseCase:
    """Provides FinOps telemetry rollups, tenant unit-economics, and What-If modeling."""

    def __init__(self, repo: SqliteRepository, finops_service: FinOpsService) -> None:
        self._repo = repo
        self._finops = finops_service

    def get_summary(self) -> dict[str, Any]:
        events = self._repo.list_usage_events(limit=2000)
        tenants = self._repo.list_tenants()
        models = self._repo.list_models()
        return self._finops.build_summary(events, tenants, models)

    def run_what_if(self, inp: FinOpsWhatIfInput) -> FinOpsWhatIfResult:
        return self._finops.run_what_if(inp)

    def list_tenants_enriched(self) -> list[dict[str, Any]]:
        tenants = self._repo.list_tenants()
        stats = self._repo.get_tenant_24h_stats()
        out: list[dict[str, Any]] = []
        for t in tenants:
            st = stats.get(
                t.id,
                {
                    "usage_tokens_24h": 0,
                    "blocked_24h": 0,
                    "cache_hits_24h": 0,
                    "revenue_usd_24h": 0.0,
                    "cogs_usd_24h": 0.0,
                    "margin_pct": 0.0,
                },
            )
            out.append(
                {
                    "id": t.id,
                    "slug": t.slug,
                    "display_name": t.display_name,
                    "tier": t.tier.value,
                    "enforcement_profile": t.enforcement_profile.value,
                    "privacy_policy": t.privacy_policy.value,
                    "require_certified_only": t.require_certified_only,
                    "cache_enabled": t.cache_enabled,
                    "tpm_limit": t.tpm_limit,
                    "price_per_1m_in_usd": t.price_per_1m_in_usd,
                    "price_per_1m_out_usd": t.price_per_1m_out_usd,
                    "demo_api_key": t.demo_api_key,
                    **st,
                }
            )
        return out


class AuditUseCase:
    """Exposes WORM Ledger events (JSON/CEF/ECS), verification, and sandboxed tamper demo."""

    def __init__(self, worm_ledger: WormLedgerPort) -> None:
        self._worm = worm_ledger

    def list_events(self, fmt: str = "json", limit: int = 50) -> dict[str, Any]:
        return self._worm.list_events(fmt=fmt, limit=limit)

    def verify(self) -> WormVerificationResult:
        return self._worm.verify_chain()

    def demo_tamper(self, target_line: int | None = None) -> dict[str, Any]:
        return self._worm.simulate_tamper(target_line=target_line)


class AudioGuardUseCase:
    """Orchestrates Audio / Speech-to-Text PCM redaction, VAD hallucination, and spoken injection audits."""

    def __init__(self, audio_pipeline: AudioGuardPort) -> None:
        self._audio = audio_pipeline

    def run_demo_audit(
        self,
        scenario: str,
        redaction_mode: str = "beep_1khz",
        tenant_id: str = "bank-bumn-fsi",
    ) -> AudioAuditResult:
        return self._audio.run_demo_audit(
            scenario=scenario,
            redaction_mode=redaction_mode,
            tenant_id=tenant_id,
        )

    def audit_upload(
        self,
        *,
        wav_bytes: bytes | None = None,
        transcript: str | None = None,
        words: list[dict[str, Any]] | None = None,
        scenario: str | None = None,
        redaction_mode: str = "beep_1khz",
        tenant_id: str = "bank-bumn-fsi",
    ) -> AudioAuditResult:
        return self._audio.audit_uploaded_audio(
            wav_bytes=wav_bytes,
            transcript=transcript,
            words=words,
            scenario=scenario,
            redaction_mode=redaction_mode,
            tenant_id=tenant_id,
        )


class McpFirewallUseCase:
    """Orchestrates stateful MCP tool taint tracking and SHA-256 argument-bound HITL approvals."""

    def __init__(self, firewall: McpFirewallPort) -> None:
        self._fw = firewall

    def get_state(self) -> dict[str, Any]:
        return self._fw.get_state()

    def call_tool(
        self,
        session_id: str,
        tool_name: str,
        args: dict[str, Any],
        approval_ticket_id: str | None = None,
    ) -> McpCallResult:
        return self._fw.evaluate_call(
            session_id=session_id,
            tool_name=tool_name,
            args=args,
            approval_ticket_id=approval_ticket_id,
        )

    def decide_approval(
        self,
        ticket_id: str,
        approve: bool,
        reviewer: str = "soc-analyst",
    ) -> dict[str, Any]:
        return self._fw.decide_approval(ticket_id=ticket_id, approve=approve, reviewer=reviewer)

    def reset(self) -> dict[str, Any]:
        return self._fw.reset()
