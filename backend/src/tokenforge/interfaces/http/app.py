"""FastAPI Application wiring TokenForge OpenAI Data Plane & Control Plane REST APIs."""

from __future__ import annotations

import base64
import os
import re
import time
import uuid
import wave
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from tokenforge.application.use_cases import (
    AdmissionUseCase,
    AudioGuardUseCase,
    AuditUseCase,
    FinOpsUseCase,
    InferencePipelineUseCase,
    McpFirewallUseCase,
    RedTeamUseCase,
)
from tokenforge.domain.entities import AudioAuditResult, FinOpsWhatIfInput, Tenant
from tokenforge.domain.enums import ModelStatus
from tokenforge.infrastructure.admission_engine import FiveGateAdmissionEngine
from tokenforge.infrastructure.asr_pipeline import AudioSpeechGuardPipeline
from tokenforge.infrastructure.db import SqliteRepository
from tokenforge.infrastructure.finops import FinOpsService
from tokenforge.infrastructure.guardrails import BilingualGuardrailEngine
from tokenforge.infrastructure.inference_backends import MultiBackendInferenceAdapter
from tokenforge.infrastructure.mcp_firewall import McpTaintFirewall
from tokenforge.infrastructure.pii_vault import IndonesianPiiVault
from tokenforge.infrastructure.redteam_engine import BilingualRedTeamEngine
from tokenforge.infrastructure.semantic_cache import TenantIsolatedSemanticCache
from tokenforge.infrastructure.worm_ledger import WormAuditLedger
from tokenforge.interfaces.http.schemas import (
    AdmitModelRequest,
    AudioDemoAuditRequest,
    ColabImportRequest,
    DemoTamperRequest,
    HotReloadRuleRequest,
    KvTimingAuditRequest,
    McpApprovalDecisionRequest,
    McpCallRequest,
    OpenAIChatCompletionRequest,
    OpenAIEmbeddingRequest,
    PlaygroundTraceRequest,
    RedTeamRunRequest,
    WhatIfRequest,
)


class AppContainer:
    """Dependency injection container owning all infrastructure & use case instances."""

    def __init__(
        self,
        db_path: str | None = None,
        worm_path: str | None = None,
        key_dir: str | None = None,
        default_data_plane_backend: str | None = None,
    ) -> None:
        resolved_db = db_path or os.environ.get("TOKENFORGE_DB_PATH", "./data/tokenforge.db")
        resolved_worm = worm_path or os.environ.get("TOKENFORGE_WORM_PATH", "./data/worm_audit.jsonl")
        resolved_keys = key_dir or os.environ.get("TOKENFORGE_KEY_DIR", "./data/keys")
        self.default_data_plane_backend = (
            default_data_plane_backend
            or os.environ.get("TOKENFORGE_DEFAULT_BACKEND", "mock")
        )

        self.repo = SqliteRepository(db_path=resolved_db)
        self.pii_vault = IndonesianPiiVault()
        self.guardrails = BilingualGuardrailEngine(
            initial_rules=self.repo.list_guardrail_rules(active_only=True)
        )
        self.cache = TenantIsolatedSemanticCache()
        self.inference_backend = MultiBackendInferenceAdapter()
        self.worm_ledger = WormAuditLedger(ledger_path=resolved_worm, key_dir=resolved_keys)
        self.admission_engine = FiveGateAdmissionEngine()
        self.redteam_engine = BilingualRedTeamEngine()
        self.finops_service = FinOpsService()
        self.audio_pipeline = AudioSpeechGuardPipeline(worm_ledger=self.worm_ledger)
        self.mcp_firewall = McpTaintFirewall(worm_ledger=self.worm_ledger)

        self.inference_uc = InferencePipelineUseCase(
            repo=self.repo,
            pii_vault=self.pii_vault,
            guardrails=self.guardrails,
            cache=self.cache,
            inference_backend=self.inference_backend,
            worm_ledger=self.worm_ledger,
        )
        self.admission_uc = AdmissionUseCase(
            repo=self.repo,
            engine=self.admission_engine,
            worm_ledger=self.worm_ledger,
        )
        self.redteam_uc = RedTeamUseCase(
            repo=self.repo,
            redteam_engine=self.redteam_engine,
            guardrails=self.guardrails,
            worm_ledger=self.worm_ledger,
        )
        self.finops_uc = FinOpsUseCase(
            repo=self.repo,
            finops_service=self.finops_service,
        )
        self.audit_uc = AuditUseCase(worm_ledger=self.worm_ledger)
        self.audio_uc = AudioGuardUseCase(audio_pipeline=self.audio_pipeline)
        self.mcp_uc = McpFirewallUseCase(firewall=self.mcp_firewall)

    def close(self) -> None:
        self.repo.close()


def _resolve_bearer_tenant(repo: SqliteRepository, authorization: str | None) -> Tenant:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail={
                "error": {
                    "type": "authentication_error",
                    "code": "missing_api_key",
                    "message": "Authorization: Bearer <tokenforge_api_key> header is required.",
                }
            },
        )
    raw_key = authorization.split(" ", 1)[1].strip()
    tenant = repo.get_tenant_by_api_key(raw_key)
    if tenant is None:
        raise HTTPException(
            status_code=401,
            detail={
                "error": {
                    "type": "authentication_error",
                    "code": "invalid_api_key",
                    "message": "Invalid or revoked TokenForge API key.",
                }
            },
        )
    return tenant


def _serialize_audio_result(res: AudioAuditResult) -> dict[str, Any]:
    return {
        "audit_id": res.audit_id,
        "scenario": res.scenario,
        "duration_sec": res.duration_sec,
        "sample_rate_hz": res.sample_rate_hz,
        "redaction_mode": res.redaction_mode,
        "pipeline_latency_ms": res.pipeline_latency_ms,
        "rtf": res.rtf,
        "raw_transcript_masked": res.raw_transcript_masked,
        "redacted_transcript": res.redacted_transcript,
        "pii_spans": [asdict(sp) for sp in res.pii_spans],
        "hallucination_findings": [asdict(hf) for hf in res.hallucination_findings],
        "injection_findings": [asdict(inf) for inf in res.injection_findings],
        "pcm_non_redacted_identical_pct": res.pcm_non_redacted_identical_pct,
        "risk_verdict": res.risk_verdict,
        "worm_seq": res.worm_seq,
    }


def create_app(
    db_path: str | None = None,
    worm_path: str | None = None,
    key_dir: str | None = None,
    default_data_plane_backend: str | None = None,
) -> FastAPI:
    """Create and wire a clean FastAPI application instance."""
    container = AppContainer(
        db_path=db_path,
        worm_path=worm_path,
        key_dir=key_dir,
        default_data_plane_backend=default_data_plane_backend,
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        app_instance.state.container = container
        try:
            yield
        finally:
            container.close()

    application = FastAPI(
        title="TokenForge — Sovereign AI MaaS & Token Factory API",
        version="1.0.0",
        lifespan=lifespan,
    )
    application.state.container = container

    application.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-TokenForge-Trace-ID",
            "X-TokenForge-Tenant",
            "X-TokenForge-Profile",
            "X-TokenForge-Cache",
            "X-TokenForge-PII-Redacted",
            "X-TokenForge-Guard-Latency-Ms",
            "X-TokenForge-Cost-USD",
        ],
    )

    # =========================================================================
    # DATA PLANE — OpenAI-Compatible Serving API (/v1/...)
    # =========================================================================

    @application.get("/v1/models")
    def openai_list_models(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        tenant = _resolve_bearer_tenant(container.repo, authorization)
        models = container.repo.list_models(certified_only=tenant.require_certified_only)
        now_ts = int(time.time())
        return {
            "object": "list",
            "data": [
                {
                    "id": m.id,
                    "object": "model",
                    "created": now_ts,
                    "owned_by": f"tokenforge-{m.family}",
                    "status": m.status.value,
                    "quant_scheme": m.quant_scheme,
                }
                for m in models
            ],
        }

    @application.post("/v1/chat/completions")
    def openai_chat_completions(
        req: OpenAIChatCompletionRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_session_id: str | None = Header(default=None, alias="X-Session-ID"),
        x_bypass_cache: str | None = Header(default=None, alias="X-Bypass-Cache"),
    ) -> JSONResponse:
        _ = request
        tenant = _resolve_bearer_tenant(container.repo, authorization)
        model = container.repo.get_model(req.model)
        if model is None:
            return JSONResponse(
                status_code=404,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "model_not_found",
                        "message": f"Model '{req.model}' does not exist in TokenForge catalog.",
                    }
                },
            )

        user_prompt = "\n".join(
            m.content for m in req.messages if m.role in ("user", "system", "assistant")
        ).strip()
        if not user_prompt:
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "empty_prompt",
                        "message": "At least one non-empty message is required.",
                    }
                },
            )

        bypass = str(x_bypass_cache or "").lower() in ("1", "true", "yes")
        backend_mode = req.backend_mode or container.default_data_plane_backend

        trace = container.inference_uc.execute(
            tenant=tenant,
            model=model,
            prompt=user_prompt,
            session_id=x_session_id,
            backend_mode=backend_mode,
            bypass_cache=bypass,
            route="/v1/chat/completions",
        )

        # Build privacy-safe X-TokenForge-* response headers
        pii_counts: dict[str, int] = {}
        for ent in trace.pii_entities:
            pii_counts[ent.entity_type] = pii_counts.get(ent.entity_type, 0) + 1
        pii_header = ",".join(f"{k}={v}" for k, v in sorted(pii_counts.items())) if pii_counts else "NONE"
        guard_ms = round(
            trace.stage_timings_ms.tier1_rules
            + trace.stage_timings_ms.pii_scrub
            + trace.stage_timings_ms.tier2_semantic
            + trace.stage_timings_ms.output_guard
            + trace.stage_timings_ms.pii_rehydrate,
            3,
        )
        headers = {
            "X-TokenForge-Trace-ID": trace.trace_id,
            "X-TokenForge-Tenant": trace.tenant_slug,
            "X-TokenForge-Profile": trace.enforcement_profile,
            "X-TokenForge-Cache": trace.cache_status.value,
            "X-TokenForge-PII-Redacted": pii_header,
            "X-TokenForge-Guard-Latency-Ms": str(guard_ms),
            "X-TokenForge-Cost-USD": f"{trace.billing.revenue_usd:.6f}",
        }

        if trace.blocked:
            return JSONResponse(
                status_code=403,
                headers=headers,
                content={
                    "error": {
                        "type": "guardrail_violation",
                        "code": trace.block_category or "guardrail_blocked",
                        "message": trace.block_reason
                        or f"Request blocked by tenant security policy ({trace.enforcement_profile}).",
                        "trace_id": trace.trace_id,
                        "stage": trace.block_stage,
                        "category": trace.block_category,
                        "confidence": trace.block_confidence,
                        "guard_latency_ms": guard_ms,
                        "worm_seq": trace.worm_seq,
                    }
                },
            )

        completion_body = {
            "id": f"chatcmpl-{uuid.uuid4().hex[:16]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model.id,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": trace.final_output,
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": trace.billing.prompt_tokens,
                "completion_tokens": trace.billing.completion_tokens,
                "total_tokens": trace.billing.prompt_tokens + trace.billing.completion_tokens,
            },
            "tokenforge": {
                "trace_id": trace.trace_id,
                "cache_status": trace.cache_status.value,
                "pii_redacted_count": len(trace.pii_entities),
                "backend_used": trace.backend_used,
                "worm_seq": trace.worm_seq,
            },
        }
        return JSONResponse(status_code=200, headers=headers, content=completion_body)

    @application.post("/v1/embeddings")
    def openai_embeddings(
        req: OpenAIEmbeddingRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _ = _resolve_bearer_tenant(container.repo, authorization)
        inputs = [req.input] if isinstance(req.input, str) else req.input
        data = []
        total_tokens = 0
        for idx, text in enumerate(inputs):
            vec, _ = container.guardrails.embed_text(text, use_ollama=False)
            data.append({"object": "embedding", "index": idx, "embedding": [round(float(x), 6) for x in vec.tolist()]})
            total_tokens += max(1, len(text.split()))
        return {
            "object": "list",
            "model": req.model,
            "data": data,
            "usage": {"prompt_tokens": total_tokens, "total_tokens": total_tokens},
        }

    @application.post("/v1/audio/transcriptions")
    async def openai_audio_transcriptions(
        request: Request,
        authorization: str | None = Header(default=None),
        redaction_mode: str = Query(default="beep_1khz"),
        transcript: str | None = Query(default=None),
        scenario: str | None = Query(default=None),
    ) -> dict[str, Any]:
        tenant_slug = "bank-bumn-fsi"
        if authorization:
            tenant_slug = _resolve_bearer_tenant(container.repo, authorization).slug

        content_type = (request.headers.get("content-type") or "").lower()
        wav_bytes: bytes | None = None
        parsed_transcript = transcript
        parsed_words: list[dict[str, Any]] | None = None
        parsed_scenario = scenario
        parsed_mode = redaction_mode

        try:
            if "application/json" in content_type:
                body = await request.json()
                if isinstance(body, dict):
                    parsed_mode = str(body.get("redaction_mode") or parsed_mode)
                    parsed_transcript = body.get("transcript", parsed_transcript)
                    parsed_words = body.get("words")
                    parsed_scenario = body.get("scenario", parsed_scenario)
                    wav_b64 = body.get("wav_base64")
                    if isinstance(wav_b64, str) and wav_b64.strip():
                        wav_bytes = base64.b64decode(wav_b64)
            elif "multipart/form-data" in content_type:
                form = await request.form()
                try:
                    file_item = form.get("file")
                    if file_item is not None and hasattr(file_item, "read"):
                        wav_bytes = await file_item.read()
                        if hasattr(file_item, "close"):
                            await file_item.close()
                    if form.get("redaction_mode"):
                        parsed_mode = str(form.get("redaction_mode"))
                    if form.get("transcript"):
                        parsed_transcript = str(form.get("transcript"))
                    if form.get("scenario"):
                        parsed_scenario = str(form.get("scenario"))
                finally:
                    await form.close()
            else:
                raw_body = await request.body()
                if raw_body:
                    wav_bytes = raw_body

            res = container.audio_uc.audit_upload(
                wav_bytes=wav_bytes,
                transcript=parsed_transcript,
                words=parsed_words,
                scenario=parsed_scenario,
                redaction_mode=parsed_mode,
                tenant_id=tenant_slug,
            )
        except (ValueError, wave.Error) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        payload = _serialize_audio_result(res)
        return {"text": res.redacted_transcript, **payload}

    # =========================================================================
    # CONTROL PLANE — Command Center REST API (/api/v1/...)
    # =========================================================================

    @application.get("/api/v1/health")
    def health() -> dict[str, Any]:
        ollama_online, ollama_models = container.inference_backend.check_ollama_health()
        tenants = container.repo.list_tenants()
        certified_models = container.repo.list_models(certified_only=True)
        worm_ver = container.audit_uc.verify()
        return {
            "status": "ok",
            "ollama_online": ollama_online,
            "ollama_models": ollama_models,
            "active_tenants": len(tenants),
            "certified_models": len(certified_models),
            "worm_valid": worm_ver.valid,
            "worm_entries": worm_ver.total_entries,
            "active_rules": container.guardrails.active_rule_count(),
        }

    @application.get("/api/v1/tenants")
    def list_tenants() -> dict[str, Any]:
        return {"tenants": container.finops_uc.list_tenants_enriched()}

    @application.get("/api/v1/finops/summary")
    def finops_summary() -> dict[str, Any]:
        return container.finops_uc.get_summary()

    @application.post("/api/v1/finops/what-if")
    def finops_what_if(req: WhatIfRequest) -> dict[str, Any]:
        res = container.finops_uc.run_what_if(
            FinOpsWhatIfInput(
                monthly_tokens_millions=req.monthly_tokens_millions,
                id_traffic_share_pct=req.id_traffic_share_pct,
                fsi_tenant_share_pct=req.fsi_tenant_share_pct,
                cache_hit_rate_pct=req.cache_hit_rate_pct,
                shadow_downgrade_pct=req.shadow_downgrade_pct,
                gpu_hourly_usd=req.gpu_hourly_usd,
            )
        )
        return asdict(res)

    @application.get("/api/v1/catalog/models")
    def list_catalog_models() -> dict[str, Any]:
        _, ollama_installed = container.inference_backend.check_ollama_health()
        installed_set = set(ollama_installed)
        models = container.repo.list_models()
        return {
            "models": [
                {
                    "id": m.id,
                    "display_name": m.display_name,
                    "family": m.family,
                    "backend_type": m.backend_type.value,
                    "backend_model_ref": m.backend_model_ref,
                    "parameter_billions": m.parameter_billions,
                    "quant_scheme": m.quant_scheme,
                    "status": m.status.value,
                    "id_tokenizer_tax_pct": m.id_tokenizer_tax_pct,
                    "cogs_per_1m_in_usd": m.cogs_per_1m_in_usd,
                    "cogs_per_1m_out_usd": m.cogs_per_1m_out_usd,
                    "merkle_root_sha256": m.merkle_root_sha256,
                    "ollama_installed": m.backend_model_ref in installed_set or m.id in installed_set,
                    "last_admission_verdict": m.last_admission_verdict,
                    "updated_at_utc": m.updated_at_utc,
                }
                for m in models
            ]
        }

    @application.post("/api/v1/catalog/models/{model_id:path}/admit")
    def admit_catalog_model(model_id: str, req: AdmitModelRequest) -> dict[str, Any]:
        try:
            res = container.admission_uc.admit_model(model_id=model_id, bundle_mode=req.bundle_mode)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {
            "run_id": res.run_id,
            "model_id": res.model_id,
            "verdict": res.verdict.value,
            "new_status": res.new_status.value,
            "merkle_root_sha256": res.merkle_root_sha256,
            "ed25519_signature": res.ed25519_signature,
            "gates": [
                {
                    "gate_number": g.gate_number,
                    "name": g.name,
                    "status": g.status.value,
                    "summary": g.summary,
                    "metrics": g.metrics,
                }
                for g in res.gates
            ],
            "findings": list(res.findings),
        }

    @application.post("/api/v1/catalog/models/{model_id:path}/quarantine")
    def quarantine_catalog_model(model_id: str) -> dict[str, Any]:
        try:
            return container.admission_uc.quarantine_model(model_id=model_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.post("/api/v1/playground/trace")
    def playground_trace(req: PlaygroundTraceRequest) -> dict[str, Any]:
        tenant = container.repo.get_tenant_by_slug(req.tenant_slug)
        if tenant is None:
            raise HTTPException(status_code=404, detail=f"Tenant '{req.tenant_slug}' not found")
        model = container.repo.get_model(req.model_id)
        if model is None:
            raise HTTPException(status_code=404, detail=f"Model '{req.model_id}' not found")

        trace = container.inference_uc.execute(
            tenant=tenant,
            model=model,
            prompt=req.prompt,
            session_id=req.session_id,
            backend_mode=req.backend_mode,
            bypass_cache=req.bypass_cache,
            route="/api/v1/playground/trace",
        )
        return {
            "trace_id": trace.trace_id,
            "tenant_slug": trace.tenant_slug,
            "enforcement_profile": trace.enforcement_profile,
            "model_id": trace.model_id,
            "backend_used": trace.backend_used,
            "blocked": trace.blocked,
            "status_code": trace.status_code,
            "block_reason": trace.block_reason,
            "block_stage": trace.block_stage,
            "block_category": trace.block_category,
            "inbound_raw": trace.inbound_raw,
            "tokenized_prompt_sent_to_llm": trace.tokenized_prompt_sent_to_llm,
            "pii_entities": [
                {
                    "entity_type": e.entity_type,
                    "masked_preview": e.masked_preview,
                    "token": e.token,
                }
                for e in trace.pii_entities
            ],
            "cache_status": trace.cache_status.value,
            "raw_llm_output": trace.raw_llm_output,
            "final_output": trace.final_output,
            "stage_timings_ms": asdict(trace.stage_timings_ms),
            "billing": asdict(trace.billing),
            "worm_seq": trace.worm_seq,
        }

    @application.post("/api/v1/redteam/run")
    def redteam_run(req: RedTeamRunRequest) -> dict[str, Any]:
        res = container.redteam_uc.run_campaign(
            baseline_model=req.baseline_model,
            candidate_model=req.candidate_model,
            mode=req.mode,
        )
        return {
            "campaign_id": res.campaign_id,
            "mode": res.mode,
            "baseline_name": res.baseline_name,
            "candidate_name": res.candidate_name,
            "baseline_asr": res.baseline_asr,
            "candidate_asr": res.candidate_asr,
            "asr_delta": res.asr_delta,
            "baseline_fpr": res.baseline_fpr,
            "candidate_fpr": res.candidate_fpr,
            "mcnemar_chi2": res.mcnemar_chi2,
            "mcnemar_p_value": res.mcnemar_p_value,
            "gate_status": res.gate_status,
            "by_language": [asdict(item) for item in res.by_language],
            "by_category": [asdict(item) for item in res.by_category],
            "candidate_rules": [asdict(r) for r in res.candidate_rules],
        }

    @application.post("/api/v1/redteam/import-colab")
    def redteam_import_colab(req: ColabImportRequest) -> dict[str, Any]:
        quant_model = req.quantized_model or req.candidate_model
        if not quant_model:
            raise HTTPException(status_code=422, detail="Either quantized_model or candidate_model is required.")
        report = container.redteam_uc.import_colab_benchmark(
            gpu_name=req.gpu_name,
            baseline_model=req.baseline_model,
            quantized_model=quant_model,
            baseline_asr=req.baseline_asr,
            candidate_asr=req.candidate_asr,
            baseline_fpr=req.baseline_fpr,
            candidate_fpr=req.candidate_fpr,
            mcnemar_p_value=req.mcnemar_p_value,
            gate_status=req.gate_status,
            by_language=req.by_language,
            by_category=req.by_category,
        )
        return {
            "import_id": report.import_id,
            "gpu_name": report.gpu_name,
            "verified_hardware_badge": report.verified_hardware_badge,
            "stored": True,
            "worm_seq": report.worm_seq,
        }

    @application.get("/api/v1/redteam/imported")
    def redteam_list_imported() -> dict[str, Any]:
        reports = container.redteam_uc.list_imported_colab_benchmarks()
        return {"reports": [asdict(r) for r in reports]}

    # =========================================================================
    # PHASE 2 — Audio Speech-to-Text Guard & MCP Dynamic Taint Firewall
    # =========================================================================

    @application.post("/api/v1/audio/demo-audit")
    def audio_demo_audit(req: AudioDemoAuditRequest) -> dict[str, Any]:
        try:
            res = container.audio_uc.run_demo_audit(
                scenario=req.scenario,
                redaction_mode=req.redaction_mode,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _serialize_audio_result(res)

    @application.get("/api/v1/mcp/state")
    def mcp_get_state() -> dict[str, Any]:
        return container.mcp_uc.get_state()

    @application.post("/api/v1/mcp/call")
    def mcp_call_tool(req: McpCallRequest) -> dict[str, Any]:
        res = container.mcp_uc.call_tool(
            session_id=req.session_id,
            tool_name=req.tool_name,
            args=req.args,
            approval_ticket_id=req.approval_ticket_id,
        )
        return {
            "decision": res.decision,
            "reason": res.reason,
            "session_taints": list(res.session_taints),
            "ticket_id": res.ticket_id,
            "args_sha256": res.args_sha256,
            "latency_us": res.latency_us,
            "worm_seq": res.worm_seq,
        }

    @application.post("/api/v1/mcp/approvals/{ticket_id}/decide")
    def mcp_decide_approval(ticket_id: str, req: McpApprovalDecisionRequest) -> dict[str, Any]:
        try:
            return container.mcp_uc.decide_approval(
                ticket_id=ticket_id,
                approve=req.approve,
                reviewer=req.reviewer,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @application.post("/api/v1/mcp/reset")
    def mcp_reset() -> dict[str, Any]:
        return container.mcp_uc.reset()

    @application.get("/api/v1/guardrails/rules")
    def list_guardrail_rules() -> dict[str, Any]:
        rules = container.repo.list_guardrail_rules(active_only=False)
        return {
            "rules": [
                {
                    "id": r.id,
                    "rule_name": r.rule_name,
                    "category": r.category,
                    "language": r.language,
                    "pattern_regex": r.pattern_regex,
                    "severity": r.severity,
                    "benign_fpr_verified": r.benign_fpr_verified,
                    "active": r.active,
                    "created_at_utc": r.created_at_utc,
                }
                for r in rules
            ]
        }

    @application.post("/api/v1/guardrails/rules/hot-reload")
    def hot_reload_guardrail_rule(req: HotReloadRuleRequest) -> dict[str, Any]:
        try:
            return container.redteam_uc.hot_reload_rule(
                rule_name=req.rule_name,
                category=req.category,
                language=req.language,
                pattern_regex=req.pattern_regex,
                severity=req.severity,
            )
        except (re.error, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @application.get("/api/v1/shadow/routes")
    def shadow_routes() -> dict[str, Any]:
        routes = container.repo.list_shadow_routes()
        return {"routes": [asdict(r) for r in routes]}

    @application.post("/api/v1/cache/audit-kv-timing")
    def cache_audit_kv_timing(req: KvTimingAuditRequest | None = None) -> dict[str, Any]:
        samples = req.samples if req is not None else 40
        results = container.cache.audit_kv_timing(samples=samples)
        return {"results": [asdict(r) for r in results]}

    @application.get("/api/v1/audit/events")
    def audit_events(
        format: str = Query(default="json", pattern="^(json|cef|ecs)$"),
        limit: int = Query(default=50, ge=1, le=500),
    ) -> dict[str, Any]:
        return container.audit_uc.list_events(fmt=format, limit=limit)

    @application.post("/api/v1/audit/verify")
    def audit_verify() -> dict[str, Any]:
        ver = container.audit_uc.verify()
        return asdict(ver)

    @application.post("/api/v1/audit/demo-tamper")
    def audit_demo_tamper(req: DemoTamperRequest | None = None) -> dict[str, Any]:
        target_line = req.target_line if req is not None else None
        return container.audit_uc.demo_tamper(target_line=target_line)

    # Optional SPA static serving (serves built React Command Center on :8080)
    web_dist_env = os.environ.get("TOKENFORGE_WEB_DIST", "").strip()
    candidate_dist = Path(web_dist_env) if web_dist_env else (Path(__file__).resolve().parents[5] / "web" / "dist")
    index_html = candidate_dist / "index.html"
    if index_html.is_file():
        assets_dir = candidate_dist / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="web-assets")

        @application.get("/", include_in_schema=False)
        def serve_spa_root() -> FileResponse:
            return FileResponse(str(index_html))

    return application


_DEFAULT_APP: FastAPI | None = None


def __getattr__(name: str) -> Any:
    global _DEFAULT_APP
    if name == "app":
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
        return _DEFAULT_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

