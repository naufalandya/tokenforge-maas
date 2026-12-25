"""Domain Port interfaces (Dependency Inversion Principle)."""

from __future__ import annotations

from typing import Any, Protocol

from tokenforge.domain.entities import (
    AdmissionRunResult,
    AudioAuditResult,
    ColabBenchmarkReport,
    GuardrailDecision,
    GuardrailRule,
    KvTimingAuditResult,
    McpCallResult,
    ModelRecord,
    PiiScrubResult,
    RedTeamCampaignResult,
    ShadowRouteStats,
    Tenant,
    UsageEvent,
    WormVerificationResult,
)


class RepositoryPort(Protocol):
    def list_tenants(self) -> list[Tenant]: ...
    def get_tenant_by_slug(self, slug: str) -> Tenant | None: ...
    def get_tenant_by_api_key(self, raw_key: str) -> Tenant | None: ...
    def list_models(self, certified_only: bool = False) -> list[ModelRecord]: ...
    def get_model(self, model_id: str) -> ModelRecord | None: ...
    def update_model_status(
        self,
        model_id: str,
        status: str,
        merkle_root_sha256: str | None = None,
        release_cert_json: str | None = None,
    ) -> None: ...
    def save_admission_run(self, result: AdmissionRunResult) -> None: ...
    def list_guardrail_rules(self, active_only: bool = False) -> list[GuardrailRule]: ...
    def add_guardrail_rule(self, rule: GuardrailRule) -> GuardrailRule: ...
    def record_usage_event(self, event: UsageEvent) -> None: ...
    def list_usage_events(self, limit: int = 500) -> list[UsageEvent]: ...
    def list_shadow_routes(self) -> list[ShadowRouteStats]: ...
    def save_colab_benchmark(self, report: ColabBenchmarkReport) -> None: ...
    def list_colab_benchmarks(self) -> list[ColabBenchmarkReport]: ...


class PiiVaultPort(Protocol):
    def scrub_and_tokenize(
        self,
        text: str,
        tenant_id: str,
        session_id: str,
        privacy_policy: str,
    ) -> PiiScrubResult: ...

    def rehydrate(
        self,
        text: str,
        tenant_id: str,
        session_id: str,
        privacy_policy: str,
    ) -> str: ...


class GuardrailPort(Protocol):
    def check_tier1(self, text: str) -> GuardrailDecision: ...
    def check_tier2_semantic(self, text: str, use_ollama: bool = True) -> GuardrailDecision: ...
    def check_output(self, text: str) -> GuardrailDecision: ...
    def hot_reload_rules(self, rules: list[GuardrailRule]) -> int: ...
    def validate_candidate_rule(self, pattern_regex: str) -> tuple[int, float]: ...
    def active_rule_count(self) -> int: ...


class SemanticCachePort(Protocol):
    def lookup(
        self,
        tenant_id: str,
        model_id: str,
        prompt: str,
        use_ollama_embed: bool = False,
    ) -> tuple[str, str | None]: ...

    def store(
        self,
        tenant_id: str,
        model_id: str,
        prompt: str,
        completion: str,
        use_ollama_embed: bool = False,
    ) -> bool: ...

    def audit_kv_timing(self, samples: int = 40) -> list[KvTimingAuditResult]: ...


class AdmissionEnginePort(Protocol):
    def run_admission(
        self,
        model: ModelRecord,
        bundle_mode: str = "clean",
    ) -> AdmissionRunResult: ...


class RedTeamEnginePort(Protocol):
    def run_campaign(
        self,
        baseline_model: str,
        candidate_model: str,
        mode: str = "mock",
    ) -> RedTeamCampaignResult: ...


class WormLedgerPort(Protocol):
    def append_event(
        self,
        tenant_id: str,
        route: str,
        action: str,
        threat_category: str,
        entity_counts: dict[str, int],
        prompt_text_for_hash: str,
        metadata: dict[str, Any] | None = None,
    ) -> int: ...

    def list_events(self, fmt: str = "json", limit: int = 50) -> dict[str, Any]: ...
    def verify_chain(self) -> WormVerificationResult: ...
    def simulate_tamper(self, target_line: int | None = None) -> dict[str, Any]: ...


class InferenceBackendPort(Protocol):
    def check_ollama_health(self) -> tuple[bool, list[str]]: ...
    def generate(
        self,
        model: ModelRecord,
        prompt: str,
        backend_mode: str = "mock",
        system_prompt: str | None = None,
    ) -> tuple[str, str, int, int]: ...


class AudioGuardPort(Protocol):
    def run_demo_audit(
        self,
        scenario: str,
        redaction_mode: str = "beep_1khz",
        tenant_id: str = "bank-bumn-fsi",
    ) -> AudioAuditResult: ...

    def audit_uploaded_audio(
        self,
        wav_bytes: bytes | None = None,
        transcript: str | None = None,
        words: list[dict[str, Any]] | None = None,
        scenario: str | None = None,
        redaction_mode: str = "beep_1khz",
        tenant_id: str = "bank-bumn-fsi",
    ) -> AudioAuditResult: ...


class McpFirewallPort(Protocol):
    def get_state(self) -> dict[str, Any]: ...
    def evaluate_call(
        self,
        session_id: str,
        tool_name: str,
        args: dict[str, Any],
        approval_ticket_id: str | None = None,
    ) -> McpCallResult: ...
    def decide_approval(
        self,
        ticket_id: str,
        approve: bool,
        reviewer: str = "soc-analyst",
    ) -> dict[str, Any]: ...
    def reset(self) -> dict[str, Any]: ...
