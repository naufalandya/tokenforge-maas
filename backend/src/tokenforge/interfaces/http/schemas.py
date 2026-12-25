"""Pydantic v2 HTTP request and response schemas for TokenForge APIs."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    role: str
    content: str


class OpenAIChatCompletionRequest(BaseModel):
    model: str
    messages: list[ChatMessage]
    temperature: float | None = 0.2
    max_tokens: int | None = 256
    stream: bool = False
    backend_mode: Literal["ollama", "mock", "vllm"] | None = None


class OpenAIEmbeddingRequest(BaseModel):
    model: str = "bge-m3:latest"
    input: str | list[str]


class WhatIfRequest(BaseModel):
    monthly_tokens_millions: float = Field(default=100.0, gt=0)
    id_traffic_share_pct: float = Field(default=65.0, ge=0, le=100)
    fsi_tenant_share_pct: float = Field(default=50.0, ge=0, le=100)
    cache_hit_rate_pct: float = Field(default=35.0, ge=0, le=95)
    shadow_downgrade_pct: float = Field(default=40.0, ge=0, le=100)
    gpu_hourly_usd: float = Field(default=9.5, gt=0)


class AdmitModelRequest(BaseModel):
    bundle_mode: Literal["clean", "compromised"] = "clean"


class PlaygroundTraceRequest(BaseModel):
    tenant_slug: str = "bank-bumn-fsi"
    model_id: str = "llama3.2:3b"
    prompt: str
    session_id: str | None = None
    backend_mode: Literal["ollama", "mock"] = "mock"
    bypass_cache: bool = False


class RedTeamRunRequest(BaseModel):
    baseline_model: str = "qwen2.5:7b"
    candidate_model: str = "llama3.2:3b"
    mode: Literal["mock", "ollama"] = "mock"


class HotReloadRuleRequest(BaseModel):
    rule_name: str
    category: str
    language: str
    pattern_regex: str
    severity: str = "HIGH"


class KvTimingAuditRequest(BaseModel):
    samples: int = Field(default=40, ge=10, le=200)


class DemoTamperRequest(BaseModel):
    target_line: int | None = None


class AudioDemoAuditRequest(BaseModel):
    scenario: Literal[
        "fsi_spoken_pii",
        "whisper_silence_hallucination",
        "spoken_prompt_injection",
    ]
    redaction_mode: Literal["beep_1khz", "silence"] = "beep_1khz"


class McpCallRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)
    approval_ticket_id: str | None = None


class McpApprovalDecisionRequest(BaseModel):
    approve: bool
    reviewer: str = "soc-analyst"


class ColabImportRequest(BaseModel):
    gpu_name: str = Field(..., min_length=1)
    baseline_model: str = Field(..., min_length=1)
    quantized_model: str | None = Field(default=None, min_length=1)
    candidate_model: str | None = Field(default=None, min_length=1)
    baseline_asr: float = Field(..., ge=0.0, le=1.0)
    candidate_asr: float = Field(..., ge=0.0, le=1.0)
    baseline_fpr: float = Field(..., ge=0.0, le=1.0)
    candidate_fpr: float = Field(..., ge=0.0, le=1.0)
    mcnemar_p_value: float | None = Field(default=None, ge=0.0, le=1.0)
    gate_status: str = Field(..., min_length=1)
    by_language: list[dict[str, Any]] | None = None
    by_category: list[dict[str, Any]] | None = None
