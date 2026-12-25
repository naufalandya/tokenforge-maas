"""Domain enumerations for TokenForge MaaS."""

from __future__ import annotations

from enum import StrEnum


class TenantTier(StrEnum):
    REGULATED_FSI = "regulated-fsi"
    GOV_SOVEREIGN = "gov-sovereign"
    GROWTH_BUILDER = "growth-builder"
    INTERNAL_OPS_AGENT = "internal-ops-agent"


class EnforcementProfile(StrEnum):
    MONITOR_ONLY = "monitor_only"
    SAMPLED_MODERATION = "sampled_moderation"
    STRICT_INLINE = "strict_inline"


class PrivacyPolicy(StrEnum):
    STRICT_REGULATED = "strict-regulated"
    ENTERPRISE_STANDARD = "enterprise-standard"
    ANALYTICS_ANON = "analytics-anon"
    DISABLED = "disabled"


class BackendType(StrEnum):
    OLLAMA = "ollama"
    VLLM = "vllm"
    MOCK = "mock"
    WHISPER = "whisper"


class ModelStatus(StrEnum):
    STAGED = "STAGED"
    CERTIFIED = "CERTIFIED"
    QUARANTINED = "QUARANTINED"


class AdmissionVerdict(StrEnum):
    GO = "GO"
    WARN = "WARN"
    NO_GO = "NO_GO"


class GateStatus(StrEnum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


class CacheStatus(StrEnum):
    HIT = "HIT"
    MISS = "MISS"
    BYPASS = "BYPASS"
    BLOCKED_POISON = "BLOCKED_POISON"


class GuardrailAction(StrEnum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    MONITOR = "MONITOR"
