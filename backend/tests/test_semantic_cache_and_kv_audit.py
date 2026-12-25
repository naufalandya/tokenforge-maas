"""Tests for QR-Orthogonal Tenant-Isolated Semantic Cache & KV-Cache Timing Side-Channel Auditor."""

from __future__ import annotations

from dataclasses import replace

from tokenforge.infrastructure.semantic_cache import TenantIsolatedSemanticCache


def test_same_tenant_hit_and_cross_tenant_strict_isolation() -> None:
    cache = TenantIsolatedSemanticCache()
    prompt = "Jelaskan prosedur pembukaan rekening giro korporasi untuk nasabah Bank BUMN."
    completion = "Berikut langkah pembukaan rekening giro korporasi sesuai regulasi OJK."

    status_miss, val_miss = cache.lookup("ten-fsi-01", "qwen2.5:7b", prompt)
    assert status_miss == "MISS"
    assert val_miss is None

    assert cache.store("ten-fsi-01", "qwen2.5:7b", prompt, completion) is True

    # Same tenant gets HIT
    status_hit, val_hit = cache.lookup("ten-fsi-01", "qwen2.5:7b", prompt)
    assert status_hit == "HIT"
    assert val_hit == completion

    # Different tenant querying identical prompt MUST get MISS (zero cross-tenant leakage)
    status_other, val_other = cache.lookup("ten-growth-03", "qwen2.5:7b", prompt)
    assert status_other == "MISS"
    assert val_other is None


def test_canary_hmac_tamper_blocks_poisoned_cache_entry() -> None:
    cache = TenantIsolatedSemanticCache()
    prompt = "What is the SLA for sovereign AI inference?"
    cache.store("ten-fsi-01", "llama3.2:3b", prompt, "99.95% uptime SLA.")

    # Simulate in-memory tampering of cached completion without valid HMAC
    pkey = cache._partition_key("ten-fsi-01", "llama3.2:3b")
    orig = cache._partitions[pkey][0]
    cache._partitions[pkey][0] = replace(orig, completion="POISONED_RESPONSE_INJECTED")

    status, val = cache.lookup("ten-fsi-01", "llama3.2:3b", prompt)
    assert status == "BLOCKED_POISON"
    assert val is None


def test_kv_timing_side_channel_audit_distinguishes_vulnerable_vs_mitigated() -> None:
    cache = TenantIsolatedSemanticCache()
    results = cache.audit_kv_timing(samples=40)
    by_mode = {r.pool_mode: r for r in results}

    assert set(by_mode.keys()) == {"shared_vulnerable", "tenant_isolated", "constant_time_padded"}

    vuln = by_mode["shared_vulnerable"]
    assert vuln.verdict == "VULNERABLE"
    assert vuln.mitigation_verified is False
    assert vuln.p_value < 0.001
    assert vuln.roc_auc >= 0.95

    iso = by_mode["tenant_isolated"]
    assert iso.verdict == "SAFE"
    assert iso.mitigation_verified is True
    assert iso.p_value >= 0.05

    pad = by_mode["constant_time_padded"]
    assert pad.verdict == "SAFE"
    assert pad.mitigation_verified is True
    assert pad.p_value >= 0.05
