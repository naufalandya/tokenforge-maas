# Security Policy

## Scope

TokenForge is an open-source reference Sovereign MaaS & TaaS control plane covering model weight supply-chain admission, tiered runtime guardrails, reversible Indonesian PII tokenization, multi-tenant semantic/KV cache isolation, Audio/STT waveform redaction, MCP agent taint firewalls, and tamper-evident WORM audit logging.

## Deployment Hardening Requirements

- Never expose the Control Plane (`/api/v1/*`) directly to the public internet without strong identity-provider authentication (OIDC/mTLS) and RBAC.
- Replace development seed keys (`tf_*_demo_key_2026`), SQLite local storage, and ephemeral local Ed25519/AES keys with KMS/Vault-backed keys and PostgreSQL 16 + S3 Object Lock before production use.
- Enforce `fail-closed` behavior (`strict_inline`) for regulated FSI, healthcare, and public-sector tenants.
- Keep `VLLM_ALLOW_REMOTE_CODE=0` on serving pods unless isolated with `deploy/k8s/vllm-secured-deployment.yaml` seccomp and zero-egress `NetworkPolicy`.

## Reporting a Vulnerability

Please report security issues privately via email to `andyadfaiz@gmail.com` with reproduction steps and affected component (`gateway/`, `backend/`, `web/`, or `deploy/`). Do not open public GitHub issues for undisclosed vulnerabilities.
