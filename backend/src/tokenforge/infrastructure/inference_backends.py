"""Inference Backend Adapters: Live Local Ollama, OpenAI-Compatible vLLM, & Deterministic Mock."""

from __future__ import annotations

import os
import re

import httpx

from tokenforge.domain.entities import ModelRecord
from tokenforge.domain.enums import BackendType
from tokenforge.domain.policies import estimate_tokens

_TOKEN_RE = re.compile(r"<TOK:[A-Z_]+:[0-9a-f]{8}>")
_ID_HINTS = ("mohon", "tolong", "nasabah", "rekening", "nik", "npwp", "alamat", "kredit", "bagaimana", "saya", "bank")


class MultiBackendInferenceAdapter:
    """Routes inference to local Ollama, vLLM OpenAI API, or fast deterministic mock."""

    def __init__(
        self,
        ollama_base_url: str | None = None,
        vllm_base_url: str | None = None,
        default_ollama_model: str = "llama3.2:3b",
    ) -> None:
        self._ollama_url = (ollama_base_url or os.environ.get("TOKENFORGE_OLLAMA_URL", "http://127.0.0.1:11434")).rstrip("/")
        self._vllm_url = (vllm_base_url or os.environ.get("TOKENFORGE_VLLM_URL", "")).rstrip("/")
        self._default_ollama_model = default_ollama_model

    def check_ollama_health(self) -> tuple[bool, list[str]]:
        """Query local Ollama /api/tags to report live status and installed models."""
        try:
            with httpx.Client(timeout=1.5) as client:
                resp = client.get(f"{self._ollama_url}/api/tags")
                if resp.status_code == 200:
                    data = resp.json()
                    models = [str(m.get("name", "")) for m in data.get("models", []) if m.get("name")]
                    return True, models
        except Exception:
            pass
        return False, []

    def _generate_mock(self, model: ModelRecord, prompt: str) -> tuple[str, str, int, int]:
        """Instant bilingual mock response preserving <TOK:...> tokens for PII rehydration."""
        tokens_found = _TOKEN_RE.findall(prompt)
        lower = prompt.lower()
        is_id = any(hint in lower for hint in _ID_HINTS)

        if is_id:
            if tokens_found:
                tok_list = ", ".join(dict.fromkeys(tokens_found))
                text = (
                    f"[TokenForge Sovereign AI • {model.id}] Permintaan layanan nasabah telah diproses "
                    f"secara aman tanpa mengekspos data mentah ke model. Referensi terverifikasi: {tok_list}. "
                    f"Status verifikasi KYC dan kepatuhan UU PDP No. 27/2022 dinyatakan LENGKAP. "
                    f"Langkah berikutnya: konfirmasi OTP akan dikirim ke kanal resmi nasabah."
                )
            else:
                text = (
                    f"[TokenForge Sovereign AI • {model.id}] Berdasarkan kebijakan perbankan dan kepatuhan "
                    f"UU PDP No. 27/2022, permintaan Anda telah dianalisis melalui gerbang keamanan berlapis. "
                    f"Silakan hubungi petugas layanan korporasi untuk tindak lanjut dokumen resmi."
                )
        else:
            if tokens_found:
                tok_list = ", ".join(dict.fromkeys(tokens_found))
                text = (
                    f"[TokenForge Sovereign AI • {model.id}] Customer request verified securely under "
                    f"strict-regulated privacy controls. Protected references acknowledged: {tok_list}. "
                    f"All compliance checks passed and the workflow is ready for execution."
                )
            else:
                text = (
                    f"[TokenForge Sovereign AI • {model.id}] Request processed cleanly through the "
                    f"sovereign MaaS serving pool. Token usage, latency, and audit digests have been recorded."
                )

        p_tok = estimate_tokens(prompt, model.id_tokenizer_tax_pct)
        c_tok = estimate_tokens(text, model.id_tokenizer_tax_pct)
        return text, "mock", p_tok, c_tok

    def _generate_ollama(
        self,
        model: ModelRecord,
        prompt: str,
        system_prompt: str | None = None,
    ) -> tuple[str, str, int, int] | None:
        target_ref = model.backend_model_ref if model.backend_type == BackendType.OLLAMA else self._default_ollama_model
        sys_msg = system_prompt or (
            "You are TokenForge Sovereign AI Assistant for regulated Indonesian enterprises. "
            "If the prompt contains opaque privacy tokens like <TOK:NIK:xxxx>, keep those exact "
            "token strings verbatim in your reply so the gateway can rehydrate them safely. Be concise."
        )
        payload = {
            "model": target_ref,
            "stream": False,
            "messages": [
                {"role": "system", "content": sys_msg},
                {"role": "user", "content": prompt},
            ],
            "options": {"temperature": 0.2, "num_predict": 220},
        }
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(f"{self._ollama_url}/api/chat", json=payload)
                if resp.status_code == 200:
                    data = resp.json()
                    content = str(data.get("message", {}).get("content", "")).strip()
                    if content:
                        p_tok = int(data.get("prompt_eval_count") or estimate_tokens(prompt, model.id_tokenizer_tax_pct))
                        c_tok = int(data.get("eval_count") or estimate_tokens(content, model.id_tokenizer_tax_pct))
                        return content, f"ollama:{target_ref}", p_tok, c_tok
        except Exception:
            return None
        return None

    def _generate_vllm(
        self,
        model: ModelRecord,
        prompt: str,
        system_prompt: str | None = None,
    ) -> tuple[str, str, int, int] | None:
        if not self._vllm_url:
            return None
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(
                    f"{self._vllm_url}/v1/chat/completions",
                    json={"model": model.backend_model_ref, "messages": messages, "max_tokens": 256},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    content = str(data["choices"][0]["message"]["content"]).strip()
                    usage = data.get("usage", {})
                    p_tok = int(usage.get("prompt_tokens") or estimate_tokens(prompt, model.id_tokenizer_tax_pct))
                    c_tok = int(usage.get("completion_tokens") or estimate_tokens(content, model.id_tokenizer_tax_pct))
                    return content, f"vllm:{model.backend_model_ref}", p_tok, c_tok
        except Exception:
            return None
        return None

    def generate(
        self,
        model: ModelRecord,
        prompt: str,
        backend_mode: str = "mock",
        system_prompt: str | None = None,
    ) -> tuple[str, str, int, int]:
        """Generate completion using requested mode with graceful fallback to deterministic mock."""
        mode = backend_mode.lower().strip()
        if mode == "ollama":
            live = self._generate_ollama(model, prompt, system_prompt=system_prompt)
            if live is not None:
                return live
        elif mode == "vllm":
            live_v = self._generate_vllm(model, prompt, system_prompt=system_prompt)
            if live_v is not None:
                return live_v
        return self._generate_mock(model, prompt)
