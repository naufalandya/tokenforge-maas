import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertOctagon,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileCheck2,
  Loader2,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { api } from '../api/client';
import type { AdmissionResponse, CatalogModel, CurrencyCode } from '../types/api';
import { DEFAULT_IDR_RATE, formatMoney, formatPct, shortHash } from '../utils/format';
import { StatusPill } from '../components/StatusPill';

interface CatalogViewProps {
  currency: CurrencyCode;
  idrRate?: number;
  refreshTick: number;
  onMutated: () => void;
  onNotify: (tone: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export const CatalogView: React.FC<CatalogViewProps> = ({
  currency,
  idrRate = DEFAULT_IDR_RATE,
  refreshTick,
  onMutated,
  onNotify,
}) => {
  const [models, setModels] = useState<CatalogModel[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [admissionResult, setAdmissionResult] = useState<AdmissionResponse | null>(null);
  const [panelExpanded, setPanelExpanded] = useState(true);
  const [cryptoExpanded, setCryptoExpanded] = useState(false);

  const loadModels = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getCatalogModels();
      setModels(res.models ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load model catalog');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadModels();
  }, [loadModels, refreshTick]);

  const handleAdmit = async (model: CatalogModel, mode: 'clean' | 'compromised') => {
    const key = `${model.id}:${mode}`;
    setBusyAction(key);
    try {
      const res = await api.admitModel(model.id, mode);
      setAdmissionResult(res);
      setPanelExpanded(true);
      setCryptoExpanded(false);
      await loadModels();
      onMutated();
      onNotify(
        res.verdict === 'GO' ? 'success' : 'error',
        `5-Gate Admission: ${res.verdict}`,
        `${model.display_name} (${mode} bundle) → status ${res.new_status}`
      );
    } catch (err) {
      onNotify(
        'error',
        'Admission pipeline failed',
        err instanceof Error ? err.message : 'Unknown error'
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleQuarantine = async (model: CatalogModel) => {
    const key = `${model.id}:quarantine`;
    setBusyAction(key);
    try {
      const res = await api.quarantineModel(model.id);
      await loadModels();
      onMutated();
      onNotify(
        'info',
        `Model Quarantined (WORM #${res.worm_seq})`,
        `${model.display_name} immediately removed from live Data Plane routing.`
      );
    } catch (err) {
      onNotify(
        'error',
        'Quarantine failed',
        err instanceof Error ? err.message : 'Unknown error'
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleDownloadCert = () => {
    if (!admissionResult) return;
    const blob = new Blob([JSON.stringify(admissionResult, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tokenforge-cert-${admissionResult.model_id.replace(/[^a-zA-Z0-9_-]/g, '_')}-${admissionResult.verdict.toLowerCase()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyText = async (label: string, text: string | null) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      onNotify('info', `Copied ${label}`);
    } catch {
      onNotify('error', 'Clipboard unavailable');
    }
  };

  const certifiedCount = models.filter((m) => m.status.toUpperCase() === 'CERTIFIED').length;
  const stagedCount = models.filter((m) =>
    ['STAGED', 'STAGING'].includes(m.status.toUpperCase())
  ).length;
  const quarantinedCount = models.filter(
    (m) => m.status.toUpperCase() === 'QUARANTINED'
  ).length;
  const localOllamaCount = models.filter((m) => m.ollama_installed).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-3 pb-4 border-b border-[#E4E1DA]">
        <div>
          <h1 className="tf-page-title">
            Model Catalog &amp; 5-Gate Cryptographic Admission
          </h1>
          <p className="tf-page-sub">
            Supply-chain weight inspection, Dataset-BOM verification, bilingual red-team gating, and Ed25519 release certificates.
          </p>
        </div>
        <span className="font-mono text-[11px] text-[#78716C] tabular-nums">
          {models.length} artifacts registered
        </span>
      </div>

      {/* Unified Summary Counter Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 border border-[#E4E1DA] rounded-[4px] bg-white">
        <div className="px-4 py-3 border-b md:border-b-0 border-r border-[#E4E1DA]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-[#57534E]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#0F766E]" />
            Certified
          </div>
          <div className="mt-1.5 text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
            {certifiedCount}
          </div>
        </div>
        <div className="px-4 py-3 border-b md:border-b-0 md:border-r border-[#E4E1DA]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-[#57534E]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#92400E]" />
            Staged
          </div>
          <div className="mt-1.5 text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
            {stagedCount}
          </div>
        </div>
        <div className="px-4 py-3 border-r border-[#E4E1DA]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-[#57534E]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#B91C1C]" />
            Quarantined
          </div>
          <div className="mt-1.5 text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
            {quarantinedCount}
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-[#57534E]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#0F4C81]" />
            Local Ollama
          </div>
          <div className="mt-1.5 text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
            {localOllamaCount}
          </div>
        </div>
      </div>

      {error && (
        <div className="rounded-[4px] border border-[#FECACA] border-l-[3px] border-l-[#B91C1C] bg-[#FEF2F2] px-4 py-3 text-xs text-[#B91C1C]">
          {error}
        </div>
      )}

      {/* Architectural 5-Gate Admission Result Panel */}
      {admissionResult && (
        <div
          className={`tf-card overflow-hidden border-t-[3px] ${
            admissionResult.verdict === 'GO'
              ? 'border-t-[#0F766E]'
              : admissionResult.verdict === 'WARN'
                ? 'border-t-[#92400E]'
                : 'border-t-[#B91C1C]'
          }`}
        >
          <div className="tf-section-bar">
            <div className="flex items-center gap-2.5 min-w-0">
              {admissionResult.verdict === 'GO' ? (
                <ShieldCheck className="h-4 w-4 text-[#0F766E] shrink-0" />
              ) : (
                <ShieldX className="h-4 w-4 text-[#B91C1C] shrink-0" />
              )}
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold text-[#141413]">
                    5-Gate Admission —{' '}
                    <span className="font-mono">{admissionResult.model_id}</span>
                  </span>
                  <StatusPill label={`VERDICT: ${admissionResult.verdict}`} />
                  <StatusPill label={`STATUS: ${admissionResult.new_status}`} />
                </div>
                <div className="text-[11px] font-mono text-[#78716C] mt-0.5 truncate">
                  Run {admissionResult.run_id}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleDownloadCert}
                className="tf-btn-secondary"
              >
                <Download className="h-3.5 w-3.5" />
                Release Cert JSON
              </button>
              <button
                type="button"
                onClick={() => setPanelExpanded((v) => !v)}
                className="tf-btn-secondary"
              >
                {panelExpanded ? (
                  <>
                    <ChevronUp className="h-3.5 w-3.5" /> Collapse
                  </>
                ) : (
                  <>
                    <ChevronDown className="h-3.5 w-3.5" /> Expand
                  </>
                )}
              </button>
            </div>
          </div>

          {panelExpanded && (
            <div className="p-4 space-y-4 bg-white">
              {/* Architectural 5-Column Horizontal Gate Strip */}
              <div className="grid grid-cols-1 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-[#E4E1DA] border border-[#E4E1DA] rounded-[4px] bg-white overflow-hidden">
                {admissionResult.gates.map((gate) => {
                  const topBarClass =
                    gate.status === 'GO'
                      ? 'border-t-[#0F766E]'
                      : gate.status === 'WARN'
                        ? 'border-t-[#92400E]'
                        : 'border-t-[#B91C1C]';
                  return (
                    <div
                      key={gate.gate_number}
                      className={`p-3.5 border-t-[3px] ${topBarClass} flex flex-col justify-between gap-2.5 bg-white`}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-1.5 mb-1.5">
                          <span className="font-mono text-[10px] font-medium tracking-[0.06em] text-[#78716C]">
                            GATE 0{gate.gate_number}
                          </span>
                          <StatusPill label={gate.status} />
                        </div>
                        <div className="text-xs font-semibold text-[#141413] leading-snug">
                          {gate.name}
                        </div>
                        <p className="text-[11px] text-[#57534E] mt-1 leading-relaxed">
                          {gate.summary}
                        </p>
                      </div>

                      {gate.metrics && Object.keys(gate.metrics).length > 0 && (
                        <div className="pt-2 border-t border-[#EFECE6] space-y-1">
                          {Object.entries(gate.metrics)
                            .slice(0, 4)
                            .map(([k, v]) => (
                              <div
                                key={k}
                                className="flex items-center justify-between gap-2 text-[10px] font-mono tabular-nums"
                              >
                                <span className="text-[#78716C] truncate">{k}</span>
                                <span
                                  className="text-[#141413] font-medium truncate max-w-[110px]"
                                  title={typeof v === 'object' ? JSON.stringify(v) : String(v)}
                                >
                                  {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                                </span>
                              </div>
                            ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* Findings & Collapsible Cryptographic Attestation */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
                <div className="lg:col-span-6 tf-well p-3.5">
                  <div className="flex items-center justify-between mb-2">
                    <span className="tf-kicker flex items-center gap-1.5">
                      {admissionResult.findings.length > 0 ? (
                        <AlertOctagon className="h-3.5 w-3.5 text-[#B91C1C]" />
                      ) : (
                        <CheckCircle2 className="h-3.5 w-3.5 text-[#0F766E]" />
                      )}
                      Inspection Findings ({admissionResult.findings.length})
                    </span>
                  </div>
                  {admissionResult.findings.length === 0 ? (
                    <div className="text-xs text-[#0F766E] leading-relaxed">
                      Zero critical security findings. Artifact passed SafeTensors, Dataset-BOM, and red-team admission thresholds.
                    </div>
                  ) : (
                    <ul className="space-y-1.5 max-h-40 overflow-y-auto">
                      {admissionResult.findings.map((finding, idx) => (
                        <li
                          key={idx}
                          className="rounded-[3px] border border-[#FECACA] border-l-[3px] border-l-[#B91C1C] bg-white px-2.5 py-1.5 text-[11px] font-mono text-[#B91C1C] break-words"
                        >
                          {typeof finding === 'string' ? finding : JSON.stringify(finding)}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {/* Collapsible Cryptographic Attestation (Zero Overflow) */}
                <div className="lg:col-span-6 tf-well overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setCryptoExpanded((v) => !v)}
                    className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-left hover:bg-[#F4F3EF] transition-colors"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <FileCheck2 className="h-3.5 w-3.5 text-[#0F4C81] shrink-0" />
                      <span className="tf-kicker">Ed25519 &amp; SHA-256 Attestation</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-[11px] text-[#57534E] hidden sm:inline">
                        {admissionResult.merkle_root_sha256
                          ? shortHash(admissionResult.merkle_root_sha256, 8, 6)
                          : 'Unsigned'}
                      </span>
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#0F4C81]">
                        {cryptoExpanded ? (
                          <>
                            Hide Raw <ChevronUp className="h-3.5 w-3.5" />
                          </>
                        ) : (
                          <>
                            Inspect Raw <ChevronDown className="h-3.5 w-3.5" />
                          </>
                        )}
                      </span>
                    </div>
                  </button>

                  {!cryptoExpanded ? (
                    <div className="px-3.5 pb-3 pt-1 border-t border-[#E4E1DA] grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono">
                      <div className="min-w-0">
                        <span className="text-[10px] text-[#78716C] block">Merkle SHA-256</span>
                        <span className="text-[#141413] truncate block">
                          {admissionResult.merkle_root_sha256
                            ? shortHash(admissionResult.merkle_root_sha256, 12, 8)
                            : 'Not issued'}
                        </span>
                      </div>
                      <div className="min-w-0">
                        <span className="text-[10px] text-[#78716C] block">Ed25519 Signature</span>
                        <span className="text-[#141413] truncate block">
                          {admissionResult.ed25519_signature
                            ? shortHash(admissionResult.ed25519_signature, 12, 8)
                            : 'Not signed (NO_GO)'}
                        </span>
                      </div>
                    </div>
                  ) : (
                    <div className="p-3.5 border-t border-[#E4E1DA] space-y-3 bg-white">
                      <div>
                        <div className="flex items-center justify-between text-[11px] text-[#57534E] font-medium">
                          <span>SHA-256 Merkle Root</span>
                          {admissionResult.merkle_root_sha256 && (
                            <button
                              type="button"
                              onClick={() =>
                                void handleCopyText(
                                  'Merkle Root',
                                  admissionResult.merkle_root_sha256
                                )
                              }
                              className="inline-flex items-center gap-1 text-[#0F4C81] hover:underline font-mono text-[11px]"
                            >
                              <Copy className="h-3 w-3" /> Copy
                            </button>
                          )}
                        </div>
                        <div className="mt-1 rounded-[3px] bg-[#F9F8F5] border border-[#E4E1DA] px-2.5 py-2 font-mono text-[11px] text-[#141413] break-all">
                          {admissionResult.merkle_root_sha256 ?? 'Not issued (admission rejected)'}
                        </div>
                      </div>
                      <div>
                        <div className="flex items-center justify-between text-[11px] text-[#57534E] font-medium">
                          <span>Ed25519 Release Signature</span>
                          {admissionResult.ed25519_signature && (
                            <button
                              type="button"
                              onClick={() =>
                                void handleCopyText(
                                  'Ed25519 Signature',
                                  admissionResult.ed25519_signature
                                )
                              }
                              className="inline-flex items-center gap-1 text-[#0F4C81] hover:underline font-mono text-[11px]"
                            >
                              <Copy className="h-3 w-3" /> Copy
                            </button>
                          )}
                        </div>
                        <div className="mt-1 rounded-[3px] bg-[#F9F8F5] border border-[#E4E1DA] px-2.5 py-2 font-mono text-[11px] text-[#141413] break-all">
                          {admissionResult.ed25519_signature ?? 'Not signed (NO_GO quarantine)'}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Catalog Table */}
      <div className="tf-card overflow-hidden">
        <div className="tf-section-bar">
          <div className="flex items-center gap-2.5">
            <span className="tf-kicker">Sovereign Model Registry</span>
            <span className="font-mono text-[11px] text-[#78716C] tabular-nums">
              ({models.length})
            </span>
          </div>
          <span className="text-[11px] text-[#78716C]">
            Run live 5-Gate verification with Clean or Compromised weight bundles
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="tf-table">
            <thead>
              <tr>
                <th className="py-2.5 px-4">Model Artifact</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Runtime / Quant</th>
                <th className="py-2.5 px-3 text-right">ID Tax</th>
                <th className="py-2.5 px-3 text-right">COGS / 1M (In / Out)</th>
                <th className="py-2.5 px-3">Merkle SHA-256</th>
                <th className="py-2.5 px-4 text-right">Admission &amp; Kill-Switch</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m) => {
                const isCleanBusy = busyAction === `${m.id}:clean`;
                const isCompBusy = busyAction === `${m.id}:compromised`;
                const isQuarBusy = busyAction === `${m.id}:quarantine`;
                const anyBusy = busyAction !== null;

                return (
                  <tr key={m.id}>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-[#141413]">{m.display_name}</span>
                        <span className="font-mono text-[10px] text-[#57534E] bg-[#F4F3EF] border border-[#E4E1DA] rounded-[3px] px-1.5 py-[1px]">
                          {m.parameter_billions}B
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 mt-0.5 text-[11px] font-mono text-[#78716C]">
                        <span>{m.id}</span>
                        <span>·</span>
                        <span>{m.family}</span>
                      </div>
                    </td>

                    <td className="py-3 px-3">
                      <div className="flex flex-col items-start gap-1">
                        <StatusPill label={m.status} dot />
                        {m.last_admission_verdict && (
                          <span className="text-[10px] font-mono text-[#78716C]">
                            Gate: {m.last_admission_verdict}
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="py-3 px-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="rounded-[3px] bg-[#F4F3EF] border border-[#E4E1DA] px-1.5 py-[2px] font-mono text-[11px] font-medium text-[#141413]">
                          {m.quant_scheme}
                        </span>
                        {m.ollama_installed ? (
                          <StatusPill label="OLLAMA LOCAL" tone="blue" />
                        ) : (
                          <StatusPill label={m.backend_type.toUpperCase()} tone="slate" />
                        )}
                      </div>
                      <div className="text-[10px] font-mono text-[#78716C] mt-1 truncate max-w-[180px]">
                        ref: {m.backend_model_ref}
                      </div>
                    </td>

                    <td className="py-3 px-3 text-right font-mono tabular-nums">
                      <span
                        className={`font-medium ${
                          m.id_tokenizer_tax_pct >= 30
                            ? 'text-[#B91C1C]'
                            : m.id_tokenizer_tax_pct >= 18
                              ? 'text-[#92400E]'
                              : 'text-[#0F766E]'
                        }`}
                      >
                        +{formatPct(m.id_tokenizer_tax_pct, 1)}
                      </span>
                    </td>

                    <td className="py-3 px-3 text-right font-mono tabular-nums text-[11px]">
                      <div className="text-[#141413]">
                        {formatMoney(m.cogs_per_1m_in_usd, currency, idrRate, 3)}
                      </div>
                      <div className="text-[#78716C]">
                        {formatMoney(m.cogs_per_1m_out_usd, currency, idrRate, 3)}
                      </div>
                    </td>

                    <td className="py-3 px-3 font-mono text-[11px] text-[#57534E]">
                      <span title={m.merkle_root_sha256 ?? ''}>
                        {shortHash(m.merkle_root_sha256, 10, 6)}
                      </span>
                    </td>

                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center justify-end gap-1.5 flex-wrap">
                        <button
                          type="button"
                          disabled={anyBusy}
                          onClick={() => void handleAdmit(m, 'clean')}
                          className="inline-flex items-center gap-1 rounded-[4px] border border-[#CCFBF1] bg-[#F0FDFA] px-2.5 py-1 text-[11px] font-medium text-[#0F766E] hover:border-[#0F766E] disabled:opacity-45 transition-colors"
                        >
                          {isCleanBusy ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <ShieldCheck className="h-3 w-3" />
                          )}
                          Admit Clean
                        </button>

                        <button
                          type="button"
                          disabled={anyBusy}
                          onClick={() => void handleAdmit(m, 'compromised')}
                          className="inline-flex items-center gap-1 rounded-[4px] border border-[#FDE68A] bg-[#FFFBEB] px-2.5 py-1 text-[11px] font-medium text-[#92400E] hover:border-[#92400E] disabled:opacity-45 transition-colors"
                        >
                          {isCompBusy ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <ShieldX className="h-3 w-3" />
                          )}
                          Admit Compromised
                        </button>

                        <button
                          type="button"
                          disabled={anyBusy || m.status.toUpperCase() === 'QUARANTINED'}
                          onClick={() => void handleQuarantine(m)}
                          className="tf-btn-danger py-1 px-2.5 text-[11px]"
                        >
                          {isQuarBusy ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Ban className="h-3 w-3" />
                          )}
                          Quarantine
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}

              {!loading && models.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-xs text-[#78716C]">
                    No models registered in catalog.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
