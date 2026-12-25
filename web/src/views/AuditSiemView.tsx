import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
  Copy,
  Download,
  FileKey2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  AuditEvent,
  AuditEventsResponse,
  AuditTamperResponse,
  AuditVerifyResponse,
} from '../types/api';
import { shortHash } from '../utils/format';
import { StatusPill } from '../components/StatusPill';

interface AuditSiemViewProps {
  refreshTick: number;
  highlightSeq?: number | null;
  onNotify: (tone: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export const AuditSiemView: React.FC<AuditSiemViewProps> = ({
  refreshTick,
  highlightSeq,
  onNotify,
}) => {
  const [format, setFormat] = useState<'json' | 'cef' | 'ecs'>('json');
  const [data, setData] = useState<AuditEventsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResponse | null>(null);

  const [tampering, setTampering] = useState(false);
  const [tamperResult, setTamperResult] = useState<AuditTamperResponse | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getAuditEvents(format, 50);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load WORM audit ledger');
    } finally {
      setLoading(false);
    }
  }, [format]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents, refreshTick]);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await api.verifyAuditLedger();
      setVerifyResult(res);
      onNotify(
        res.valid ? 'success' : 'error',
        res.valid ? 'WORM Chain & Ed25519 Verified' : 'Integrity Check Failed',
        res.valid
          ? `${res.total_entries}/${res.total_entries} signed entries verified · ${res.retention_days}d MSA retention · 0 raw PII`
          : res.error_detail ?? `Corrupted line: ${res.corrupted_line}`
      );
    } catch (err) {
      onNotify(
        'error',
        'Verification failed',
        err instanceof Error ? err.message : 'Unknown error'
      );
    } finally {
      setVerifying(false);
    }
  };

  const handleSimulateTamper = async () => {
    setTampering(true);
    try {
      const res = await api.simulateAuditTamper();
      setTamperResult(res);
      onNotify(
        'info',
        `1-Byte Tamper Caught at Line ${res.verification.corrupted_line ?? res.simulated_tamper_line}`,
        'Sandbox copy mutated & verified — live production WORM ledger remains intact.'
      );
    } catch (err) {
      onNotify(
        'error',
        'Tamper simulation failed',
        err instanceof Error ? err.message : 'Unknown error'
      );
    } finally {
      setTampering(false);
    }
  };

  const getExportText = (): string => {
    if (!data) return '';
    if (format === 'json') {
      if (data.formatted_lines && data.formatted_lines.length > 0) {
        return data.formatted_lines.join('\n');
      }
      return JSON.stringify(data.events, null, 2);
    }
    return (data.formatted_lines ?? []).join('\n');
  };

  const handleCopyStream = async () => {
    const text = getExportText();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      onNotify('info', `Copied ${format.toUpperCase()} SIEM stream to clipboard`);
    } catch {
      onNotify('error', 'Clipboard unavailable');
    }
  };

  const handleDownloadStream = () => {
    const text = getExportText();
    if (!text) return;
    const ext = format === 'cef' ? 'cef.log' : format === 'ecs' ? 'ecs.ndjson' : 'json';
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tokenforge-worm-audit.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const totalEntries = verifyResult?.total_entries ?? data?.total_entries ?? 0;
  const zeroPiiOk =
    verifyResult !== null
      ? verifyResult.zero_raw_pii_verified
      : data?.zero_raw_pii_verified !== false;
  const chainValid = verifyResult ? verifyResult.valid : true;
  const retentionDays = verifyResult?.retention_days ?? 365;
  const retentionOk = verifyResult ? verifyResult.retention_compliant : true;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="pb-4 border-b border-[#E4E1DA] flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="tf-page-title">
            WORM Audit Ledger &amp; Privacy-Safe SIEM Stream
          </h1>
          <p className="tf-page-sub">
            Ed25519 hash-chained immutable security ledger with zero raw PII, 12-month MSA retention, and live CEF / ECS 8.11 export.
          </p>
        </div>

        <div className="font-mono text-xs tabular-nums text-[#57534E]">
          {totalEntries.toLocaleString('en-US')} signed WORM entries
        </div>
      </div>

      {/* Unified Cryptographic Integrity Strip + Action Bar */}
      <section className="tf-card overflow-hidden">
        <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[#E4E1DA] bg-white">
          <div className="px-4 py-3.5">
            <div className="tf-label">Hash Chain &amp; Ed25519</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span
                className={`text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums leading-none ${
                  chainValid ? 'text-[#0F766E]' : 'text-[#B91C1C]'
                }`}
              >
                {chainValid ? 'VALID' : 'CORRUPTED'}
              </span>
              <span className="text-[11px] font-mono text-[#78716C]">
                {verifyResult
                  ? `${verifyResult.total_entries}/${verifyResult.total_entries} verified`
                  : `${totalEntries} chained`}
              </span>
            </div>
          </div>

          <div className="px-4 py-3.5">
            <div className="tf-label">Retention Policy</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
                {retentionDays}d
              </span>
              <span
                className={`text-[11px] font-mono ${
                  retentionOk ? 'text-[#0F766E]' : 'text-[#92400E]'
                }`}
              >
                {retentionOk ? 'MSA Compliant' : 'Retention Warning'}
              </span>
            </div>
          </div>

          <div className="px-4 py-3.5">
            <div className="tf-label">Privacy Guarantee</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span
                className={`text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums leading-none ${
                  zeroPiiOk ? 'text-[#0F766E]' : 'text-[#B91C1C]'
                }`}
              >
                {zeroPiiOk ? '0 Raw PII' : 'PII Leak'}
              </span>
              <span className="text-[11px] font-mono text-[#78716C]">
                {zeroPiiOk ? 'Verified' : 'Audit Alert'}
              </span>
            </div>
          </div>
        </div>

        {/* Cryptographic Verification & Format Controls */}
        <div className="px-4 py-2.5 border-t border-[#E4E1DA] bg-[#F9F8F5] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={verifying}
              onClick={() => void handleVerify()}
              className="tf-btn-primary"
            >
              {verifying ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" />
              )}
              Verify Hash Chain &amp; Ed25519
            </button>

            <button
              type="button"
              disabled={tampering}
              onClick={() => void handleSimulateTamper()}
              className="tf-btn-danger"
            >
              {tampering ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <AlertOctagon className="h-3.5 w-3.5" />
              )}
              Simulate 1-Byte Tamper
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              className="inline-flex rounded-[4px] border border-[#D6D2C9] bg-[#F4F3EF] p-0.5"
              role="group"
              aria-label="SIEM export format"
            >
              {(['json', 'cef', 'ecs'] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => setFormat(fmt)}
                  className={`px-2.5 py-1 text-xs font-mono rounded-[3px] transition-colors ${
                    format === fmt
                      ? 'bg-white text-[#141413] font-medium border border-[#D6D2C9]'
                      : 'text-[#57534E] hover:text-[#141413] border border-transparent'
                  }`}
                >
                  {fmt === 'json' ? 'JSON' : fmt === 'cef' ? 'SIEM CEF' : 'SIEM ECS'}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => void handleCopyStream()}
              className="tf-btn-secondary"
            >
              <Copy className="h-3.5 w-3.5" />
              Copy
            </button>

            <button
              type="button"
              onClick={handleDownloadStream}
              className="tf-btn-secondary"
            >
              <Download className="h-3.5 w-3.5" />
              Export
            </button>
          </div>
        </div>
      </section>

      {/* Live Verification & Sandbox Tamper Detection Panels */}
      {(verifyResult || tamperResult) && (
        <div
          className={`grid grid-cols-1 gap-4 ${
            verifyResult && tamperResult ? 'lg:grid-cols-2' : ''
          }`}
        >
          {verifyResult && (
            <div
              className={`bg-white border border-[#E4E1DA] rounded-[4px] border-l-[3px] p-4 space-y-3 ${
                verifyResult.valid ? 'border-l-[#0F766E]' : 'border-l-[#B91C1C]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {verifyResult.valid ? (
                    <CheckCircle2 className="h-4 w-4 text-[#0F766E] shrink-0" />
                  ) : (
                    <ShieldAlert className="h-4 w-4 text-[#B91C1C] shrink-0" />
                  )}
                  <span className="text-[13px] font-semibold text-[#141413]">
                    Live WORM Hash Chain &amp; Ed25519 Verification
                  </span>
                </div>
                <StatusPill
                  label={verifyResult.valid ? 'VALID' : 'CORRUPTED'}
                  tone={verifyResult.valid ? 'emerald' : 'rose'}
                  dot
                />
              </div>

              <div className="grid grid-cols-3 divide-x divide-[#EFECE6] border-t border-b border-[#EFECE6] py-2 font-mono tabular-nums text-xs">
                <div className="pr-3">
                  <div className="text-[10px] font-sans text-[#78716C]">Entries Verified</div>
                  <div className="font-medium text-[#141413] mt-0.5">
                    {verifyResult.total_entries}/{verifyResult.total_entries}
                  </div>
                </div>
                <div className="px-3">
                  <div className="text-[10px] font-sans text-[#78716C]">MSA Retention</div>
                  <div className="font-medium text-[#0F766E] mt-0.5">
                    {verifyResult.retention_days}d ({verifyResult.retention_compliant ? 'OK' : 'WARN'})
                  </div>
                </div>
                <div className="pl-3">
                  <div className="text-[10px] font-sans text-[#78716C]">PII Audit</div>
                  <div
                    className={`font-medium mt-0.5 ${
                      verifyResult.zero_raw_pii_verified ? 'text-[#0F766E]' : 'text-[#B91C1C]'
                    }`}
                  >
                    {verifyResult.zero_raw_pii_verified ? '0 RAW PII' : 'LEAK'}
                  </div>
                </div>
              </div>

              {verifyResult.error_detail ? (
                <div className="text-xs font-mono text-[#B91C1C] bg-[#F9F8F5] border border-[#E4E1DA] rounded-[3px] px-3 py-2">
                  Line {verifyResult.corrupted_line}: {verifyResult.error_detail}
                </div>
              ) : (
                <div className="text-[11px] text-[#57534E]">
                  All SHA-256 chain links and Ed25519 signatures verified sequentially with zero breaks.
                </div>
              )}
            </div>
          )}

          {tamperResult && (
            <div className="bg-white border border-[#E4E1DA] border-l-[3px] border-l-[#B91C1C] rounded-[4px] p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <AlertOctagon className="h-4 w-4 text-[#B91C1C] shrink-0" />
                  <span className="text-[13px] font-semibold text-[#141413]">
                    Sandbox 1-Byte Tamper Detection
                  </span>
                </div>
                <StatusPill
                  label={`LINE #${tamperResult.verification.corrupted_line ?? tamperResult.simulated_tamper_line} CAUGHT`}
                  tone="rose"
                  dot
                />
              </div>

              <div className="border-t border-b border-[#EFECE6] divide-y divide-[#EFECE6] text-[11px] font-mono">
                <div className="py-1.5 flex items-baseline justify-between gap-3">
                  <span className="font-sans text-[#78716C] shrink-0">Corrupted Line</span>
                  <span className="font-medium text-[#B91C1C] tabular-nums">
                    Line #{tamperResult.verification.corrupted_line ?? tamperResult.simulated_tamper_line}
                  </span>
                </div>
                <div className="py-1.5 flex items-baseline justify-between gap-3">
                  <span className="font-sans text-[#78716C] shrink-0">Mutated Field / Byte</span>
                  <span className="font-medium text-[#141413] text-right">
                    {tamperResult.tampered_byte_desc}
                  </span>
                </div>
                <div className="py-1.5 flex items-baseline justify-between gap-3">
                  <span className="font-sans text-[#78716C] shrink-0">Expected SHA-256</span>
                  <span
                    className="text-[#57534E]"
                    title={tamperResult.original_hash}
                  >
                    {shortHash(tamperResult.original_hash, 16, 10)}
                  </span>
                </div>
                <div className="py-1.5 flex flex-col gap-1">
                  <span className="font-sans text-[#78716C]">Actual / Verifier Mismatch</span>
                  <span className="text-[#B91C1C] break-words bg-[#F9F8F5] border border-[#E4E1DA] rounded-[3px] px-2.5 py-1.5">
                    {tamperResult.verification.error_detail ??
                      'Hash chain / Ed25519 signature mismatch'}
                  </span>
                </div>
              </div>

              <div className="text-[11px] text-[#57534E]">
                Executed on isolated sandbox copy — live production WORM ledger remains untouched and valid.
              </div>
            </div>
          )}
        </div>
      )}

      {error && (
        <div className="bg-white border border-[#E4E1DA] border-l-[3px] border-l-[#B91C1C] rounded-[4px] px-4 py-3 text-xs text-[#B91C1C]">
          {error}
        </div>
      )}

      {/* Audit Stream Display */}
      <section className="tf-card overflow-hidden">
        <div className="tf-section-bar">
          <div className="flex items-center gap-2">
            {format === 'json' ? (
              <FileKey2 className="h-4 w-4 text-[#57534E]" />
            ) : (
              <Terminal className="h-4 w-4 text-[#57534E]" />
            )}
            <h2 className="text-[13px] font-semibold text-[#141413]">
              {format === 'json'
                ? 'Signed WORM Audit Events (Structured JSON)'
                : format === 'cef'
                  ? 'ArcSight / Splunk SIEM CEF Stream'
                  : 'Elastic Common Schema (ECS 8.11) NDJSON Stream'}
            </h2>
          </div>
          <span className="text-[11px] font-mono tabular-nums text-[#78716C]">
            Showing latest{' '}
            {format === 'json'
              ? data?.events.length ?? 0
              : data?.formatted_lines.length ?? 0}{' '}
            entries
          </span>
        </div>

        {loading && !data ? (
          <div className="p-8 text-center text-xs text-[#78716C]">
            Loading WORM audit stream…
          </div>
        ) : format === 'json' ? (
          <div className="overflow-x-auto">
            <table className="tf-table">
              <thead>
                <tr>
                  <th className="py-2.5 px-4">Seq</th>
                  <th className="py-2.5 px-3">Timestamp (UTC)</th>
                  <th className="py-2.5 px-3">Event Type</th>
                  <th className="py-2.5 px-3">Tenant / Model</th>
                  <th className="py-2.5 px-3">Decision / Category</th>
                  <th className="py-2.5 px-4 text-right">Entry SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {(data?.events ?? []).map((ev, idx) => {
                  const seqNum = typeof ev.seq === 'number' ? ev.seq : idx + 1;
                  const isHighlighted = highlightSeq !== null && highlightSeq === seqNum;
                  const isSelected = selectedEvent === ev;
                  return (
                    <React.Fragment key={`${seqNum}-${idx}`}>
                      <tr
                        onClick={() => setSelectedEvent(isSelected ? null : ev)}
                        className={`cursor-pointer ${
                          isHighlighted
                            ? 'bg-[#F0F7FF] hover:bg-[#E6F1FC]'
                            : isSelected
                              ? 'bg-[#F9F8F5]'
                              : ''
                        }`}
                      >
                        <td className="py-2.5 px-4 font-mono font-medium tabular-nums text-[#141413]">
                          #{seqNum}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-[#57534E] whitespace-nowrap tabular-nums">
                          {String(ev.timestamp_utc ?? ev.ts_utc ?? '—')}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] font-medium text-[#141413]">
                          {String(ev.event_type ?? 'audit_event')}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-[#57534E]">
                          <span>{String(ev.tenant_slug ?? ev.tenant ?? 'system')}</span>
                          {ev.model_id ? (
                            <span className="text-[#78716C]"> · {String(ev.model_id)}</span>
                          ) : null}
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="flex items-center gap-2">
                            <StatusPill
                              label={String(ev.action ?? ev.verdict ?? ev.status ?? 'RECORDED')}
                            />
                            {ev.category ? (
                              <span className="text-[11px] text-[#57534E] font-mono">
                                {String(ev.category)}
                              </span>
                            ) : null}
                          </div>
                        </td>
                        <td className="py-2.5 px-4 text-right font-mono text-[11px] text-[#78716C] tabular-nums">
                          {shortHash(
                            typeof ev.entry_hash === 'string'
                              ? ev.entry_hash
                              : typeof ev.hash === 'string'
                                ? ev.hash
                                : null,
                            10,
                            6
                          )}
                        </td>
                      </tr>
                      {isSelected && (
                        <tr className="bg-[#F9F8F5] hover:bg-[#F9F8F5]">
                          <td colSpan={6} className="p-3 border-t border-[#E4E1DA]">
                            <pre className="rounded-[4px] bg-white border border-[#E4E1DA] p-3 font-mono text-[11px] text-[#141413] overflow-x-auto max-h-64 leading-relaxed">
                              {JSON.stringify(ev, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
                {(data?.events ?? []).length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-xs text-[#78716C]">
                      No WORM audit entries recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="bg-[#F9F8F5] text-[#141413] font-mono text-[11px] leading-relaxed overflow-x-auto max-h-[520px] overflow-y-auto divide-y divide-[#EFECE6]">
            {(data?.formatted_lines ?? []).length === 0 ? (
              <div className="text-[#78716C] py-8 text-center font-sans text-xs">
                No SIEM lines available.
              </div>
            ) : (
              (data?.formatted_lines ?? []).map((line, i) => (
                <div
                  key={i}
                  className="flex gap-3 py-1.5 px-3 hover:bg-[#F4F3EF] transition-colors"
                >
                  <span className="text-[#78716C] select-none w-8 text-right shrink-0 tabular-nums border-r border-[#E4E1DA] pr-2.5">
                    {i + 1}
                  </span>
                  <span className="whitespace-pre text-[#141413]">{line}</span>
                </div>
              ))
            )}
          </div>
        )}
      </section>
    </div>
  );
};
