import React, { useEffect, useState, useCallback } from 'react';
import {
  Activity,
  Copy,
  ShieldAlert,
  Sliders,
  TrendingUp,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  CurrencyCode,
  FinOpsSummaryResponse,
  TenantItem,
  WhatIfRequest,
  WhatIfResponse,
} from '../types/api';
import {
  DEFAULT_IDR_RATE,
  formatMoney,
  formatMs,
  formatPct,
  formatRateAsPct,
  formatTokens,
} from '../utils/format';
import { StatusPill } from '../components/StatusPill';

interface OverviewViewProps {
  currency: CurrencyCode;
  refreshTick: number;
  onNotify: (tone: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

const DEFAULT_WHAT_IF: WhatIfRequest = {
  monthly_tokens_millions: 500,
  id_traffic_share_pct: 65,
  fsi_tenant_share_pct: 40,
  cache_hit_rate_pct: 35,
  shadow_downgrade_pct: 25,
  gpu_hourly_usd: 3.2,
};

export const OverviewView: React.FC<OverviewViewProps> = ({
  currency,
  refreshTick,
  onNotify,
}) => {
  const [summary, setSummary] = useState<FinOpsSummaryResponse | null>(null);
  const [tenants, setTenants] = useState<TenantItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [whatIfParams, setWhatIfParams] = useState<WhatIfRequest>(DEFAULT_WHAT_IF);
  const [whatIfResult, setWhatIfResult] = useState<WhatIfResponse | null>(null);
  const [whatIfLoading, setWhatIfLoading] = useState(false);

  const idrRate = summary?.idr_rate ?? DEFAULT_IDR_RATE;

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [finopsRes, tenantsRes] = await Promise.all([
        api.getFinOpsSummary(),
        api.getTenants(),
      ]);
      setSummary(finopsRes);
      setTenants(tenantsRes.tenants ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load FinOps telemetry');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData, refreshTick]);

  // Debounced live What-If recalculation
  useEffect(() => {
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      setWhatIfLoading(true);
      try {
        const res = await api.postFinOpsWhatIf(whatIfParams);
        if (!cancelled) setWhatIfResult(res);
      } catch {
        // Non-blocking error; keep previous result visible
      } finally {
        if (!cancelled) setWhatIfLoading(false);
      }
    }, 140);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [whatIfParams]);

  const handleCopyKey = async (slug: string, key: string) => {
    try {
      await navigator.clipboard.writeText(key);
      onNotify('info', 'Copied Demo API Key', `${slug} key copied to clipboard`);
    } catch {
      onNotify('error', 'Clipboard unavailable');
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-3 pb-4 border-b border-[#E4E1DA]">
        <div>
          <h1 className="tf-page-title">
            Executive Overview &amp; Token Factory FinOps
          </h1>
          <p className="tf-page-sub">
            Real-time unit economics, multi-tenant margin attribution, and sovereign GPU capacity modeling.
          </p>
        </div>
        <div className="flex items-center gap-2.5 text-[11px] font-mono text-[#57534E] bg-[#F9F8F5] border border-[#E4E1DA] rounded-[4px] px-2.5 py-1">
          <span>FX 1 USD = Rp {idrRate.toLocaleString('en-US')}</span>
          <span className="text-[#CFCBC2]">|</span>
          <span className="text-[#78716C]">24h Rolling</span>
        </div>
      </div>

      {error && (
        <div className="rounded-[4px] border border-[#FECACA] border-l-[3px] border-l-[#B91C1C] bg-[#FEF2F2] px-4 py-3 text-xs text-[#B91C1C] flex items-center justify-between gap-3">
          <span>Unable to reach TokenForge backend: {error}</span>
          <button type="button" onClick={() => void loadData()} className="tf-btn-secondary">
            Retry
          </button>
        </div>
      )}

      {/* Unified 4-Column Hairline KPI Strip */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 border border-[#E4E1DA] rounded-[4px] bg-white">
        {/* KPI 1: Tokens Served */}
        <div className="p-4 border-b md:border-r xl:border-b-0 border-[#E4E1DA] flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="tf-label">Tokens Served (24h)</span>
            <Activity className="h-3.5 w-3.5 text-[#78716C]" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
              {loading && !summary ? '—' : formatTokens(summary?.total_tokens)}
            </span>
            <span className="text-[11px] font-mono text-[#78716C] tabular-nums">
              {summary?.total_requests?.toLocaleString('en-US') ?? 0} reqs
            </span>
          </div>
          <div className="mt-3 pt-2 border-t border-[#EFECE6] flex items-center justify-between text-[11px] text-[#78716C] font-mono tabular-nums">
            <span>In {formatTokens(summary?.prompt_tokens)}</span>
            <span>Out {formatTokens(summary?.completion_tokens)}</span>
          </div>
        </div>

        {/* KPI 2: Gross Margin */}
        <div className="p-4 border-b xl:border-b-0 xl:border-r border-[#E4E1DA] flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="tf-label">Gross Margin</span>
            <TrendingUp className="h-3.5 w-3.5 text-[#78716C]" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2.5">
            <span className="text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#0F766E] leading-none">
              {loading && !summary ? '—' : formatPct(summary?.gross_margin_pct, 1)}
            </span>
            <StatusPill
              label={(summary?.gross_margin_pct ?? 0) >= 50 ? 'HEALTHY' : 'WATCH'}
              tone={(summary?.gross_margin_pct ?? 0) >= 50 ? 'emerald' : 'amber'}
            />
          </div>
          <div className="mt-3 pt-2 border-t border-[#EFECE6] flex items-center justify-between text-[11px] text-[#78716C] font-mono tabular-nums">
            <span>Rev {formatMoney(summary?.total_revenue_usd, currency, idrRate)}</span>
            <span>COGS {formatMoney(summary?.total_cogs_usd, currency, idrRate)}</span>
          </div>
        </div>

        {/* KPI 3: Cache GPU Savings */}
        <div className="p-4 border-b md:border-b-0 md:border-r border-[#E4E1DA] flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="tf-label">Cache GPU Savings</span>
            <Zap className="h-3.5 w-3.5 text-[#78716C]" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
              {loading && !summary
                ? '—'
                : formatMoney(summary?.cache_savings_usd, currency, idrRate)}
            </span>
            <span className="text-[11px] font-mono font-medium text-[#0F766E] tabular-nums">
              {formatRateAsPct(summary?.cache_hit_rate)} hit
            </span>
          </div>
          <div className="mt-3 pt-2 border-t border-[#EFECE6] flex items-center justify-between text-[11px] text-[#78716C] font-mono tabular-nums">
            <span>Tenant-Isolated</span>
            <span>PII Scrubbed {summary?.pii_entities_redacted ?? 0}</span>
          </div>
        </div>

        {/* KPI 4: Guard Block Rate & Overhead */}
        <div className="p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="tf-label">Guard Block Rate &amp; Overhead</span>
            <ShieldAlert className="h-3.5 w-3.5 text-[#78716C]" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
              {loading && !summary ? '—' : formatRateAsPct(summary?.block_rate)}
            </span>
            <span className="text-[11px] font-mono text-[#57534E] tabular-nums">
              avg {formatMs(summary?.avg_guard_latency_ms)}
            </span>
          </div>
          <div className="mt-3 pt-2 border-t border-[#EFECE6] flex items-center justify-between text-[11px] text-[#78716C] font-mono tabular-nums">
            <span>p95 {formatMs(summary?.p95_total_latency_ms)}</span>
            <span className="text-[#0F766E] font-medium">Zero Raw PII</span>
          </div>
        </div>
      </div>

      {/* Split FinOps What-If Workbench */}
      <div className="tf-card overflow-hidden">
        <div className="tf-section-bar">
          <div className="flex items-center gap-2.5">
            <Sliders className="h-3.5 w-3.5 text-[#57534E]" />
            <span className="tf-kicker">FinOps What-If Workbench</span>
            <span className="text-[#CFCBC2] hidden sm:inline">/</span>
            <span className="text-xs font-medium text-[#141413] hidden sm:inline">
              Token Factory Unit Economics Simulator
            </span>
          </div>
          <div className="flex items-center gap-3">
            {whatIfLoading && (
              <span className="text-[11px] font-mono text-[#0F4C81]">Recalculating…</span>
            )}
            <button
              type="button"
              onClick={() => setWhatIfParams(DEFAULT_WHAT_IF)}
              className="text-[11px] font-medium text-[#57534E] hover:text-[#141413] underline underline-offset-2 transition-colors"
            >
              Reset Defaults
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[#E4E1DA]">
          {/* Left 7 Cols: Recessed Parameter Sliders */}
          <div className="lg:col-span-7 bg-[#F9F8F5] p-5 grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-5">
            <SliderControl
              label="Monthly Token Volume"
              valueDisplay={`${whatIfParams.monthly_tokens_millions.toLocaleString('en-US')}M`}
              min={50}
              max={5000}
              step={50}
              value={whatIfParams.monthly_tokens_millions}
              onChange={(v) =>
                setWhatIfParams((p) => ({ ...p, monthly_tokens_millions: v }))
              }
            />
            <SliderControl
              label="Bahasa Indonesia Share"
              valueDisplay={`${whatIfParams.id_traffic_share_pct}%`}
              min={0}
              max={100}
              step={5}
              value={whatIfParams.id_traffic_share_pct}
              onChange={(v) => setWhatIfParams((p) => ({ ...p, id_traffic_share_pct: v }))}
            />
            <SliderControl
              label="Regulated FSI Tenant Share"
              valueDisplay={`${whatIfParams.fsi_tenant_share_pct}%`}
              min={0}
              max={100}
              step={5}
              value={whatIfParams.fsi_tenant_share_pct}
              onChange={(v) => setWhatIfParams((p) => ({ ...p, fsi_tenant_share_pct: v }))}
            />
            <SliderControl
              label="Semantic Cache Hit Rate"
              valueDisplay={`${whatIfParams.cache_hit_rate_pct}%`}
              min={0}
              max={80}
              step={5}
              value={whatIfParams.cache_hit_rate_pct}
              onChange={(v) => setWhatIfParams((p) => ({ ...p, cache_hit_rate_pct: v }))}
            />
            <SliderControl
              label="Shadow Model Downgrade"
              valueDisplay={`${whatIfParams.shadow_downgrade_pct}%`}
              min={0}
              max={70}
              step={5}
              value={whatIfParams.shadow_downgrade_pct}
              onChange={(v) => setWhatIfParams((p) => ({ ...p, shadow_downgrade_pct: v }))}
            />
            <SliderControl
              label="GPU Hourly Rate (USD/hr)"
              valueDisplay={`$${whatIfParams.gpu_hourly_usd.toFixed(2)}/hr`}
              min={1.5}
              max={6.0}
              step={0.1}
              value={whatIfParams.gpu_hourly_usd}
              onChange={(v) => setWhatIfParams((p) => ({ ...p, gpu_hourly_usd: v }))}
            />
          </div>

          {/* Right 5 Cols: Crisp Tabular Projection Ledger */}
          <div className="lg:col-span-5 bg-white p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between pb-2.5 border-b border-[#E4E1DA]">
                <span className="tf-kicker">Projection Ledger</span>
                <span className="text-[11px] font-mono text-[#78716C]">Monthly Run-Rate</span>
              </div>

              <dl className="divide-y divide-[#EFECE6] text-xs">
                <div className="py-2.5 flex items-baseline justify-between gap-3">
                  <div>
                    <dt className="font-medium text-[#141413]">Required GPU Capacity</dt>
                    <dd className="text-[11px] font-mono text-[#78716C]">
                      ID Tax ×{whatIfResult ? whatIfResult.tokenizer_tax_multiplier.toFixed(2) : '—'} ·{' '}
                      {whatIfResult ? whatIfResult.effective_tokens_millions.toFixed(0) : '—'}M eff. tokens
                    </dd>
                  </div>
                  <dd className="font-mono tabular-nums text-[15px] font-semibold text-[#141413] shrink-0">
                    {whatIfResult ? `${whatIfResult.required_gpus} GPUs` : '—'}
                  </dd>
                </div>

                <div className="py-2.5 flex items-baseline justify-between gap-3">
                  <div>
                    <dt className="font-medium text-[#141413]">Projected Gross Margin</dt>
                    <dd className="text-[11px] font-mono text-[#78716C]">
                      Unit COGS/1M:{' '}
                      {whatIfResult
                        ? formatMoney(whatIfResult.cogs_per_1m_usd, currency, idrRate, 3)
                        : '—'}
                    </dd>
                  </div>
                  <dd className="font-mono tabular-nums text-[15px] font-semibold text-[#0F766E] shrink-0">
                    {whatIfResult ? formatPct(whatIfResult.gross_margin_pct, 1) : '—'}
                  </dd>
                </div>

                <div className="py-2.5 flex items-baseline justify-between gap-3">
                  <dt className="text-[#57534E]">Monthly Revenue</dt>
                  <dd className="font-mono tabular-nums font-medium text-[#141413]">
                    {whatIfResult
                      ? formatMoney(whatIfResult.monthly_revenue_usd, currency, idrRate, 0)
                      : '—'}
                  </dd>
                </div>

                <div className="py-2.5 flex items-baseline justify-between gap-3">
                  <dt className="text-[#57534E]">Monthly GPU COGS</dt>
                  <dd className="font-mono tabular-nums font-medium text-[#57534E]">
                    {whatIfResult
                      ? formatMoney(whatIfResult.monthly_cogs_usd, currency, idrRate, 0)
                      : '—'}
                  </dd>
                </div>
              </dl>
            </div>

            {/* Bottom-line Net Profit & Naive Savings */}
            <div className="mt-3 pt-3 border-t-2 border-[#141413] space-y-2.5">
              <div className="flex items-baseline justify-between gap-3">
                <div>
                  <div className="text-xs font-semibold text-[#141413]">Monthly Net Profit</div>
                  <div className="text-[11px] text-[#78716C]">After GPU &amp; overhead COGS</div>
                </div>
                <div className="text-[22px] font-semibold tracking-[-0.02em] font-mono tabular-nums text-[#141413]">
                  {whatIfResult
                    ? currency === 'IDR'
                      ? `Rp ${(whatIfResult.idr_monthly_profit / 1_000_000).toFixed(1)}M`
                      : formatMoney(whatIfResult.monthly_profit_usd, 'USD', idrRate, 0)
                    : '—'}
                </div>
              </div>

              <div className="rounded-[4px] bg-[#F0FDFA] border border-[#CCFBF1] px-3 py-2 flex items-center justify-between text-xs">
                <span className="font-medium text-[#0F766E]">
                  Savings vs Naive Serving
                </span>
                <span className="font-mono font-semibold tabular-nums text-[#0F766E]">
                  {whatIfResult
                    ? `+${formatMoney(whatIfResult.monthly_savings_vs_naive_usd, currency, idrRate, 0)}/mo`
                    : '—'}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Multi-Tenant Health & Margin Matrix */}
      <div className="tf-card overflow-hidden">
        <div className="tf-section-bar">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="tf-kicker">Tenant Isolation Matrix</span>
            <span className="text-[#CFCBC2] hidden sm:inline">/</span>
            <span className="text-xs text-[#57534E] hidden sm:inline">
              Enforcement tier, privacy policy, 24h metering, and realized margin
            </span>
          </div>
          <span className="font-mono text-[11px] text-[#78716C] tabular-nums">
            {tenants.length} provisioned
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="tf-table">
            <thead>
              <tr>
                <th className="py-2.5 px-4">Tenant</th>
                <th className="py-2.5 px-3">Enforcement / Privacy</th>
                <th className="py-2.5 px-3 text-right">Tokens (24h)</th>
                <th className="py-2.5 px-3 text-right">Blocked</th>
                <th className="py-2.5 px-3 text-right">Cache Hits</th>
                <th className="py-2.5 px-3 text-right">Rev / COGS</th>
                <th className="py-2.5 px-3 text-right">Margin</th>
                <th className="py-2.5 px-4 text-right">API Key</th>
              </tr>
            </thead>
            <tbody>
              {tenants.map((t) => {
                const marginTone =
                  t.margin_pct >= 55 ? 'emerald' : t.margin_pct >= 30 ? 'amber' : 'rose';
                return (
                  <tr key={t.id}>
                    <td className="py-3 px-4">
                      <div className="font-medium text-[#141413]">{t.display_name}</div>
                      <div className="flex items-center gap-1.5 mt-1">
                        <span className="font-mono text-[11px] text-[#78716C]">{t.slug}</span>
                        <StatusPill label={t.tier} mono />
                      </div>
                    </td>
                    <td className="py-3 px-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusPill label={t.enforcement_profile} />
                        <span className="rounded-[3px] bg-[#F4F3EF] border border-[#E4E1DA] px-1.5 py-[2px] font-mono text-[11px] text-[#57534E]">
                          {t.privacy_policy}
                        </span>
                      </div>
                      <div className="text-[10px] font-mono text-[#78716C] mt-1">
                        {t.require_certified_only ? 'CERTIFIED-ONLY' : 'ALL-MODELS'} ·{' '}
                        {t.cache_enabled ? 'CACHE ON' : 'CACHE OFF'} ·{' '}
                        {formatTokens(t.tpm_limit)} TPM
                      </div>
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums font-medium text-[#141413]">
                      {formatTokens(t.usage_tokens_24h)}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums">
                      <span
                        className={
                          t.blocked_24h > 0
                            ? 'text-[#B91C1C] font-medium'
                            : 'text-[#78716C]'
                        }
                      >
                        {t.blocked_24h.toLocaleString('en-US')}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-[#0F766E] font-medium">
                      {t.cache_hits_24h.toLocaleString('en-US')}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums">
                      <div className="text-[#141413] font-medium">
                        {formatMoney(t.revenue_usd_24h, currency, idrRate)}
                      </div>
                      <div className="text-[10px] text-[#78716C]">
                        COGS {formatMoney(t.cogs_usd_24h, currency, idrRate)}
                      </div>
                    </td>
                    <td className="py-3 px-3 text-right">
                      <StatusPill label={formatPct(t.margin_pct, 1)} tone={marginTone} />
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => void handleCopyKey(t.slug, t.demo_api_key)}
                        className="inline-flex items-center gap-1.5 rounded-[3px] border border-[#E4E1DA] bg-[#F9F8F5] px-2 py-1 font-mono text-[11px] text-[#57534E] hover:border-[#141413] hover:text-[#141413] transition-colors"
                        title={`Copy key: ${t.demo_api_key}`}
                      >
                        <span>{t.demo_api_key.slice(0, 14)}…</span>
                        <Copy className="h-3 w-3" />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {!loading && tenants.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-xs text-[#78716C]">
                    No tenants returned by control plane.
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

interface SliderControlProps {
  label: string;
  valueDisplay: string;
  min: number;
  max: number;
  step: number;
  value: number;
  onChange: (value: number) => void;
}

const SliderControl: React.FC<SliderControlProps> = ({
  label,
  valueDisplay,
  min,
  max,
  step,
  value,
  onChange,
}) => (
  <div className="space-y-1.5">
    <div className="flex items-center justify-between text-xs">
      <label className="font-medium text-[#141413]">{label}</label>
      <span className="font-mono font-semibold tabular-nums text-[#141413]">
        {valueDisplay}
      </span>
    </div>
    <input
      type="range"
      min={min}
      max={max}
      step={step}
      value={value}
      onChange={(e) => onChange(Number(e.target.value))}
      className="w-full tf-slider"
    />
    <div className="flex justify-between text-[10px] font-mono text-[#78716C] tabular-nums">
      <span>{min}</span>
      <span>{max}</span>
    </div>
  </div>
);
