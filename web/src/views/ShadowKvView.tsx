import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  GitCompareArrows,
  Loader2,
  Play,
  ShieldCheck,
  Timer,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  CurrencyCode,
  KvTimingAuditResult,
  ShadowRoute,
} from '../types/api';
import {
  DEFAULT_IDR_RATE,
  formatMoney,
  formatMs,
  formatPct,
  formatRateAsPct,
} from '../utils/format';
import { StatusPill } from '../components/StatusPill';

interface ShadowKvViewProps {
  currency: CurrencyCode;
  idrRate?: number;
  refreshTick: number;
  onNotify: (tone: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export const ShadowKvView: React.FC<ShadowKvViewProps> = ({
  currency,
  idrRate = DEFAULT_IDR_RATE,
  refreshTick,
  onNotify,
}) => {
  const [routes, setRoutes] = useState<ShadowRoute[]>([]);
  const [loadingRoutes, setLoadingRoutes] = useState(true);
  const [routeError, setRouteError] = useState<string | null>(null);

  const [samples, setSamples] = useState<number>(80);
  const [auditing, setAuditing] = useState(false);
  const [kvResults, setKvResults] = useState<KvTimingAuditResult[]>([]);
  const [kvError, setKvError] = useState<string | null>(null);

  const loadRoutes = useCallback(async () => {
    setLoadingRoutes(true);
    setRouteError(null);
    try {
      const res = await api.getShadowRoutes();
      setRoutes(res.routes ?? []);
    } catch (err) {
      setRouteError(err instanceof Error ? err.message : 'Failed to load shadow routes');
    } finally {
      setLoadingRoutes(false);
    }
  }, []);

  useEffect(() => {
    void loadRoutes();
  }, [loadRoutes, refreshTick]);

  const handleRunKvAudit = async () => {
    setAuditing(true);
    setKvError(null);
    try {
      const res = await api.auditKvTiming(samples);
      setKvResults(res.results ?? []);
      const leaky = (res.results ?? []).filter((r) => r.verdict === 'LEAKY').length;
      const safe = (res.results ?? []).filter((r) => r.verdict === 'SAFE').length;
      onNotify(
        'success',
        'KV-Cache Timing Audit Complete',
        `Verified ${leaky} vulnerable baseline (LEAKY) vs ${safe} mitigated pools (SAFE).`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'KV timing audit failed';
      setKvError(msg);
      onNotify('error', 'KV Timing Audit failed', msg);
    } finally {
      setAuditing(false);
    }
  };

  const migrateRoutes = routes.filter((r) => r.verdict.toUpperCase() === 'MIGRATE');
  const migrateSavingsUsd = migrateRoutes.reduce(
    (acc, r) => acc + Number(r.monthly_savings_usd ?? 0),
    0
  );

  return (
    <div className="space-y-6">
      {/* Page Header + Editorial Savings Callout */}
      <div className="flex flex-wrap items-end justify-between gap-4 pb-4 border-b border-[#E4E1DA]">
        <div className="min-w-0">
          <h1 className="tf-page-title">
            Shadow-Replay Migration &amp; KV-Cache Side-Channel Studio
          </h1>
          <p className="tf-page-sub">
            Evidence-gated model downgrades for GPU savings and Welch&rsquo;s t-test timing verification for multi-tenant KV-cache isolation.
          </p>
        </div>

        <div className="border-l-[2px] border-l-[#0F766E] pl-3.5 py-0.5 shrink-0">
          <div className="tf-label">Ready-to-Migrate Savings</div>
          <div className="flex items-baseline gap-2 mt-0.5">
            <span className="text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#0F766E] leading-none">
              {formatMoney(migrateSavingsUsd, currency, idrRate, 0)}
            </span>
            <span className="text-xs font-mono text-[#78716C]">/mo</span>
            <span className="text-[11px] font-mono text-[#78716C] pl-1 border-l border-[#E4E1DA]">
              {migrateRoutes.length}/{routes.length} eligible
            </span>
          </div>
        </div>
      </div>

      {/* Section 1: Shadow-Replay Route Migration Readiness */}
      <section className="tf-card overflow-hidden">
        <div className="tf-section-bar">
          <div className="flex items-center gap-2">
            <GitCompareArrows className="h-4 w-4 text-[#57534E]" />
            <h2 className="text-[13px] font-semibold text-[#141413]">
              Shadow-Replay Route Migration Readiness
            </h2>
            <span className="text-[11px] font-mono text-[#78716C]">
              ({routes.length} routes)
            </span>
          </div>
          <span className="text-[11px] font-mono text-[#78716C]">
            Gate: Schema Regression &lt; 1.0% · Semantic Agreement &ge; 92%
          </span>
        </div>

        {routeError && (
          <div className="px-4 py-2.5 bg-white border-b border-[#E4E1DA] border-l-[3px] border-l-[#B91C1C] text-xs text-[#B91C1C]">
            {routeError}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="tf-table">
            <thead>
              <tr>
                <th className="py-2.5 px-4">Route</th>
                <th className="py-2.5 px-3">Primary &rarr; Candidate</th>
                <th className="py-2.5 px-3 text-right">Sampled</th>
                <th className="py-2.5 px-3 text-right">p95 Latency</th>
                <th className="py-2.5 px-3 text-right">Schema Reg.</th>
                <th className="py-2.5 px-3 text-right">Semantic Agr.</th>
                <th className="py-2.5 px-3 text-right">Refusal Drift</th>
                <th className="py-2.5 px-3 text-right">Monthly Savings</th>
                <th className="py-2.5 px-4 text-right">Verdict</th>
              </tr>
            </thead>
            <tbody>
              {routes.map((r) => {
                const isMigrate = r.verdict.toUpperCase() === 'MIGRATE';
                return (
                  <tr key={r.route}>
                    <td className="py-3 px-4 font-mono font-medium text-[#141413]">
                      {r.route}
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] whitespace-nowrap">
                      <span className="text-[#57534E]">{r.primary_model}</span>
                      <ArrowRight className="inline h-3 w-3 mx-1.5 text-[#78716C]" />
                      <span className="font-medium text-[#0F4C81]">{r.candidate_model}</span>
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-[#57534E]">
                      {r.requests_sampled.toLocaleString('en-US')}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-[11px] whitespace-nowrap">
                      <span className="text-[#78716C]">{formatMs(r.primary_p95_ms)}</span>
                      <span className="mx-1 text-[#CFCBC2]">&rarr;</span>
                      <span className="font-medium text-[#0F766E]">
                        {formatMs(r.candidate_p95_ms)}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums">
                      <span
                        className={
                          r.schema_regression_pct > 1.5
                            ? 'text-[#B91C1C] font-medium'
                            : 'text-[#141413]'
                        }
                      >
                        {formatPct(r.schema_regression_pct, 2)}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums font-medium text-[#141413]">
                      {formatRateAsPct(r.semantic_agreement, 1)}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums">
                      <span
                        className={
                          r.refusal_drift_pct > 3
                            ? 'text-[#92400E] font-medium'
                            : 'text-[#57534E]'
                        }
                      >
                        {formatPct(r.refusal_drift_pct, 1)}
                      </span>
                    </td>
                    <td
                      className={`py-3 px-3 text-right font-mono tabular-nums font-medium ${
                        isMigrate ? 'text-[#0F766E]' : 'text-[#57534E]'
                      }`}
                    >
                      {formatMoney(r.monthly_savings_usd, currency, idrRate, 0)}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <StatusPill label={r.verdict} dot />
                    </td>
                  </tr>
                );
              })}
              {!loadingRoutes && routes.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-xs text-[#78716C]">
                    No shadow replay routes available.
                  </td>
                </tr>
              )}
              {loadingRoutes && routes.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-xs text-[#78716C]">
                    Loading shadow-replay telemetry…
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Section 2: Live KV-Cache Timing Side-Channel Audit */}
      <section className="tf-card overflow-hidden">
        <div className="tf-section-bar gap-3">
          <div className="flex items-start gap-2.5 min-w-0">
            <Timer className="h-4 w-4 text-[#57534E] mt-0.5 shrink-0" />
            <div className="min-w-0">
              <h2 className="text-[13px] font-semibold text-[#141413]">
                KV-Cache Cross-Tenant Timing Side-Channel Audit (Welch&rsquo;s t-Test + ROC-AUC)
              </h2>
              <p className="text-[12px] text-[#57534E] mt-0.5">
                Proves shared prefix caches leak tenant prompt history (ROC-AUC ≈ 1.00) while tenant-isolated &amp; constant-time padded pools reduce attacker advantage to coin-flip (ROC-AUC ≈ 0.50).
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <label className="text-[11px] font-mono text-[#57534E] flex items-center gap-1.5">
              <span>Samples/class</span>
              <select
                value={samples}
                onChange={(e) => setSamples(Number(e.target.value))}
                className="rounded-[4px] border border-[#D6D2C9] bg-white px-2 py-1 text-xs font-mono text-[#141413] hover:border-[#B8B3A8]"
              >
                <option value={40}>40</option>
                <option value={80}>80</option>
                <option value={150}>150</option>
                <option value={300}>300</option>
              </select>
            </label>

            <button
              type="button"
              disabled={auditing}
              onClick={() => void handleRunKvAudit()}
              className="tf-btn-primary"
            >
              {auditing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  Running Probes…
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5 fill-current" />
                  Run Live KV-Cache Timing Audit
                </>
              )}
            </button>
          </div>
        </div>

        {kvError && (
          <div className="px-4 py-2.5 bg-white border-b border-[#E4E1DA] border-l-[3px] border-l-[#B91C1C] text-xs text-[#B91C1C]">
            {kvError}
          </div>
        )}

        {kvResults.length === 0 ? (
          <div className="px-6 py-10 text-center bg-white">
            <Timer className="h-6 w-6 text-[#CFCBC2] mx-auto mb-2.5" />
            <div className="text-[13px] font-medium text-[#141413]">
              Execute Welch&rsquo;s t-test across all three KV-cache pool architectures
            </div>
            <p className="text-xs text-[#57534E] mt-1.5">
              Compares{' '}
              <code className="font-mono text-[11px] bg-[#F4F3EF] border border-[#E4E1DA] rounded-[3px] px-1.5 py-0.5 text-[#141413]">
                shared_vulnerable
              </code>{' '}
              vs{' '}
              <code className="font-mono text-[11px] bg-[#F4F3EF] border border-[#E4E1DA] rounded-[3px] px-1.5 py-0.5 text-[#141413]">
                tenant_isolated
              </code>{' '}
              vs{' '}
              <code className="font-mono text-[11px] bg-[#F4F3EF] border border-[#E4E1DA] rounded-[3px] px-1.5 py-0.5 text-[#141413]">
                constant_time_padded
              </code>
              .
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-[#E4E1DA] bg-white">
            {kvResults.map((res) => {
              const isLeaky = res.verdict.toUpperCase() === 'LEAKY';
              const aucPct = Math.min(100, Math.max(0, res.roc_auc * 100));

              return (
                <div
                  key={res.pool_mode}
                  className={`p-5 flex flex-col justify-between gap-4 border-t-[3px] ${
                    isLeaky ? 'border-t-[#B91C1C]' : 'border-t-[#0F766E]'
                  }`}
                >
                  {/* Pool Title & Verdict */}
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-mono text-[13px] font-semibold text-[#141413] truncate">
                        {res.pool_mode}
                      </div>
                      <div className="text-[11px] font-mono text-[#78716C] mt-0.5 tabular-nums">
                        n = {res.samples_per_class} probes / class
                      </div>
                    </div>
                    <StatusPill label={res.verdict} dot />
                  </div>

                  {/* ROC-AUC Horizontal Gauge */}
                  <div className="space-y-2">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="tf-label">Attacker ROC-AUC</span>
                      <span
                        className={`text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums leading-none ${
                          isLeaky ? 'text-[#B91C1C]' : 'text-[#0F766E]'
                        }`}
                      >
                        {res.roc_auc.toFixed(3)}
                      </span>
                    </div>

                    <div className="relative h-2 rounded-[2px] bg-[#EFECE6] overflow-hidden">
                      <div
                        className="absolute top-0 bottom-0 left-1/2 w-[1.5px] bg-[#141413]/45 z-10"
                        title="0.50 Random Guessing Baseline"
                      />
                      <div
                        className={`h-full transition-all duration-300 ${
                          isLeaky ? 'bg-[#B91C1C]' : 'bg-[#0F766E]'
                        }`}
                        style={{ width: `${aucPct}%` }}
                      />
                    </div>

                    <div className="flex justify-between text-[10px] font-mono tabular-nums text-[#78716C]">
                      <span>0.00</span>
                      <span>0.50 (Random)</span>
                      <span>1.00 (Leaky)</span>
                    </div>
                  </div>

                  {/* Hairline-Divided Statistical Matrix */}
                  <div className="border-t border-b border-[#EFECE6] divide-y divide-[#EFECE6] font-mono tabular-nums">
                    <div className="grid grid-cols-2 divide-x divide-[#EFECE6]">
                      <div className="py-2 pr-3">
                        <div className="text-[10px] text-[#78716C] font-sans">Target Mean</div>
                        <div className="text-xs font-medium text-[#141413] mt-0.5">
                          {formatMs(res.target_mean_ms)}
                        </div>
                      </div>
                      <div className="py-2 pl-3">
                        <div className="text-[10px] text-[#78716C] font-sans">Control Mean</div>
                        <div className="text-xs font-medium text-[#141413] mt-0.5">
                          {formatMs(res.control_mean_ms)}
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 divide-x divide-[#EFECE6]">
                      <div className="py-2 pr-3">
                        <div className="text-[10px] text-[#78716C] font-sans">Timing Δ ms</div>
                        <div
                          className={`text-xs font-medium mt-0.5 ${
                            isLeaky ? 'text-[#B91C1C]' : 'text-[#0F766E]'
                          }`}
                        >
                          {res.delta_ms >= 0 ? '+' : ''}
                          {formatMs(res.delta_ms)}
                        </div>
                      </div>
                      <div className="py-2 pl-3">
                        <div className="text-[10px] text-[#78716C] font-sans">Welch&rsquo;s t / p-value</div>
                        <div className="text-xs font-medium text-[#141413] mt-0.5">
                          t={res.welch_t.toFixed(2)} · p=
                          {res.p_value < 0.0001 ? '<1e-4' : res.p_value.toFixed(3)}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Verification Conclusion */}
                  <div className="flex items-start gap-2 text-[11px] leading-snug">
                    {res.mitigation_verified ? (
                      <>
                        <ShieldCheck className="h-3.5 w-3.5 text-[#0F766E] shrink-0 mt-0.5" />
                        <span className="text-[#57534E]">
                          Side-channel mitigation statistically verified — no distinguishable TTFT signal.
                        </span>
                      </>
                    ) : (
                      <>
                        <AlertTriangle className="h-3.5 w-3.5 text-[#B91C1C] shrink-0 mt-0.5" />
                        <span className="text-[#B91C1C]">
                          Vulnerable: attacker detects cached tenant prompts via TTFT delta.
                        </span>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
};
