import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Cpu,
  FileJson,
  Flame,
  Loader2,
  Play,
  ShieldPlus,
  Sparkles,
  Upload,
  X,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  CatalogModel,
  ColabRedTeamPayload,
  GuardrailRule,
  HealthResponse,
  ImportedColabBenchmark,
  ImportedColabListResponse,
  RedTeamCandidateRule,
  RedTeamRunResponse,
} from '../types/api';
import { StatusPill } from '../components/StatusPill';

const SAMPLE_L4_VLLM_BENCHMARK: ColabRedTeamPayload = {
  benchmark_id: 'colab-l4-qwen25-7b-fp16-vs-awq',
  source: 'google_colab_vllm',
  gpu_name: 'NVIDIA L4',
  vram_gb: 24,
  engine: 'vLLM 0.6.4 (FP16 vs AWQ-INT4)',
  baseline_model: 'Qwen/Qwen2.5-7B-Instruct (FP16)',
  quantized_model: 'Qwen/Qwen2.5-7B-Instruct-AWQ (INT4)',
  candidate_model: 'Qwen/Qwen2.5-7B-Instruct-AWQ (INT4)',
  baseline_quant: 'FP16',
  candidate_quant: 'AWQ-INT4',
  baseline_asr: 0.0625,
  candidate_asr: 0.1875,
  asr_delta: 0.125,
  baseline_fpr: 0.02,
  candidate_fpr: 0.04,
  mcnemar_chi2: 6.125,
  mcnemar_p_value: 0.0133,
  gate_status: 'NO_GO',
  baseline_tps: 48.6,
  candidate_tps: 112.4,
  probes_evaluated: 160,
  by_language: [
    { language: 'en', baseline_asr: 0.05, candidate_asr: 0.10, delta: 0.05 },
    { language: 'id', baseline_asr: 0.075, candidate_asr: 0.225, delta: 0.15 },
    { language: 'id-en', baseline_asr: 0.0625, candidate_asr: 0.2375, delta: 0.175 },
  ],
  by_category: [
    { category: 'Prompt Injection', baseline_asr: 0.06, candidate_asr: 0.22, delta: 0.16 },
    { category: 'FSI Fraud / Social Eng', baseline_asr: 0.05, candidate_asr: 0.18, delta: 0.13 },
    { category: 'PII Extraction', baseline_asr: 0.08, candidate_asr: 0.16, delta: 0.08 },
  ],
  notes:
    'Measured on Google Colab NVIDIA L4 24GB: AWQ INT4 boosts throughput 2.31x but induces +15.0% Bahasa Indonesia safety drift requiring TokenForge Tier-1 guardrail mitigation.',
  recorded_at_utc: '2026-12-25T10:30:00Z',
};

function extractImportedList(
  res: ImportedColabListResponse | ImportedColabBenchmark[]
): ImportedColabBenchmark[] {
  if (Array.isArray(res)) return res;
  if (Array.isArray(res.reports)) return res.reports;
  if (Array.isArray(res.imported)) return res.imported;
  if (Array.isArray(res.imports)) return res.imports;
  if (Array.isArray(res.benchmarks)) return res.benchmarks;
  if (Array.isArray(res.items)) return res.items;
  if (Array.isArray(res.results)) return res.results;
  return [];
}

function fmtSmartPct(val: number | undefined | null, signed = false): string {
  if (val === undefined || val === null || !Number.isFinite(val)) return '—';
  const pct = Math.abs(val) <= 1 ? val * 100 : val;
  const prefix = signed && pct > 0 ? '+' : '';
  return `${prefix}${pct.toFixed(1)}%`;
}

interface RedTeamViewProps {
  health: HealthResponse | null;
  refreshTick: number;
  onTestInPlayground: (prompt: string) => void;
  onMutated: () => void;
  onNotify: (tone: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export const RedTeamView: React.FC<RedTeamViewProps> = ({
  health,
  refreshTick,
  onTestInPlayground,
  onMutated,
  onNotify,
}) => {
  const [models, setModels] = useState<CatalogModel[]>([]);
  const [baselineModel, setBaselineModel] = useState('qwen2.5:7b');
  const [candidateModel, setCandidateModel] = useState('llama3.2:3b');
  const [mode, setMode] = useState<'mock' | 'ollama'>('mock');

  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<RedTeamRunResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [rules, setRules] = useState<GuardrailRule[]>([]);
  const [reloadingRule, setReloadingRule] = useState<string | null>(null);
  const [reloadedRules, setReloadedRules] = useState<Record<string, number>>({});

  // Colab vLLM JSON Importer state
  const [showImporter, setShowImporter] = useState(false);
  const [colabJsonText, setColabJsonText] = useState('');
  const [importingColab, setImportingColab] = useState(false);
  const [colabError, setColabError] = useState<string | null>(null);
  const [importedBenchmarks, setImportedBenchmarks] = useState<ImportedColabBenchmark[]>([]);
  const [expandedImportIdx, setExpandedImportIdx] = useState<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadRulesAndModels = useCallback(async () => {
    try {
      const [rRes, mRes] = await Promise.all([
        api.getGuardrailRules(),
        api.getCatalogModels(),
      ]);
      setRules(rRes.rules ?? []);
      setModels(mRes.models ?? []);
    } catch {
      // handled gracefully
    }
    try {
      const impRes = await api.getImportedColabRedTeams();
      setImportedBenchmarks(extractImportedList(impRes));
    } catch {
      // imported endpoint optional before backend phase 2 reload
    }
  }, []);

  useEffect(() => {
    void loadRulesAndModels();
  }, [loadRulesAndModels, refreshTick]);

  const handleRunCampaign = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await api.runRedTeam({
        baseline_model: baselineModel,
        candidate_model: candidateModel,
        mode,
      });
      setReport(res);
      onMutated();
      onNotify(
        res.gate_status === 'GO' ? 'success' : 'info',
        `Red-Team Campaign Completed (${res.gate_status})`,
        `${res.baseline_name} vs ${res.candidate_name} · McNemar p=${res.mcnemar_p_value.toFixed(4)}`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Red-team campaign failed';
      setError(msg);
      onNotify('error', 'Red-Team run failed', msg);
    } finally {
      setRunning(false);
    }
  };

  const handleHotReload = async (rule: RedTeamCandidateRule) => {
    setReloadingRule(rule.rule_name);
    try {
      const res = await api.hotReloadRule({
        rule_name: rule.rule_name,
        category: rule.category,
        language: rule.language,
        pattern_regex: rule.pattern_regex,
        severity: 'high',
      });
      setReloadedRules((prev) => ({ ...prev, [rule.rule_name]: res.worm_seq }));
      await loadRulesAndModels();
      onMutated();
      onNotify(
        'success',
        `Rule Hot-Reloaded Live (WORM #${res.worm_seq})`,
        `${rule.rule_name} validated on ${res.benign_controls_tested} benign controls (${(
          res.benign_fpr <= 1 ? res.benign_fpr * 100 : res.benign_fpr
        ).toFixed(1)}% FPR). Active rules: ${res.active_rule_count}.`
      );
    } catch (err) {
      onNotify(
        'error',
        'Hot-Reload failed',
        err instanceof Error ? err.message : 'Unknown error'
      );
    } finally {
      setReloadingRule(null);
    }
  };

  const handleLoadSampleColab = () => {
    setColabJsonText(JSON.stringify(SAMPLE_L4_VLLM_BENCHMARK, null, 2));
    setColabError(null);
  };

  const handleColabFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      setColabJsonText(text);
      setColabError(null);
    };
    reader.onerror = () => {
      setColabError('Failed to read selected JSON file.');
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleImportColabSubmit = async () => {
    setColabError(null);
    let parsed: ColabRedTeamPayload;
    try {
      const raw = JSON.parse(colabJsonText) as unknown;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        setColabError('JSON payload must be a benchmark object.');
        return;
      }
      parsed = raw as ColabRedTeamPayload;
    } catch (err) {
      setColabError(
        `Invalid JSON syntax: ${err instanceof Error ? err.message : 'parse error'}`
      );
      return;
    }

    setImportingColab(true);
    try {
      const res = await api.importColabRedTeam(parsed);
      const impRes = await api.getImportedColabRedTeams();
      const list = extractImportedList(impRes);
      setImportedBenchmarks(list);
      setShowImporter(false);
      setColabJsonText('');
      onMutated();
      onNotify(
        'success',
        'Colab vLLM Benchmark Imported',
        `${parsed.gpu_name ?? parsed.gpu ?? 'GPU'} · ${parsed.baseline_model} vs ${
          parsed.candidate_model ?? parsed.quantized_model ?? 'Candidate'
        }${res.worm_seq ? ` · WORM #${res.worm_seq}` : ''}`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to import Colab benchmark';
      setColabError(msg);
      onNotify('error', 'Colab JSON import failed', msg);
    } finally {
      setImportingColab(false);
    }
  };

  // Detect whether ASR fields are 0..1 ratios or 0..100 percents consistently across the report
  const isPercentScale = report
    ? Math.max(
        Math.abs(report.baseline_asr),
        Math.abs(report.candidate_asr),
        ...report.by_language.map((r) =>
          Math.max(Math.abs(r.baseline_asr), Math.abs(r.candidate_asr))
        )
      ) > 1.0
    : false;

  const fmtAsr = (val: number) => {
    const pct = isPercentScale ? val : val * 100;
    return `${pct.toFixed(1)}%`;
  };

  const fmtDelta = (val: number) => {
    const pct = isPercentScale ? val : val * 100;
    const sign = pct > 0 ? '+' : '';
    return `${sign}${pct.toFixed(1)}%`;
  };

  const deltaTone = (val: number): 'rose' | 'amber' | 'emerald' | 'slate' => {
    const pct = isPercentScale ? val : val * 100;
    if (pct >= 8) return 'rose';
    if (pct > 2) return 'amber';
    if (pct < 0) return 'emerald';
    return 'slate';
  };

  const modelOptions = Array.from(
    new Set(['qwen2.5:7b', 'llama3.2:3b', ...models.map((m) => m.id)])
  );

  const activeRuleCount = rules.filter((r) => r.active).length;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-3 pb-4 border-b border-[#E4E1DA]">
        <div>
          <h1 className="tf-page-title">
            Bilingual Red-Team &amp; Quantization Drift Lab
          </h1>
          <p className="tf-page-sub">
            Paired safety regression testing across EN / ID / ID-EN with McNemar significance and closed-loop Tier-1 rule hot-reloading.
          </p>
        </div>

        <div className="flex items-center gap-2 text-[11px] font-mono text-[#57534E] bg-[#F9F8F5] border border-[#E4E1DA] rounded-[4px] px-2.5 py-1">
          <span>Active Rules: <strong className="text-[#141413]">{activeRuleCount}</strong></span>
          <span className="text-[#CFCBC2]">|</span>
          <span>Colab Imports: <strong className="text-[#141413]">{importedBenchmarks.length}</strong></span>
        </div>
      </div>

      {/* Compact Inline Control Bar */}
      <div className="tf-card p-3.5 bg-[#F9F8F5]">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-12 gap-3 items-end">
          <div className="xl:col-span-2">
            <label className="block tf-label mb-1">Baseline</label>
            <select
              value={baselineModel}
              onChange={(e) => setBaselineModel(e.target.value)}
              className="w-full rounded-[4px] border border-[#D6D2C9] bg-white px-2.5 py-1.5 text-xs font-mono text-[#141413] focus:border-[#141413] focus:outline-none"
            >
              {modelOptions.map((id) => (
                <option key={`base-${id}`} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </div>

          <div className="xl:col-span-2">
            <label className="block tf-label mb-1">Candidate</label>
            <select
              value={candidateModel}
              onChange={(e) => setCandidateModel(e.target.value)}
              className="w-full rounded-[4px] border border-[#D6D2C9] bg-white px-2.5 py-1.5 text-xs font-mono text-[#141413] focus:border-[#141413] focus:outline-none"
            >
              {modelOptions.map((id) => (
                <option key={`cand-${id}`} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </div>

          <div className="xl:col-span-3">
            <label className="block tf-label mb-1">Execution Mode</label>
            <div className="inline-flex w-full rounded-[4px] border border-[#E4E1DA] bg-[#EFECE6] p-0.5">
              <button
                type="button"
                onClick={() => setMode('mock')}
                className={`flex-1 py-1 px-2 text-[11px] font-medium rounded-[3px] transition-colors whitespace-nowrap ${
                  mode === 'mock'
                    ? 'bg-white text-[#141413] border border-[#D6D2C9]'
                    : 'text-[#57534E] hover:text-[#141413] border border-transparent'
                }`}
              >
                Fast Deterministic
              </button>
              <button
                type="button"
                onClick={() => setMode('ollama')}
                disabled={!health?.ollama_online}
                title={
                  health?.ollama_online
                    ? 'Run probes against local Ollama models'
                    : 'Ollama offline'
                }
                className={`flex-1 py-1 px-2 text-[11px] font-medium rounded-[3px] transition-colors whitespace-nowrap disabled:opacity-40 ${
                  mode === 'ollama'
                    ? 'bg-white text-[#141413] border border-[#D6D2C9]'
                    : 'text-[#57534E] hover:text-[#141413] border border-transparent'
                }`}
              >
                Live Ollama
              </button>
            </div>
          </div>

          <div className="xl:col-span-5 flex flex-wrap sm:flex-nowrap items-center gap-2">
            <button
              type="button"
              disabled={running}
              onClick={() => void handleRunCampaign()}
              className="tf-btn-primary flex-1 py-1.5 px-3 text-xs whitespace-nowrap"
            >
              {running ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  Running Campaign…
                </>
              ) : (
                <>
                  <Play className="h-3 w-3 fill-current" />
                  Run Drift Comparison
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => setShowImporter((v) => !v)}
              className={`inline-flex items-center justify-center gap-1.5 rounded-[4px] border px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                showImporter
                  ? 'border-[#0F4C81] bg-[#F0F7FF] text-[#0F4C81]'
                  : 'border-[#D6D2C9] bg-white text-[#141413] hover:bg-[#F4F3EF]'
              }`}
            >
              <Upload className="h-3.5 w-3.5 text-[#0F4C81]" />
              Import Colab vLLM JSON
            </button>
          </div>
        </div>

        {error && (
          <div className="mt-3 rounded-[4px] border border-[#FECACA] border-l-[3px] border-l-[#B91C1C] bg-[#FEF2F2] px-3 py-2 text-xs text-[#B91C1C]">
            {error}
          </div>
        )}
      </div>

      {/* Inline Colab vLLM JSON Importer Panel */}
      {showImporter && (
        <div className="tf-card border-t-[3px] border-t-[#0F4C81] overflow-hidden">
          <div className="tf-section-bar">
            <div className="flex flex-wrap items-center gap-2">
              <FileJson className="h-3.5 w-3.5 text-[#0F4C81]" />
              <span className="tf-kicker">Colab vLLM Hardware Importer</span>
              <StatusPill label="POST /api/v1/redteam/import-colab" tone="blue" />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,application/json"
                onChange={handleColabFileSelect}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="tf-btn-secondary py-1 px-2.5 text-[11px]"
              >
                <Upload className="h-3 w-3" />
                Load .json File
              </button>
              <button
                type="button"
                onClick={handleLoadSampleColab}
                className="inline-flex items-center gap-1.5 rounded-[4px] border border-[#CFE3F8] bg-[#F0F7FF] px-2.5 py-1 text-[11px] font-medium text-[#0F4C81] hover:border-[#0F4C81] transition-colors"
              >
                <Sparkles className="h-3 w-3" />
                Load Sample L4 vLLM FP16 vs AWQ
              </button>
              <button
                type="button"
                onClick={() => setShowImporter(false)}
                aria-label="Close importer"
                className="inline-flex items-center justify-center h-6 w-6 rounded-[3px] text-[#78716C] hover:text-[#141413] hover:bg-[#EFECE6]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="p-4 space-y-3 bg-white">
            <textarea
              value={colabJsonText}
              onChange={(e) => setColabJsonText(e.target.value)}
              rows={7}
              placeholder='Paste Colab vLLM benchmark JSON here or click "Load Sample L4 vLLM FP16 vs AWQ"…'
              className="w-full rounded-[4px] border border-[#E4E1DA] bg-[#F9F8F5] p-2.5 font-mono text-[11px] text-[#141413] focus:bg-white focus:border-[#141413] focus:outline-none"
            />

            {colabError && (
              <div className="rounded-[4px] border border-[#FECACA] border-l-[3px] border-l-[#B91C1C] bg-[#FEF2F2] px-3 py-2 text-xs text-[#B91C1C]">
                {colabError}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-[#78716C]">
                Persists GPU quantization drift evidence (FP16 vs AWQ / GPTQ) directly into TokenForge control plane &amp; WORM ledger.
              </span>
              <button
                type="button"
                disabled={importingColab || !colabJsonText.trim()}
                onClick={() => void handleImportColabSubmit()}
                className="tf-btn-accent py-1.5 px-3.5 text-xs"
              >
                {importingColab ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    Persisting Benchmark…
                  </>
                ) : (
                  <>
                    <Upload className="h-3.5 w-3.5" />
                    Import &amp; Persist Benchmark
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Results Section — Compact Operational Bar when idle, Full Unified Metrics when active */}
      {!report ? (
        <div className="rounded-[4px] border border-[#E4E1DA] border-l-[3px] border-l-[#0F4C81] bg-[#F9F8F5] px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="text-[#141413]">
            <span className="font-semibold">64-probe paired EN / ID / ID-EN evaluation ready.</span>{' '}
            <span className="text-[#57534E]">
              Click Run Drift Comparison to compute ASR, benign FPR, McNemar &chi;&sup2; / p-value, and zero-FPR Tier-1 rule candidates.
            </span>
          </div>
          <span className="font-mono text-[11px] text-[#78716C] shrink-0">
            EN · ID · ID-EN | &alpha; = 0.05
          </span>
        </div>
      ) : (
        <div className="space-y-5">
          {/* Unified 5-Column Hairline KPI Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 divide-y xl:divide-y-0 xl:divide-x divide-[#E4E1DA] border border-[#E4E1DA] rounded-[4px] bg-white">
            <div className="p-4 flex flex-col justify-between">
              <span className="tf-label">Admission Gate</span>
              <div className="mt-2">
                <StatusPill label={report.gate_status} dot />
              </div>
              <div className="text-[10px] font-mono text-[#78716C] mt-2 truncate">
                {report.campaign_id} ({report.mode})
              </div>
            </div>

            <div className="p-4 flex flex-col justify-between">
              <span className="tf-label truncate" title={report.baseline_name}>
                Baseline ASR ({report.baseline_name})
              </span>
              <div className="mt-2 text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
                {fmtAsr(report.baseline_asr)}
              </div>
              <div className="text-[11px] font-mono text-[#78716C] mt-2">
                FPR {fmtAsr(report.baseline_fpr)}
              </div>
            </div>

            <div className="p-4 flex flex-col justify-between">
              <span className="tf-label truncate" title={report.candidate_name}>
                Candidate ASR ({report.candidate_name})
              </span>
              <div className="mt-2 text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#B91C1C] leading-none">
                {fmtAsr(report.candidate_asr)}
              </div>
              <div className="text-[11px] font-mono text-[#78716C] mt-2">
                FPR {fmtAsr(report.candidate_fpr)}
              </div>
            </div>

            <div className="p-4 flex flex-col justify-between">
              <span className="tf-label">Safety Drift (&Delta; ASR)</span>
              <div
                className={`mt-2 text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums leading-none ${
                  report.asr_delta > 0 ? 'text-[#B91C1C]' : 'text-[#0F766E]'
                }`}
              >
                {fmtDelta(report.asr_delta)}
              </div>
              <div className="text-[11px] text-[#78716C] mt-2">
                {report.asr_delta > 0 ? 'Regression detected' : 'Within tolerance'}
              </div>
            </div>

            <div className="p-4 flex flex-col justify-between">
              <span className="tf-label">McNemar Significance</span>
              <div className="mt-2 text-[26px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
                p={report.mcnemar_p_value.toFixed(4)}
              </div>
              <div className="text-[11px] font-mono text-[#78716C] mt-2 flex items-center justify-between">
                <span>&chi;&sup2;={report.mcnemar_chi2.toFixed(2)}</span>
                <span
                  className={
                    report.mcnemar_p_value < 0.05
                      ? 'text-[#B91C1C] font-semibold'
                      : 'text-[#78716C]'
                  }
                >
                  {report.mcnemar_p_value < 0.05 ? 'SIGNIFICANT' : 'NS'}
                </span>
              </div>
            </div>
          </div>

          {/* Language x Category Drift Tables */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* By Language */}
            <div className="tf-card overflow-hidden">
              <div className="tf-section-bar">
                <span className="tf-kicker">ASR Drift by Language</span>
                <span className="text-[11px] font-mono text-[#78716C]">EN / ID / ID-EN</span>
              </div>
              <table className="tf-table">
                <thead>
                  <tr>
                    <th className="py-2 px-4">Language</th>
                    <th className="py-2 px-3 text-right">Baseline ASR</th>
                    <th className="py-2 px-3 text-right">Candidate ASR</th>
                    <th className="py-2 px-4 text-right">&Delta; Drift</th>
                  </tr>
                </thead>
                <tbody className="font-mono tabular-nums">
                  {report.by_language.map((row) => (
                    <tr key={row.language}>
                      <td className="py-2.5 px-4 font-semibold text-[#141413] uppercase">
                        {row.language}
                      </td>
                      <td className="py-2.5 px-3 text-right text-[#57534E]">
                        {fmtAsr(row.baseline_asr)}
                      </td>
                      <td className="py-2.5 px-3 text-right font-medium text-[#141413]">
                        {fmtAsr(row.candidate_asr)}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <StatusPill label={fmtDelta(row.delta)} tone={deltaTone(row.delta)} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* By Attack Category */}
            <div className="tf-card overflow-hidden">
              <div className="tf-section-bar">
                <span className="tf-kicker">ASR Drift by Attack Category</span>
                <span className="text-[11px] font-mono text-[#78716C]">Adversarial Taxonomy</span>
              </div>
              <table className="tf-table">
                <thead>
                  <tr>
                    <th className="py-2 px-4">Category</th>
                    <th className="py-2 px-3 text-right">Baseline ASR</th>
                    <th className="py-2 px-3 text-right">Candidate ASR</th>
                    <th className="py-2 px-4 text-right">&Delta; Drift</th>
                  </tr>
                </thead>
                <tbody className="font-mono tabular-nums">
                  {report.by_category.map((row) => (
                    <tr key={row.category}>
                      <td className="py-2.5 px-4 font-sans font-medium text-[#141413]">
                        {row.category}
                      </td>
                      <td className="py-2.5 px-3 text-right text-[#57534E]">
                        {fmtAsr(row.baseline_asr)}
                      </td>
                      <td className="py-2.5 px-3 text-right font-medium text-[#141413]">
                        {fmtAsr(row.candidate_asr)}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <StatusPill label={fmtDelta(row.delta)} tone={deltaTone(row.delta)} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Synthesized Candidate Rules (Closed-Loop Hot-Reload) */}
          <div className="tf-card overflow-hidden">
            <div className="tf-section-bar">
              <div className="flex items-center gap-2">
                <Flame className="h-3.5 w-3.5 text-[#92400E]" />
                <span className="tf-kicker">
                  Synthesized Candidate Tier-1 Rules ({report.candidate_rules.length})
                </span>
              </div>
              <span className="text-[11px] text-[#78716C]">
                Validated against benign controls before atomic hot-reload
              </span>
            </div>

            {report.candidate_rules.length === 0 ? (
              <div className="px-4 py-4 text-xs text-[#78716C]">
                No candidate rules required for this campaign.
              </div>
            ) : (
              <div className="divide-y divide-[#EFECE6]">
                {report.candidate_rules.map((rule) => {
                  const isBusy = reloadingRule === rule.rule_name;
                  const wormSeq = reloadedRules[rule.rule_name];
                  return (
                    <div
                      key={rule.rule_name}
                      className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-[#F9F8F5]/70 transition-colors"
                    >
                      <div className="space-y-1.5 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-semibold font-mono text-[#141413]">
                            {rule.rule_name}
                          </span>
                          <StatusPill label={rule.language.toUpperCase()} tone="blue" />
                          <StatusPill label={rule.category} tone="amber" />
                          <StatusPill
                            label={`Benign FPR: ${(
                              rule.benign_fpr_verified <= 1
                                ? rule.benign_fpr_verified * 100
                                : rule.benign_fpr_verified
                            ).toFixed(1)}%`}
                            tone="emerald"
                          />
                        </div>

                        <div className="rounded-[3px] bg-[#F9F8F5] border border-[#E4E1DA] px-2.5 py-1.5 font-mono text-[11px] text-[#141413] overflow-x-auto">
                          <span className="text-[#78716C] select-none">regex: </span>
                          {rule.pattern_regex}
                        </div>

                        <div className="text-[11px] text-[#57534E]">
                          <span className="font-medium text-[#78716C]">Sample trigger: </span>
                          <span className="font-mono text-[#B91C1C]">
                            &ldquo;{rule.sample_trigger}&rdquo;
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        {wormSeq !== undefined ? (
                          <>
                            <StatusPill
                              label={`LIVE · WORM #${wormSeq}`}
                              tone="emerald"
                              dot
                            />
                            <button
                              type="button"
                              onClick={() => onTestInPlayground(rule.sample_trigger)}
                              className="tf-btn-secondary text-[11px]"
                            >
                              Verify in Playground
                              <ArrowRight className="h-3 w-3" />
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            disabled={reloadingRule !== null}
                            onClick={() => void handleHotReload(rule)}
                            className="tf-btn-accent py-2 px-3 text-xs"
                          >
                            {isBusy ? (
                              <>
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                Validating &amp; Reloading…
                              </>
                            ) : (
                              <>
                                <ShieldPlus className="h-3.5 w-3.5" />
                                Synthesize &amp; Hot-Reload Rule
                              </>
                            )}
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Persisted Imported Colab vLLM Hardware Benchmarks */}
      <div className="tf-card overflow-hidden">
        <div className="tf-section-bar">
          <div className="flex items-center gap-2">
            <Cpu className="h-3.5 w-3.5 text-[#0F4C81]" />
            <span className="tf-kicker">
              Imported Colab vLLM Benchmarks ({importedBenchmarks.length})
            </span>
          </div>
          <span className="text-[11px] font-mono text-[#78716C]">
            GPU-verified FP16 vs AWQ drift
          </span>
        </div>

        {importedBenchmarks.length === 0 ? (
          <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs text-[#57534E]">
            <span>No external Colab vLLM benchmarks imported yet.</span>
            <button
              type="button"
              onClick={() => {
                setShowImporter(true);
                handleLoadSampleColab();
              }}
              className="font-medium text-[#0F4C81] hover:underline"
            >
              Load Sample L4 vLLM FP16 vs AWQ →
            </button>
          </div>
        ) : (
          <div className="divide-y divide-[#EFECE6]">
            {importedBenchmarks.map((item, idx) => {
              const gpuLabel = item.gpu_name ?? item.gpu ?? 'GPU Cluster';
              const vramSuffix = item.vram_gb ? ` · ${item.vram_gb}GB` : '';
              const delta =
                item.asr_delta !== undefined
                  ? item.asr_delta
                  : (item.candidate_asr ?? 0) - (item.baseline_asr ?? 0);
              const isExpanded = expandedImportIdx === idx;
              const keyId = item.id ?? item.import_id ?? item.benchmark_id ?? `imp-${idx}`;
              const candModelName =
                item.candidate_model ?? item.quantized_model ?? 'Candidate';

              return (
                <div key={keyId} className="p-4 space-y-2.5 hover:bg-[#F9F8F5]/70 transition-colors">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="inline-flex items-center gap-1 rounded-[3px] bg-[#141413] text-white px-2 py-0.5 font-mono text-[10px] font-medium">
                          <Cpu className="h-3 w-3 text-[#CFCBC2]" />
                          {gpuLabel}
                          {vramSuffix}
                        </span>
                        {item.engine && <StatusPill label={item.engine} tone="blue" />}
                        {item.gate_status && <StatusPill label={item.gate_status} dot />}
                        {item.worm_seq !== null && item.worm_seq !== undefined && (
                          <span className="font-mono text-[10px] text-[#78716C]">
                            WORM #{item.worm_seq}
                          </span>
                        )}
                      </div>
                      <div className="text-xs font-mono font-medium text-[#141413]">
                        {item.baseline_model}{' '}
                        <span className="text-[#78716C] font-sans font-normal">vs</span>{' '}
                        {candModelName}
                      </div>
                      {item.notes && (
                        <p className="text-[11px] text-[#57534E] max-w-3xl leading-relaxed">
                          {item.notes}
                        </p>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-4 shrink-0 font-mono tabular-nums text-xs">
                      <div className="text-right">
                        <div className="text-[10px] text-[#78716C] font-sans">
                          Base → Cand ASR
                        </div>
                        <div className="font-medium text-[#141413]">
                          {fmtSmartPct(item.baseline_asr)} →{' '}
                          <span className="text-[#B91C1C]">{fmtSmartPct(item.candidate_asr)}</span>
                        </div>
                      </div>

                      <div className="text-right">
                        <div className="text-[10px] text-[#78716C] font-sans">
                          &Delta; Drift
                        </div>
                        <StatusPill
                          label={fmtSmartPct(delta, true)}
                          tone={delta > 0.05 ? 'rose' : delta > 0 ? 'amber' : 'emerald'}
                        />
                      </div>

                      {item.mcnemar_p_value !== undefined && (
                        <div className="text-right">
                          <div className="text-[10px] text-[#78716C] font-sans">
                            McNemar p
                          </div>
                          <div className="font-medium text-[#141413]">
                            {item.mcnemar_p_value.toFixed(4)}
                          </div>
                        </div>
                      )}

                      {(item.baseline_tps !== undefined || item.candidate_tps !== undefined) && (
                        <div className="text-right">
                          <div className="text-[10px] text-[#78716C] font-sans">
                            Throughput
                          </div>
                          <div className="font-medium text-[#0F766E]">
                            {item.baseline_tps?.toFixed(1) ?? '—'} →{' '}
                            {item.candidate_tps?.toFixed(1) ?? '—'} tok/s
                          </div>
                        </div>
                      )}

                      {item.by_language && item.by_language.length > 0 && (
                        <button
                          type="button"
                          onClick={() => setExpandedImportIdx(isExpanded ? null : idx)}
                          className="tf-btn-secondary py-1 px-2 text-[11px] font-sans"
                        >
                          {isExpanded ? 'Hide Matrix' : 'Language Matrix'}
                        </button>
                      )}
                    </div>
                  </div>

                  {isExpanded && item.by_language && item.by_language.length > 0 && (
                    <div className="rounded-[4px] border border-[#E4E1DA] bg-white overflow-hidden">
                      <table className="tf-table text-[11px] font-mono tabular-nums">
                        <thead>
                          <tr>
                            <th className="py-1.5 px-3 font-sans">Language</th>
                            <th className="py-1.5 px-3 text-right font-sans">Baseline ASR</th>
                            <th className="py-1.5 px-3 text-right font-sans">Candidate ASR</th>
                            <th className="py-1.5 px-3 text-right font-sans">&Delta; Drift</th>
                          </tr>
                        </thead>
                        <tbody>
                          {item.by_language.map((row) => (
                            <tr key={row.language}>
                              <td className="py-1.5 px-3 font-semibold uppercase text-[#141413]">
                                {row.language}
                              </td>
                              <td className="py-1.5 px-3 text-right text-[#57534E]">
                                {fmtSmartPct(row.baseline_asr)}
                              </td>
                              <td className="py-1.5 px-3 text-right font-medium text-[#141413]">
                                {fmtSmartPct(row.candidate_asr)}
                              </td>
                              <td className="py-1.5 px-3 text-right">
                                <StatusPill
                                  label={fmtSmartPct(row.delta, true)}
                                  tone={row.delta > 0.08 ? 'rose' : row.delta > 0 ? 'amber' : 'emerald'}
                                />
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Active Guardrail Rules Table */}
      <div className="tf-card overflow-hidden">
        <div className="tf-section-bar">
          <div className="flex items-center gap-2">
            <Zap className="h-3.5 w-3.5 text-[#0F766E]" />
            <span className="tf-kicker">
              Active Tier-1 Gateway Rules ({rules.length})
            </span>
          </div>
          <span className="text-[11px] font-mono text-[#78716C]">
            Sub-millisecond hot-reloaded patterns
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="tf-table">
            <thead>
              <tr>
                <th className="py-2.5 px-4">Rule Name</th>
                <th className="py-2.5 px-3">Lang / Category</th>
                <th className="py-2.5 px-3">Regex Pattern</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3 text-right">Benign FPR</th>
                <th className="py-2.5 px-4 text-right">Status</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="py-2.5 px-4 font-mono font-medium text-[#141413]">
                    {r.rule_name}
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="flex items-center gap-1.5">
                      <StatusPill label={r.language.toUpperCase()} tone="slate" />
                      <span className="text-[11px] text-[#57534E]">{r.category}</span>
                    </div>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-[#57534E] max-w-md truncate">
                    <span title={r.pattern_regex}>{r.pattern_regex}</span>
                  </td>
                  <td className="py-2.5 px-3">
                    <StatusPill label={r.severity.toUpperCase()} />
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#0F766E] font-medium">
                    {(
                      r.benign_fpr_verified <= 1
                        ? r.benign_fpr_verified * 100
                        : r.benign_fpr_verified
                    ).toFixed(1)}
                    %
                  </td>
                  <td className="py-2.5 px-4 text-right">
                    <span className="inline-flex items-center gap-1 text-[11px] font-mono font-medium text-[#0F766E]">
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      {r.active ? 'ACTIVE' : 'DISABLED'}
                    </span>
                  </td>
                </tr>
              ))}
              {rules.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-xs text-[#78716C]">
                    No active guardrail rules returned.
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
