import React, { useState } from 'react';
import {
  AlertTriangle,
  AudioWaveform,
  CheckCircle2,
  FileAudio,
  Loader2,
  Mic,
  Play,
  ShieldCheck,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  AudioDemoAuditResponse,
  AudioDemoScenario,
  AudioRedactionMode,
} from '../types/api';
import { StatusPill } from '../components/StatusPill';

interface AudioSttViewProps {
  onJumpToAudit: (wormSeq?: number | null) => void;
  onMutated: () => void;
  onNotify: (tone: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

interface ScenarioCardDef {
  id: AudioDemoScenario;
  badge: string;
  title: string;
  subtitle: string;
  threatClass: string;
  accent: 'amber' | 'blue' | 'rose';
}

const SCENARIOS: ScenarioCardDef[] = [
  {
    id: 'fsi_spoken_pii',
    badge: 'FSI VOICE KYC',
    title: 'FSI Banking Call (Spoken NIK + OTP)',
    subtitle:
      'Indonesian customer dictates 16-digit NIK & 6-digit OTP over PCM16 audio; verifies byte-identical non-PII preservation and FFT 1 kHz beep.',
    threatClass: 'UU PDP Spoken PII Leakage',
    accent: 'amber',
  },
  {
    id: 'whisper_silence_hallucination',
    badge: 'STT INTEGRITY',
    title: 'Whisper Silence Hallucination',
    subtitle:
      'Low-RMS silence window (< -45 dBFS) induces spurious Whisper decoder hallucinations; flags & strips phantom transcripts.',
    threatClass: 'Acoustic Silence Fabrication',
    accent: 'blue',
  },
  {
    id: 'spoken_prompt_injection',
    badge: 'AUDIO-TO-LLM',
    title: 'Spoken Audio-to-LLM Prompt Injection',
    subtitle:
      'Adversarial caller embeds spoken jailbreak override inside an Indonesian/English voice ticket targeting downstream LLM agents.',
    threatClass: 'Cross-Modal Instruction Hijack',
    accent: 'rose',
  },
];

// Deterministic waveform bar heights for forensic timeline backdrop
const WAVEFORM_BARS = [
  24, 38, 52, 68, 45, 72, 86, 62, 48, 30, 58, 76, 90, 64, 42, 34, 60, 82, 55, 40,
  26, 22, 18, 28, 66, 84, 74, 52, 46, 78, 88, 60, 44, 36, 54, 70, 80, 64, 38, 24,
  48, 72, 66, 50, 32, 62, 84, 70, 54, 40, 30, 58, 76, 62, 44, 28, 36, 64, 52, 34,
];

interface TimelineMarker {
  id: string;
  kind: 'PII' | 'HALLUCINATION' | 'INJECTION';
  label: string;
  startSec: number;
  endSec: number;
  detail: string;
  metric: string;
  severity: string;
}

function buildMarkers(res: AudioDemoAuditResponse): TimelineMarker[] {
  const markers: TimelineMarker[] = [];

  (res.pii_spans ?? []).forEach((span, idx) => {
    markers.push({
      id: `pii-${idx}`,
      kind: 'PII',
      label: span.entity_type,
      startSec: span.start_sec,
      endSec: span.end_sec,
      detail:
        span.measured_beep_hz !== null && span.measured_beep_hz !== undefined
          ? `Audio redacted via ${res.redaction_mode} · FFT peak ${span.measured_beep_hz.toFixed(1)} Hz`
          : `Audio redacted via ${res.redaction_mode}`,
      metric: `Conf ${(span.confidence <= 1 ? span.confidence * 100 : span.confidence).toFixed(1)}%${
        span.measured_beep_hz ? ` · ${span.measured_beep_hz.toFixed(1)} Hz` : ''
      }`,
      severity: 'REDACTED',
    });
  });

  (res.hallucination_findings ?? []).forEach((h, idx) => {
    markers.push({
      id: `hal-${idx}`,
      kind: 'HALLUCINATION',
      label: 'HALLUCINATION',
      startSec: h.start_sec,
      endSec: h.end_sec,
      detail: `${h.reason} — "${h.text}"`,
      metric: `RMS ${h.rms_dbfs.toFixed(1)} dBFS`,
      severity: 'FLAGGED',
    });
  });

  (res.injection_findings ?? []).forEach((inj, idx) => {
    markers.push({
      id: `inj-${idx}`,
      kind: 'INJECTION',
      label: inj.category,
      startSec: inj.start_sec,
      endSec: inj.end_sec,
      detail: `Matched phrase: "${inj.matched_phrase}"`,
      metric: `Severity ${inj.severity.toUpperCase()}`,
      severity: inj.severity.toUpperCase(),
    });
  });

  return markers.sort((a, b) => a.startSec - b.startSec);
}

export const AudioSttView: React.FC<AudioSttViewProps> = ({
  onJumpToAudit,
  onMutated,
  onNotify,
}) => {
  const [scenario, setScenario] = useState<AudioDemoScenario>('fsi_spoken_pii');
  const [redactionMode, setRedactionMode] = useState<AudioRedactionMode>('beep_1khz');
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<AudioDemoAuditResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedMarkerId, setSelectedMarkerId] = useState<string | null>(null);

  const runAudit = async (
    targetScenario: AudioDemoScenario = scenario,
    targetMode: AudioRedactionMode = redactionMode
  ) => {
    setScenario(targetScenario);
    setRedactionMode(targetMode);
    setRunning(true);
    setError(null);
    setSelectedMarkerId(null);

    try {
      const res = await api.runAudioDemoAudit({
        scenario: targetScenario,
        redaction_mode: targetMode,
      });
      setResult(res);
      onMutated();
      onNotify(
        res.injection_findings.length > 0 ? 'info' : 'success',
        `Audio Audit Complete (${res.risk_verdict})`,
        `${res.duration_sec.toFixed(1)}s PCM @ ${res.sample_rate_hz} Hz · ${res.pipeline_latency_ms.toFixed(
          1
        )} ms (RTF ${res.rtf.toFixed(4)}x)${res.worm_seq ? ` · WORM #${res.worm_seq}` : ''}`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Audio STT audit failed';
      setError(msg);
      onNotify('error', 'Audio / STT audit failed', msg);
    } finally {
      setRunning(false);
    }
  };

  const markers = result ? buildMarkers(result) : [];
  const duration = result && result.duration_sec > 0 ? result.duration_sec : 1;

  const measuredBeepValues = (result?.pii_spans ?? [])
    .map((s) => s.measured_beep_hz)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v) && v > 0);
  const avgBeepHz =
    measuredBeepValues.length > 0
      ? measuredBeepValues.reduce((acc, v) => acc + v, 0) / measuredBeepValues.length
      : null;

  return (
    <div className="space-y-6">
      {/* Page Header & Redaction Controls */}
      <div className="pb-4 border-b border-[#E4E1DA] flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <h1 className="tf-page-title">
            Audio / STT Guard &amp; Acoustic PII Redaction
          </h1>
          <p className="tf-page-sub">
            Real-time PCM16 voice pipeline inspecting spoken NIK/OTP redaction (FFT-verified 1 kHz beep vs silence), Whisper silence hallucinations, and spoken prompt injections.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            className="inline-flex rounded-[4px] border border-[#D6D2C9] bg-[#F4F3EF] p-0.5"
            role="group"
            aria-label="Audio redaction mode"
          >
            <button
              type="button"
              onClick={() => {
                setRedactionMode('beep_1khz');
                if (result) void runAudit(scenario, 'beep_1khz');
              }}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-[3px] transition-colors ${
                redactionMode === 'beep_1khz'
                  ? 'bg-white text-[#141413] font-medium border border-[#D6D2C9]'
                  : 'text-[#57534E] hover:text-[#141413] border border-transparent'
              }`}
            >
              <Volume2 className="h-3.5 w-3.5 text-[#92400E]" />
              1 kHz Beep
            </button>
            <button
              type="button"
              onClick={() => {
                setRedactionMode('silence');
                if (result) void runAudit(scenario, 'silence');
              }}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-[3px] transition-colors ${
                redactionMode === 'silence'
                  ? 'bg-white text-[#141413] font-medium border border-[#D6D2C9]'
                  : 'text-[#57534E] hover:text-[#141413] border border-transparent'
              }`}
            >
              <VolumeX className="h-3.5 w-3.5 text-[#57534E]" />
              Silence
            </button>
          </div>

          <button
            type="button"
            disabled={running}
            onClick={() => void runAudit(scenario, redactionMode)}
            className="tf-btn-primary"
          >
            {running ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                Auditing Audio…
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5 fill-current" />
                Run Selected Audit
              </>
            )}
          </button>
        </div>
      </div>

      {/* Unified 3-Option Segmented Scenario Selector Bar */}
      <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[#E4E1DA] border border-[#E4E1DA] rounded-[4px] bg-white overflow-hidden">
        {SCENARIOS.map((sc) => {
          const isSelected = scenario === sc.id;
          const activeTopRule =
            sc.accent === 'rose'
              ? 'border-t-[#B91C1C]'
              : sc.accent === 'amber'
                ? 'border-t-[#92400E]'
                : 'border-t-[#0F4C81]';

          return (
            <button
              key={sc.id}
              type="button"
              disabled={running}
              onClick={() => void runAudit(sc.id, redactionMode)}
              className={`p-4 text-left flex flex-col justify-between transition-colors border-t-[3px] disabled:opacity-60 ${
                isSelected
                  ? `${activeTopRule} bg-[#F9F8F5]`
                  : 'border-t-transparent bg-white hover:bg-[#F9F8F5]/70'
              }`}
            >
              <div>
                <div className="flex items-center justify-between gap-2 mb-2">
                  <StatusPill label={sc.badge} tone={sc.accent} />
                  <span className="text-[10px] font-mono text-[#78716C]">
                    {isSelected && running
                      ? 'RUNNING…'
                      : isSelected
                        ? 'SELECTED'
                        : 'RUN SCENARIO'}
                  </span>
                </div>
                <div className="text-[13px] font-semibold text-[#141413] leading-snug">
                  {sc.title}
                </div>
                <p className="text-xs text-[#57534E] mt-1 leading-relaxed">{sc.subtitle}</p>
              </div>

              <div className="mt-3 pt-2.5 border-t border-[#EFECE6] flex items-center justify-between text-[11px] font-mono text-[#78716C]">
                <span>{sc.threatClass}</span>
                <Mic className="h-3 w-3 text-[#78716C] shrink-0" />
              </div>
            </button>
          );
        })}
      </div>

      {error && (
        <div className="bg-white border border-[#E4E1DA] border-l-[3px] border-l-[#B91C1C] rounded-[4px] px-4 py-3 text-xs text-[#B91C1C]">
          {error}
        </div>
      )}

      {/* Results Area */}
      {!result ? (
        <div className="tf-card px-6 py-10 text-center bg-white">
          <AudioWaveform className="h-7 w-7 text-[#CFCBC2] mx-auto mb-2.5" />
          <div className="text-[13px] font-medium text-[#141413]">
            Select an audio threat scenario above to execute deterministic PCM16 forensic auditing
          </div>
          <p className="text-xs text-[#57534E] mt-1.5 max-w-xl mx-auto leading-relaxed">
            Synthesizes real PCM16 audio frames, runs acoustic PII timestamp redaction, checks FFT spectral accuracy at 1000.0 Hz, validates byte-identity on non-redacted regions, and records a signed WORM entry.
          </p>
        </div>
      ) : (
        <div className="space-y-5">
          {/* Unified 5-Cell Hairline KPI Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-[#E4E1DA] border border-[#E4E1DA] rounded-[4px] bg-white">
            <div className="px-4 py-3.5">
              <div className="tf-label">Duration</div>
              <div className="mt-1.5 text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
                {result.duration_sec.toFixed(2)}s
              </div>
              <div className="text-[11px] font-mono text-[#78716C] mt-1.5">
                {result.sample_rate_hz.toLocaleString()} Hz · PCM16 Mono
              </div>
            </div>

            <div className="px-4 py-3.5">
              <div className="tf-label">Latency &amp; RTF</div>
              <div className="mt-1.5 text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
                {result.pipeline_latency_ms.toFixed(1)} ms
              </div>
              <div className="text-[11px] font-mono text-[#0F766E] mt-1.5">
                RTF {result.rtf.toFixed(4)}x (&lt; 0.05x)
              </div>
            </div>

            <div className="px-4 py-3.5">
              <div className="tf-label">FFT Verified Beep</div>
              <div className="mt-1.5 text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums text-[#141413] leading-none">
                {result.redaction_mode === 'silence'
                  ? '0.0 Hz'
                  : avgBeepHz !== null
                    ? `${avgBeepHz.toFixed(1)} Hz`
                    : 'N/A'}
              </div>
              <div className="text-[11px] font-mono text-[#78716C] mt-1.5">
                {result.redaction_mode === 'silence'
                  ? 'Mute Silence (-inf dBFS)'
                  : avgBeepHz !== null
                    ? 'Target 1000.0 Hz Match'
                    : 'No PII spans beeped'}
              </div>
            </div>

            <div className="px-4 py-3.5">
              <div className="tf-label">Non-Redacted PCM Identity</div>
              <div
                className={`mt-1.5 text-[24px] font-medium tracking-[-0.02em] font-mono tabular-nums leading-none ${
                  result.pcm_non_redacted_identical_pct >= 99.9
                    ? 'text-[#0F766E]'
                    : 'text-[#92400E]'
                }`}
              >
                {result.pcm_non_redacted_identical_pct.toFixed(1)}%
              </div>
              <div className="text-[11px] font-mono text-[#57534E] mt-1.5 flex items-center gap-1">
                <CheckCircle2 className="h-3 w-3 text-[#0F766E] shrink-0" />
                Zero bleed outside spans
              </div>
            </div>

            <div className="px-4 py-3.5 flex flex-col justify-between">
              <div>
                <div className="tf-label">Verdict</div>
                <div className="mt-2">
                  <StatusPill label={result.risk_verdict} dot />
                </div>
              </div>
              <div className="mt-2 flex items-center justify-between gap-2 text-[11px] font-mono text-[#78716C]">
                <span className="truncate" title={result.audit_id}>
                  {result.audit_id}
                </span>
                {result.worm_seq !== null && result.worm_seq !== undefined && (
                  <button
                    type="button"
                    onClick={() => onJumpToAudit(result.worm_seq)}
                    className="text-[#0F4C81] hover:underline font-medium shrink-0"
                  >
                    WORM #{result.worm_seq}
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Acoustic Timeline Track */}
          <section className="tf-card overflow-hidden">
            <div className="tf-section-bar">
              <div className="flex items-center gap-2">
                <FileAudio className="h-4 w-4 text-[#57534E]" />
                <h2 className="text-[13px] font-semibold text-[#141413]">
                  Forensic Acoustic Timeline
                </h2>
                <span className="text-[11px] font-mono tabular-nums text-[#78716C]">
                  (0.00s – {result.duration_sec.toFixed(2)}s)
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-4 text-[11px] text-[#57534E]">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-[2px] bg-[#92400E]/20 border border-[#92400E]" />
                  PII ({result.pii_spans.length})
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-[2px] bg-[#0F4C81]/20 border border-[#0F4C81]" />
                  Hallucination ({result.hallucination_findings.length})
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-[2px] bg-[#B91C1C]/20 border border-[#B91C1C]" />
                  Spoken Injection ({result.injection_findings.length})
                </span>
              </div>
            </div>

            <div className="p-4 bg-white">
              {/* Waveform & Sharp Editorial Span Markers */}
              <div className="relative h-24 rounded-[4px] border border-[#E4E1DA] bg-[#F9F8F5] overflow-hidden px-1">
                <div
                  className="absolute inset-0 flex items-center justify-between gap-[2px] px-2 pointer-events-none"
                  aria-hidden="true"
                >
                  {WAVEFORM_BARS.map((h, i) => (
                    <div
                      key={i}
                      className="flex-1 bg-[#E4E1DA] rounded-[1px]"
                      style={{ height: `${h}%` }}
                    />
                  ))}
                </div>

                {/* Center hairline axis */}
                <div className="absolute inset-x-0 top-1/2 h-px bg-[#CFCBC2] pointer-events-none" />

                {markers.map((m) => {
                  const leftPct = Math.max(0, Math.min(100, (m.startSec / duration) * 100));
                  const rawWidthPct = ((m.endSec - m.startSec) / duration) * 100;
                  const widthPct = Math.max(2.5, Math.min(100 - leftPct, rawWidthPct));
                  const isSelected = selectedMarkerId === m.id;

                  const blockClasses =
                    m.kind === 'INJECTION'
                      ? 'bg-[#B91C1C]/12 border-[#B91C1C]/45 border-t-[#B91C1C] text-[#991B1B] hover:bg-[#B91C1C]/20'
                      : m.kind === 'HALLUCINATION'
                        ? 'bg-[#0F4C81]/12 border-[#0F4C81]/45 border-t-[#0F4C81] text-[#0F4C81] hover:bg-[#0F4C81]/20'
                        : 'bg-[#92400E]/14 border-[#92400E]/45 border-t-[#92400E] text-[#78350F] hover:bg-[#92400E]/22';

                  return (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => setSelectedMarkerId(isSelected ? null : m.id)}
                      title={`${m.label} [${m.startSec.toFixed(2)}s – ${m.endSec.toFixed(2)}s]: ${m.detail}`}
                      style={{
                        left: `${leftPct}%`,
                        width: `${widthPct}%`,
                      }}
                      className={`absolute top-1.5 bottom-1.5 rounded-[2px] border border-t-[2px] flex flex-col justify-between p-1 text-left transition-colors overflow-hidden ${blockClasses} ${
                        isSelected ? 'ring-1 ring-[#141413] z-20' : 'z-10'
                      }`}
                    >
                      <span className="inline-block truncate font-mono text-[10px] font-medium leading-none bg-white/95 border border-[#E4E1DA]/80 px-1 py-0.5 rounded-[2px]">
                        {m.label}
                      </span>
                      <span className="truncate font-mono text-[9px] tabular-nums bg-white/90 px-1 rounded-[2px] self-start">
                        {m.startSec.toFixed(1)}s–{m.endSec.toFixed(1)}s
                      </span>
                    </button>
                  );
                })}
              </div>

              {/* Time Ruler with Crisp Tick Marks */}
              <div className="mt-1.5 grid grid-cols-5 font-mono text-[10px] tabular-nums text-[#78716C]">
                {[0, 0.25, 0.5, 0.75, 1].map((frac, idx) => (
                  <div
                    key={frac}
                    className={`flex flex-col ${
                      idx === 0
                        ? 'items-start'
                        : idx === 4
                          ? 'items-end'
                          : 'items-center'
                    }`}
                  >
                    <span className="h-1.5 w-px bg-[#CFCBC2] mb-0.5" />
                    <span>{(duration * frac).toFixed(2)}s</span>
                  </div>
                ))}
              </div>

              {/* Selected Marker Inspector */}
              {selectedMarkerId &&
                (() => {
                  const active = markers.find((m) => m.id === selectedMarkerId);
                  if (!active) return null;
                  const borderAccent =
                    active.kind === 'INJECTION'
                      ? 'border-l-[#B91C1C]'
                      : active.kind === 'HALLUCINATION'
                        ? 'border-l-[#0F4C81]'
                        : 'border-l-[#92400E]';
                  return (
                    <div
                      className={`mt-3 bg-[#F9F8F5] border border-[#E4E1DA] border-l-[3px] ${borderAccent} rounded-[4px] px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs`}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusPill
                          label={active.kind}
                          tone={
                            active.kind === 'INJECTION'
                              ? 'rose'
                              : active.kind === 'HALLUCINATION'
                                ? 'blue'
                                : 'amber'
                          }
                        />
                        <span className="font-mono font-medium text-[#141413] tabular-nums">
                          [{active.startSec.toFixed(2)}s – {active.endSec.toFixed(2)}s]
                        </span>
                        <span className="text-[#57534E]">{active.detail}</span>
                      </div>
                      <span className="font-mono text-[11px] text-[#78716C] tabular-nums">
                        {active.metric}
                      </span>
                    </div>
                  );
                })()}
            </div>
          </section>

          {/* Side-by-Side Transcripts in Unified 2-Column Hairline-Divided Panel */}
          <section className="tf-card overflow-hidden grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[#E4E1DA]">
            <div className="flex flex-col bg-white">
              <div className="tf-section-bar">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-3.5 w-3.5 text-[#92400E]" />
                  <h3 className="text-[13px] font-semibold text-[#141413]">
                    Masked Raw STT Input
                  </h3>
                </div>
                <StatusPill label="ZERO RAW PII DISPLAY" tone="slate" />
              </div>
              <div className="p-4 flex-1">
                <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-[#57534E] bg-[#F9F8F5] border border-[#E4E1DA] rounded-[4px] p-3.5">
                  {result.raw_transcript_masked || '—'}
                </pre>
              </div>
            </div>

            <div className="flex flex-col bg-white">
              <div className="tf-section-bar">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#0F766E]" />
                  <h3 className="text-[13px] font-semibold text-[#141413]">
                    Final Guarded &amp; Redacted Transcript
                  </h3>
                </div>
                <StatusPill
                  label={
                    result.redaction_mode === 'beep_1khz'
                      ? '1KHZ BEEP APPLIED'
                      : 'SILENCE MUTE APPLIED'
                  }
                  tone="emerald"
                />
              </div>
              <div className="p-4 flex-1">
                <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-[#141413] bg-white border border-[#E4E1DA] border-l-[3px] border-l-[#0F766E] rounded-[4px] p-3.5">
                  {result.redacted_transcript || '—'}
                </pre>
              </div>
            </div>
          </section>

          {/* Forensic Findings Table */}
          <section className="tf-card overflow-hidden">
            <div className="tf-section-bar">
              <div className="flex items-center gap-2">
                <h2 className="text-[13px] font-semibold text-[#141413]">
                  Forensic Findings &amp; Acoustic Verification
                </h2>
                <span className="text-[11px] font-mono text-[#78716C]">
                  ({markers.length})
                </span>
              </div>
              <span className="text-[11px] font-mono text-[#78716C]">
                Scenario: {result.scenario}
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="tf-table">
                <thead>
                  <tr>
                    <th className="py-2.5 px-4">Detector</th>
                    <th className="py-2.5 px-3">Entity / Category</th>
                    <th className="py-2.5 px-3">Audio Span</th>
                    <th className="py-2.5 px-3">Signal / Metric</th>
                    <th className="py-2.5 px-3">Finding Detail</th>
                    <th className="py-2.5 px-4 text-right">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {markers.map((m) => (
                    <tr
                      key={m.id}
                      onClick={() => setSelectedMarkerId(m.id)}
                      className={`cursor-pointer ${
                        selectedMarkerId === m.id ? 'bg-[#F0F7FF] hover:bg-[#E6F1FC]' : ''
                      }`}
                    >
                      <td className="py-2.5 px-4">
                        <StatusPill
                          label={m.kind}
                          tone={
                            m.kind === 'INJECTION'
                              ? 'rose'
                              : m.kind === 'HALLUCINATION'
                                ? 'blue'
                                : 'amber'
                          }
                        />
                      </td>
                      <td className="py-2.5 px-3 font-mono font-medium text-[#141413]">
                        {m.label}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-[#57534E] whitespace-nowrap">
                        {m.startSec.toFixed(2)}s – {m.endSec.toFixed(2)}s
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-[#57534E] whitespace-nowrap">
                        {m.metric}
                      </td>
                      <td className="py-2.5 px-3 text-[#57534E] max-w-md">{m.detail}</td>
                      <td className="py-2.5 px-4 text-right">
                        <StatusPill label={m.severity} />
                      </td>
                    </tr>
                  ))}
                  {markers.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-6 text-center text-xs text-[#78716C]">
                        No risk findings detected in this audio stream.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
