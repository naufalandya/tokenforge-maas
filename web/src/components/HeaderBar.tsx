import React from 'react';
import { RefreshCw } from 'lucide-react';
import type { CurrencyCode, HealthResponse, ViewId } from '../types/api';

interface HeaderBarProps {
  activeView: ViewId;
  health: HealthResponse | null;
  healthError: string | null;
  currency: CurrencyCode;
  onCurrencyChange: (currency: CurrencyCode) => void;
  onRefresh: () => void;
  refreshing: boolean;
}

const VIEW_BREADCRUMBS: Record<ViewId, { group: string; title: string }> = {
  overview: { group: 'Platform', title: 'Overview & FinOps' },
  catalog: { group: 'Platform', title: 'Model Catalog' },
  playground: { group: 'Platform', title: 'X-Ray Playground' },
  redteam: { group: 'Security & Evaluation', title: 'Red-Team & Quantization Drift' },
  shadow: { group: 'Security & Evaluation', title: 'Shadow Routing & KV-Cache' },
  audio: { group: 'Security & Evaluation', title: 'Audio / STT Guard' },
  mcp: { group: 'Security & Evaluation', title: 'MCP Agent Taint' },
  audit: { group: 'Compliance', title: 'WORM Ledger & SIEM' },
};

export const HeaderBar: React.FC<HeaderBarProps> = ({
  activeView,
  health,
  healthError,
  currency,
  onCurrencyChange,
  onRefresh,
  refreshing,
}) => {
  const crumb = VIEW_BREADCRUMBS[activeView];
  const ollamaOnline = health?.ollama_online ?? false;
  const wormValid = health?.worm_valid ?? false;
  const ollamaTooltip =
    health?.ollama_models && health.ollama_models.length > 0
      ? `Local Ollama: ${health.ollama_models.join(', ')}`
      : 'Local Ollama offline — Fast Mock active';

  return (
    <header className="sticky top-0 z-20 h-12 bg-white border-b border-[#E4E1DA] px-5 flex items-center justify-between gap-4">
      {/* Left: Clean Breadcrumb */}
      <div className="flex items-center gap-2 min-w-0 text-xs">
        <span className="md:hidden font-semibold tracking-tight text-[#141413]">
          TokenForge
        </span>
        <span className="md:hidden text-[#CFCBC2]">/</span>
        <span className="hidden sm:inline text-[#78716C]">{crumb.group}</span>
        <span className="hidden sm:inline text-[#CFCBC2]">/</span>
        <span className="font-medium text-[#141413] truncate">{crumb.title}</span>
      </div>

      {/* Right: Understated System Telemetry + Controls */}
      <div className="flex items-center gap-4 text-xs shrink-0">
        {healthError ? (
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-[#B91C1C]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#B91C1C]" />
            backend unreachable
          </span>
        ) : (
          <div className="hidden sm:flex items-center gap-4 font-mono text-[11px] text-[#57534E]">
            <span
              title={ollamaTooltip}
              className="inline-flex items-center gap-1.5"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  ollamaOnline ? 'bg-[#0F766E]' : 'bg-[#B45309]'
                }`}
              />
              <span>
                ollama {ollamaOnline ? `online (${health?.ollama_models.length ?? 0})` : 'offline'}
              </span>
            </span>

            <span className="text-[#E4E1DA]">|</span>

            <span className="hidden lg:inline">
              tenants <strong className="font-medium text-[#141413]">{health?.active_tenants ?? '—'}</strong>
            </span>

            <span className="hidden xl:inline">
              certified <strong className="font-medium text-[#141413]">{health?.certified_models ?? '—'}</strong>
            </span>

            <span
              title={`WORM ledger: ${health?.worm_entries ?? 0} signed records`}
              className="inline-flex items-center gap-1.5"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  wormValid ? 'bg-[#0F766E]' : 'bg-[#B91C1C]'
                }`}
              />
              <span>
                worm {wormValid ? 'valid' : 'alert'} ({health?.worm_entries ?? 0})
              </span>
            </span>
          </div>
        )}

        <div className="h-4 w-px bg-[#E4E1DA] hidden sm:block" />

        {/* Currency Switcher */}
        <div
          className="inline-flex rounded-[4px] border border-[#E4E1DA] bg-[#F4F3EF] p-0.5"
          role="group"
          aria-label="Currency selector"
        >
          {(['USD', 'IDR'] as const).map((code) => (
            <button
              key={code}
              type="button"
              onClick={() => onCurrencyChange(code)}
              className={`px-2 py-0.5 text-[11px] font-mono font-medium rounded-[3px] transition-colors ${
                currency === code
                  ? 'bg-white text-[#141413] shadow-hairline'
                  : 'text-[#78716C] hover:text-[#141413]'
              }`}
            >
              {code}
            </button>
          ))}
        </div>

        {/* Refresh */}
        <button
          type="button"
          onClick={onRefresh}
          disabled={refreshing}
          title="Sync control plane state"
          aria-label="Sync control plane state"
          className="inline-flex items-center justify-center h-7 w-7 rounded-[4px] border border-[#E4E1DA] bg-white text-[#57534E] hover:bg-[#F4F3EF] hover:text-[#141413] disabled:opacity-45 transition-colors"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
        </button>
      </div>
    </header>
  );
};
