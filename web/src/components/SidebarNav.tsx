import React from 'react';
import {
  Activity,
  AudioWaveform,
  Bot,
  Box,
  Crosshair,
  FileKey2,
  GitCompareArrows,
  ScanEye,
} from 'lucide-react';
import type { HealthResponse, ViewId } from '../types/api';

interface SidebarNavProps {
  activeView: ViewId;
  onSelectView: (view: ViewId) => void;
  health: HealthResponse | null;
}

interface NavItem {
  id: ViewId;
  label: string;
  shortLabel: string;
  icon: React.ComponentType<{ className?: string }>;
}

interface NavGroup {
  heading: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    heading: 'Platform',
    items: [
      { id: 'overview', label: 'Overview & FinOps', shortLabel: 'Overview', icon: Activity },
      { id: 'catalog', label: 'Model Catalog', shortLabel: 'Catalog', icon: Box },
      { id: 'playground', label: 'X-Ray Playground', shortLabel: 'Playground', icon: ScanEye },
    ],
  },
  {
    heading: 'Security & Eval',
    items: [
      { id: 'redteam', label: 'Red-Team & Drift', shortLabel: 'Red-Team', icon: Crosshair },
      { id: 'shadow', label: 'Shadow & KV-Cache', shortLabel: 'Shadow/KV', icon: GitCompareArrows },
      { id: 'audio', label: 'Audio / STT Guard', shortLabel: 'Audio/STT', icon: AudioWaveform },
      { id: 'mcp', label: 'MCP Agent Taint', shortLabel: 'MCP Taint', icon: Bot },
    ],
  },
  {
    heading: 'Compliance',
    items: [
      { id: 'audit', label: 'WORM & SIEM Audit', shortLabel: 'Audit', icon: FileKey2 },
    ],
  },
];

const ALL_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export const SidebarNav: React.FC<SidebarNavProps> = ({
  activeView,
  onSelectView,
  health,
}) => {
  return (
    <aside className="w-[232px] shrink-0 bg-[#F4F3EF] border-r border-[#E4E1DA] hidden md:flex flex-col justify-between min-h-screen sticky top-0 h-screen">
      <div className="flex flex-col min-h-0 overflow-y-auto">
        {/* Typographic Wordmark — zero fake logo boxes */}
        <div className="h-12 px-4 border-b border-[#E4E1DA] flex items-center justify-between shrink-0">
          <div className="flex items-baseline gap-2">
            <span className="text-[15px] font-semibold tracking-[-0.03em] text-[#141413]">
              TokenForge
            </span>
            <span className="font-mono text-[10px] text-[#78716C]">maas</span>
          </div>
          <span className="font-mono text-[10px] text-[#78716C]">ID</span>
        </div>

        {/* Grouped Navigation */}
        <nav className="px-2.5 py-4 space-y-5" aria-label="Primary navigation">
          {NAV_GROUPS.map((group) => (
            <div key={group.heading}>
              <div className="px-2.5 pb-1.5 text-[10px] font-mono font-medium uppercase tracking-[0.09em] text-[#78716C]">
                {group.heading}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeView === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onSelectView(item.id)}
                      aria-current={isActive ? 'page' : undefined}
                      className={`relative w-full flex items-center gap-2.5 rounded-[4px] px-2.5 py-1.5 text-left text-[13px] transition-colors duration-100 ${
                        isActive
                          ? 'bg-white text-[#141413] font-medium border border-[#E4E1DA] shadow-hairline'
                          : 'text-[#57534E] font-normal border border-transparent hover:bg-[#EAE8E1]/70 hover:text-[#141413]'
                      }`}
                    >
                      {isActive && (
                        <span
                          className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-r bg-[#141413]"
                          aria-hidden="true"
                        />
                      )}
                      <Icon
                        className={`h-3.5 w-3.5 shrink-0 ${
                          isActive ? 'text-[#141413]' : 'text-[#78716C]'
                        }`}
                      />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      </div>

      {/* Quiet Runtime Metadata Footer */}
      <div className="px-4 py-3 border-t border-[#E4E1DA] text-[11px] font-mono text-[#57534E] space-y-1.5 shrink-0">
        <div className="flex items-center justify-between">
          <span className="text-[#78716C]">endpoint</span>
          <span className="text-[#141413]">/v1/chat/*</span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-[#78716C]">guard rules</span>
          <span className="tabular-nums text-[#141413]">{health?.active_rules ?? 0}</span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-[#78716C]">worm ledger</span>
          <span className="tabular-nums text-[#0F766E]">
            {health?.worm_valid ? `${health.worm_entries} signed` : 'check'}
          </span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-[#78716C]">residency</span>
          <span className="text-[#141413]">UU PDP · 365d</span>
        </div>
      </div>
    </aside>
  );
};

export const MobileNavBar: React.FC<{
  activeView: ViewId;
  onSelectView: (view: ViewId) => void;
}> = ({ activeView, onSelectView }) => (
  <div className="md:hidden bg-[#F4F3EF] border-b border-[#E4E1DA] px-3 py-2 flex items-center gap-1 overflow-x-auto">
    {ALL_ITEMS.map((item) => {
      const isActive = activeView === item.id;
      return (
        <button
          key={item.id}
          type="button"
          onClick={() => onSelectView(item.id)}
          className={`rounded-[4px] px-2.5 py-1 text-xs whitespace-nowrap transition-colors ${
            isActive
              ? 'bg-white text-[#141413] font-medium border border-[#E4E1DA]'
              : 'text-[#57534E] hover:text-[#141413]'
          }`}
        >
          {item.shortLabel}
        </button>
      );
    })}
  </div>
);
