import React, { useCallback, useEffect, useState } from 'react';
import { api } from './api/client';
import type { CurrencyCode, HealthResponse, ViewId } from './types/api';
import { DEFAULT_IDR_RATE } from './utils/format';
import { HeaderBar } from './components/HeaderBar';
import { MobileNavBar, SidebarNav } from './components/SidebarNav';
import { ToastStack, type ToastMessage } from './components/Toast';
import { OverviewView } from './views/OverviewView';
import { CatalogView } from './views/CatalogView';
import { PlaygroundView } from './views/PlaygroundView';
import { RedTeamView } from './views/RedTeamView';
import { ShadowKvView } from './views/ShadowKvView';
import { AuditSiemView } from './views/AuditSiemView';
import { AudioSttView } from './views/AudioSttView';
import { McpTaintView } from './views/McpTaintView';

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<ViewId>('overview');
  const [currency, setCurrency] = useState<CurrencyCode>('USD');
  const [idrRate, setIdrRate] = useState<number>(DEFAULT_IDR_RATE);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);

  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [playgroundPrefill, setPlaygroundPrefill] = useState<string | null>(null);
  const [highlightWormSeq, setHighlightWormSeq] = useState<number | null>(null);

  const notify = useCallback(
    (tone: 'success' | 'error' | 'info', title: string, description?: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-3), { id, tone, title, description }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const fetchHealth = useCallback(async () => {
    setRefreshing(true);
    try {
      const h = await api.getHealth();
      setHealth(h);
      setHealthError(null);
    } catch (err) {
      setHealthError(err instanceof Error ? err.message : 'Backend unavailable');
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void fetchHealth();
    api
      .getFinOpsSummary()
      .then((res) => {
        if (res.idr_rate && Number.isFinite(res.idr_rate)) {
          setIdrRate(res.idr_rate);
        }
      })
      .catch(() => {
        // default fallback
      });

    const interval = window.setInterval(() => {
      void fetchHealth();
    }, 20000);
    return () => window.clearInterval(interval);
  }, [fetchHealth]);

  const handleManualRefresh = () => {
    void fetchHealth();
    setRefreshTick((t) => t + 1);
  };

  const handleMutated = useCallback(() => {
    void fetchHealth();
  }, [fetchHealth]);

  const handleJumpToAudit = useCallback((wormSeq?: number | null) => {
    setHighlightWormSeq(wormSeq ?? null);
    setActiveView('audit');
  }, []);

  const handleTestInPlayground = useCallback((prompt: string) => {
    setPlaygroundPrefill(prompt);
    setActiveView('playground');
  }, []);

  return (
    <div className="min-h-screen flex bg-white text-[#141413]">
      <SidebarNav
        activeView={activeView}
        onSelectView={setActiveView}
        health={health}
      />

      <div className="flex-1 flex flex-col min-w-0 min-h-screen">
        <HeaderBar
          activeView={activeView}
          health={health}
          healthError={healthError}
          currency={currency}
          onCurrencyChange={setCurrency}
          onRefresh={handleManualRefresh}
          refreshing={refreshing}
        />

        <MobileNavBar activeView={activeView} onSelectView={setActiveView} />

        <main className="flex-1 min-w-0 px-5 py-6 lg:px-8 lg:py-7 max-w-[1440px] w-full">
          {activeView === 'overview' && (
            <OverviewView
              currency={currency}
              refreshTick={refreshTick}
              onNotify={notify}
            />
          )}

          {activeView === 'catalog' && (
            <CatalogView
              currency={currency}
              idrRate={idrRate}
              refreshTick={refreshTick}
              onMutated={handleMutated}
              onNotify={notify}
            />
          )}

          {activeView === 'playground' && (
            <PlaygroundView
              health={health}
              currency={currency}
              idrRate={idrRate}
              prefillPrompt={playgroundPrefill}
              onClearPrefill={() => setPlaygroundPrefill(null)}
              onJumpToAudit={handleJumpToAudit}
              onMutated={handleMutated}
              onNotify={notify}
            />
          )}

          {activeView === 'redteam' && (
            <RedTeamView
              health={health}
              refreshTick={refreshTick}
              onTestInPlayground={handleTestInPlayground}
              onMutated={handleMutated}
              onNotify={notify}
            />
          )}

          {activeView === 'shadow' && (
            <ShadowKvView
              currency={currency}
              idrRate={idrRate}
              refreshTick={refreshTick}
              onNotify={notify}
            />
          )}

          {activeView === 'audit' && (
            <AuditSiemView
              refreshTick={refreshTick}
              highlightSeq={highlightWormSeq}
              onNotify={notify}
            />
          )}

          {activeView === 'audio' && (
            <AudioSttView
              onJumpToAudit={handleJumpToAudit}
              onMutated={handleMutated}
              onNotify={notify}
            />
          )}

          {activeView === 'mcp' && (
            <McpTaintView
              refreshTick={refreshTick}
              onJumpToAudit={handleJumpToAudit}
              onMutated={handleMutated}
              onNotify={notify}
            />
          )}
        </main>
      </div>

      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
};

export default App;
