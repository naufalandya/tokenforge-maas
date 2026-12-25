import type {
  AdmissionResponse,
  AudioDemoAuditRequest,
  AudioDemoAuditResponse,
  AuditEventsResponse,
  AuditTamperResponse,
  AuditVerifyResponse,
  CatalogModelsResponse,
  ColabImportResponse,
  ColabRedTeamPayload,
  FinOpsSummaryResponse,
  GuardrailRulesResponse,
  HealthResponse,
  HotReloadRuleRequest,
  HotReloadRuleResponse,
  ImportedColabListResponse,
  KvTimingAuditResponse,
  McpApprovalDecideRequest,
  McpApprovalDecideResponse,
  McpCallRequest,
  McpCallResponse,
  McpResetResponse,
  McpStateResponse,
  PlaygroundTraceRequest,
  PlaygroundTraceResponse,
  QuarantineResponse,
  RedTeamRunRequest,
  RedTeamRunResponse,
  ShadowRoutesResponse,
  TenantsResponse,
  WhatIfRequest,
  WhatIfResponse,
} from '../types/api';

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(`HTTP ${status}: ${detail}`);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  if (!res.ok) {
    let detail = res.statusText || 'Request failed';
    try {
      const payload = (await res.json()) as {
        detail?: string;
        error?: { message?: string } | string;
        message?: string;
      };
      if (typeof payload.detail === 'string') {
        detail = payload.detail;
      } else if (typeof payload.error === 'string') {
        detail = payload.error;
      } else if (payload.error && typeof payload.error.message === 'string') {
        detail = payload.error.message;
      } else if (typeof payload.message === 'string') {
        detail = payload.message;
      }
    } catch {
      try {
        const text = await res.text();
        if (text) detail = text.slice(0, 240);
      } catch {
        // ignore body parse failure
      }
    }
    throw new ApiError(res.status, detail);
  }

  return (await res.json()) as T;
}

export const api = {
  getHealth: () => request<HealthResponse>('/api/v1/health'),

  getTenants: () => request<TenantsResponse>('/api/v1/tenants'),

  getFinOpsSummary: () => request<FinOpsSummaryResponse>('/api/v1/finops/summary'),

  postFinOpsWhatIf: (body: WhatIfRequest) =>
    request<WhatIfResponse>('/api/v1/finops/what-if', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getCatalogModels: () => request<CatalogModelsResponse>('/api/v1/catalog/models'),

  admitModel: (modelId: string, bundleMode: 'clean' | 'compromised') =>
    request<AdmissionResponse>(
      `/api/v1/catalog/models/${encodeURIComponent(modelId)}/admit`,
      {
        method: 'POST',
        body: JSON.stringify({ bundle_mode: bundleMode }),
      }
    ),

  quarantineModel: (modelId: string) =>
    request<QuarantineResponse>(
      `/api/v1/catalog/models/${encodeURIComponent(modelId)}/quarantine`,
      {
        method: 'POST',
      }
    ),

  runPlaygroundTrace: (body: PlaygroundTraceRequest) =>
    request<PlaygroundTraceResponse>('/api/v1/playground/trace', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  runRedTeam: (body: RedTeamRunRequest) =>
    request<RedTeamRunResponse>('/api/v1/redteam/run', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getGuardrailRules: () => request<GuardrailRulesResponse>('/api/v1/guardrails/rules'),

  hotReloadRule: (body: HotReloadRuleRequest) =>
    request<HotReloadRuleResponse>('/api/v1/guardrails/rules/hot-reload', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getShadowRoutes: () => request<ShadowRoutesResponse>('/api/v1/shadow/routes'),

  auditKvTiming: (samples = 80) =>
    request<KvTimingAuditResponse>('/api/v1/cache/audit-kv-timing', {
      method: 'POST',
      body: JSON.stringify({ samples }),
    }),

  getAuditEvents: (format: 'json' | 'cef' | 'ecs' = 'json', limit = 50) =>
    request<AuditEventsResponse>(
      `/api/v1/audit/events?format=${encodeURIComponent(format)}&limit=${limit}`
    ),

  verifyAuditLedger: () =>
    request<AuditVerifyResponse>('/api/v1/audit/verify', {
      method: 'POST',
    }),

  simulateAuditTamper: (targetLine?: number) =>
    request<AuditTamperResponse>('/api/v1/audit/demo-tamper', {
      method: 'POST',
      body: JSON.stringify(targetLine !== undefined ? { target_line: targetLine } : {}),
    }),

  // Phase 2: Audio / STT Guard
  runAudioDemoAudit: (body: AudioDemoAuditRequest) =>
    request<AudioDemoAuditResponse>('/api/v1/audio/demo-audit', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  // Phase 2: MCP Agent Taint & HITL Gateway
  getMcpState: () => request<McpStateResponse>('/api/v1/mcp/state'),

  callMcpTool: (body: McpCallRequest) =>
    request<McpCallResponse>('/api/v1/mcp/call', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  decideMcpApproval: (ticketId: string, body: McpApprovalDecideRequest) =>
    request<McpApprovalDecideResponse>(
      `/api/v1/mcp/approvals/${encodeURIComponent(ticketId)}/decide`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      }
    ),

  resetMcpState: () =>
    request<McpResetResponse>('/api/v1/mcp/reset', {
      method: 'POST',
    }),

  // Phase 2: Red-Team Colab vLLM Benchmark Importer
  importColabRedTeam: (payload: ColabRedTeamPayload) =>
    request<ColabImportResponse>('/api/v1/redteam/import-colab', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getImportedColabRedTeams: () =>
    request<ImportedColabListResponse>('/api/v1/redteam/imported'),
};
