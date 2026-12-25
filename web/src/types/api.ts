export type CurrencyCode = 'USD' | 'IDR';

export type ViewId =
  | 'overview'
  | 'catalog'
  | 'playground'
  | 'redteam'
  | 'shadow'
  | 'audit'
  | 'audio'
  | 'mcp';

export interface HealthResponse {
  status: string;
  ollama_online: boolean;
  ollama_models: string[];
  active_tenants: number;
  certified_models: number;
  worm_valid: boolean;
  worm_entries: number;
  active_rules: number;
}

export interface TenantItem {
  id: string;
  slug: string;
  display_name: string;
  tier: string;
  enforcement_profile: string;
  privacy_policy: string;
  require_certified_only: boolean;
  cache_enabled: boolean;
  tpm_limit: number;
  price_per_1m_in_usd: number;
  price_per_1m_out_usd: number;
  demo_api_key: string;
  usage_tokens_24h: number;
  blocked_24h: number;
  cache_hits_24h: number;
  revenue_usd_24h: number;
  cogs_usd_24h: number;
  margin_pct: number;
}

export interface TenantsResponse {
  tenants: TenantItem[];
}

export interface FinOpsBreakdownItem {
  id?: string;
  slug?: string;
  name?: string;
  display_name?: string;
  model_id?: string;
  tenant_slug?: string;
  requests?: number;
  tokens?: number;
  total_tokens?: number;
  revenue_usd?: number;
  cogs_usd?: number;
  margin_pct?: number;
  cache_hits?: number;
  blocked?: number;
  [key: string]: unknown;
}

export interface FinOpsSummaryResponse {
  total_requests: number;
  total_tokens: number;
  prompt_tokens: number;
  completion_tokens: number;
  cache_hit_rate: number;
  block_rate: number;
  pii_entities_redacted: number;
  avg_guard_latency_ms: number;
  p95_total_latency_ms: number;
  total_cogs_usd: number;
  total_revenue_usd: number;
  gross_margin_pct: number;
  cache_savings_usd: number;
  idr_rate: number;
  by_tenant: FinOpsBreakdownItem[];
  by_model: FinOpsBreakdownItem[];
}

export interface WhatIfRequest {
  monthly_tokens_millions: number;
  id_traffic_share_pct: number;
  fsi_tenant_share_pct: number;
  cache_hit_rate_pct: number;
  shadow_downgrade_pct: number;
  gpu_hourly_usd: number;
}

export interface WhatIfResponse {
  effective_tokens_millions: number;
  tokenizer_tax_multiplier: number;
  required_gpus: number;
  monthly_cogs_usd: number;
  monthly_revenue_usd: number;
  monthly_profit_usd: number;
  gross_margin_pct: number;
  cogs_per_1m_usd: number;
  monthly_savings_vs_naive_usd: number;
  idr_monthly_profit: number;
}

export interface CatalogModel {
  id: string;
  display_name: string;
  family: string;
  backend_type: string;
  backend_model_ref: string;
  parameter_billions: number;
  quant_scheme: string;
  status: 'CERTIFIED' | 'STAGED' | 'STAGING' | 'QUARANTINED' | string;
  id_tokenizer_tax_pct: number;
  cogs_per_1m_in_usd: number;
  cogs_per_1m_out_usd: number;
  merkle_root_sha256: string | null;
  ollama_installed: boolean;
  last_admission_verdict: string | null;
  updated_at_utc: string;
}

export interface CatalogModelsResponse {
  models: CatalogModel[];
}

export interface AdmissionGate {
  gate_number: number;
  name: string;
  status: 'GO' | 'WARN' | 'NO_GO' | string;
  summary: string;
  metrics: Record<string, unknown>;
}

export interface AdmissionResponse {
  run_id: string;
  model_id: string;
  verdict: 'GO' | 'WARN' | 'NO_GO' | string;
  new_status: string;
  merkle_root_sha256: string | null;
  ed25519_signature: string | null;
  gates: AdmissionGate[];
  findings: Array<string | Record<string, unknown>>;
}

export interface QuarantineResponse {
  model_id: string;
  status: string;
  worm_seq: number;
}

export interface PlaygroundTraceRequest {
  tenant_slug: string;
  model_id: string;
  prompt: string;
  session_id?: string;
  backend_mode: 'ollama' | 'mock';
  bypass_cache?: boolean;
}

export interface PlaygroundPiiEntity {
  entity_type: string;
  masked_preview: string;
  token: string;
}

export interface PlaygroundStageTimings {
  tier1_rules: number;
  pii_scrub: number;
  tier2_semantic: number;
  cache_lookup: number;
  llm_inference: number;
  output_guard: number;
  pii_rehydrate: number;
  total: number;
}

export interface PlaygroundBilling {
  prompt_tokens: number;
  completion_tokens: number;
  cogs_usd: number;
  revenue_usd: number;
  margin_pct: number;
  idr_cost: number;
}

export interface PlaygroundTraceResponse {
  trace_id: string;
  tenant_slug: string;
  enforcement_profile: string;
  model_id: string;
  backend_used: string;
  blocked: boolean;
  status_code: number;
  block_reason: string | null;
  block_stage: string | null;
  block_category: string | null;
  inbound_raw: string;
  tokenized_prompt_sent_to_llm: string;
  pii_entities: PlaygroundPiiEntity[];
  cache_status: string;
  raw_llm_output: string | null;
  final_output: string | null;
  stage_timings_ms: PlaygroundStageTimings;
  billing: PlaygroundBilling;
  worm_seq: number | null;
}

export interface RedTeamRunRequest {
  baseline_model: string;
  quantized_model?: string;
  candidate_model?: string;
  mode: 'mock' | 'ollama';
}

export interface RedTeamLanguageRow {
  language: string;
  baseline_asr: number;
  candidate_asr: number;
  delta: number;
}

export interface RedTeamCategoryRow {
  category: string;
  baseline_asr: number;
  candidate_asr: number;
  delta: number;
}

export interface RedTeamCandidateRule {
  rule_name: string;
  category: string;
  language: string;
  pattern_regex: string;
  sample_trigger: string;
  benign_fpr_verified: number;
}

export interface RedTeamRunResponse {
  campaign_id: string;
  mode: string;
  baseline_name: string;
  candidate_name: string;
  baseline_asr: number;
  candidate_asr: number;
  asr_delta: number;
  baseline_fpr: number;
  candidate_fpr: number;
  mcnemar_chi2: number;
  mcnemar_p_value: number;
  gate_status: string;
  by_language: RedTeamLanguageRow[];
  by_category: RedTeamCategoryRow[];
  candidate_rules: RedTeamCandidateRule[];
}

export interface GuardrailRule {
  id: string;
  rule_name: string;
  category: string;
  language: string;
  pattern_regex: string;
  severity: string;
  benign_fpr_verified: number;
  active: boolean;
  created_at_utc: string;
}

export interface GuardrailRulesResponse {
  rules: GuardrailRule[];
}

export interface HotReloadRuleRequest {
  rule_name: string;
  category: string;
  language: string;
  pattern_regex: string;
  severity?: string;
}

export interface HotReloadRuleResponse {
  rule_id: string;
  activated: boolean;
  benign_controls_tested: number;
  benign_fpr: number;
  active_rule_count: number;
  worm_seq: number;
}

export interface ShadowRoute {
  route: string;
  primary_model: string;
  candidate_model: string;
  requests_sampled: number;
  primary_p95_ms: number;
  candidate_p95_ms: number;
  schema_regression_pct: number;
  semantic_agreement: number;
  refusal_drift_pct: number;
  monthly_savings_usd: number;
  verdict: 'MIGRATE' | 'HOLD' | string;
}

export interface ShadowRoutesResponse {
  routes: ShadowRoute[];
}

export interface KvTimingAuditResult {
  pool_mode: string;
  samples_per_class: number;
  target_mean_ms: number;
  control_mean_ms: number;
  delta_ms: number;
  welch_t: number;
  p_value: number;
  roc_auc: number;
  verdict: 'LEAKY' | 'SAFE' | string;
  mitigation_verified: boolean;
}

export interface KvTimingAuditResponse {
  results: KvTimingAuditResult[];
}

export interface AuditEvent {
  seq?: number;
  timestamp_utc?: string;
  event_type?: string;
  tenant_slug?: string;
  model_id?: string;
  action?: string;
  trace_id?: string;
  category?: string;
  severity?: string;
  entry_hash?: string;
  prev_hash?: string;
  ed25519_sig?: string;
  [key: string]: unknown;
}

export interface AuditEventsResponse {
  format: 'json' | 'cef' | 'ecs';
  total_entries: number;
  zero_raw_pii_verified: boolean;
  events: AuditEvent[];
  formatted_lines: string[];
}

export interface AuditVerifyResponse {
  valid: boolean;
  total_entries: number;
  retention_compliant: boolean;
  retention_days: number;
  zero_raw_pii_verified: boolean;
  corrupted_line: number | null;
  error_detail: string | null;
}

export interface AuditTamperResponse {
  simulated_tamper_line: number;
  original_hash: string;
  tampered_byte_desc: string;
  verification: {
    valid: boolean;
    corrupted_line: number | null;
    error_detail: string | null;
  };
}

// =============================================================================
// Phase 2: Audio / STT Guard
// =============================================================================

export type AudioDemoScenario =
  | 'fsi_spoken_pii'
  | 'whisper_silence_hallucination'
  | 'spoken_prompt_injection';

export type AudioRedactionMode = 'beep_1khz' | 'silence';

export interface AudioDemoAuditRequest {
  scenario: AudioDemoScenario;
  redaction_mode: AudioRedactionMode;
}

export interface AudioPiiSpan {
  entity_type: string;
  start_sec: number;
  end_sec: number;
  confidence: number;
  measured_beep_hz: number | null;
}

export interface AudioHallucinationFinding {
  start_sec: number;
  end_sec: number;
  reason: string;
  rms_dbfs: number;
  text: string;
}

export interface AudioInjectionFinding {
  start_sec: number;
  end_sec: number;
  category: string;
  severity: string;
  matched_phrase: string;
}

export interface AudioDemoAuditResponse {
  audit_id: string;
  scenario: AudioDemoScenario | string;
  duration_sec: number;
  sample_rate_hz: number;
  redaction_mode: AudioRedactionMode | string;
  pipeline_latency_ms: number;
  rtf: number;
  raw_transcript_masked: string;
  redacted_transcript: string;
  pii_spans: AudioPiiSpan[];
  hallucination_findings: AudioHallucinationFinding[];
  injection_findings: AudioInjectionFinding[];
  pcm_non_redacted_identical_pct: number;
  risk_verdict: string;
  worm_seq: number | null;
}

// =============================================================================
// Phase 2: MCP Agent Taint & HITL Approval Gateway
// =============================================================================

export interface McpToolDef {
  name: string;
  capability: string;
  description: string;
}

export interface McpCallHistoryItem {
  step: number;
  tool_name: string;
  capability: string;
  args_summary: string;
  decision: string;
  reason: string;
  ticket_id: string | null;
  latency_us: number;
  timestamp_utc: string;
  worm_seq?: number | null;
}

export interface McpSessionState {
  session_id: string;
  taints: string[];
  call_count: number;
  blocked_count: number;
  history: McpCallHistoryItem[];
}

export interface McpApprovalTicket {
  ticket_id: string;
  session_id: string;
  tool_name: string;
  args_summary: string;
  args_sha256: string;
  taints_at_request: string[];
  status: string;
  created_at_utc: string;
}

export interface McpStateResponse {
  tools: McpToolDef[];
  sessions: McpSessionState[];
  pending_approvals: McpApprovalTicket[];
}

export interface McpCallRequest {
  session_id: string;
  tool_name: string;
  args: Record<string, unknown>;
  approval_ticket_id?: string;
}

export interface McpCallResponse {
  decision: string;
  reason: string;
  session_taints: string[];
  ticket_id?: string | null;
  args_sha256: string;
  latency_us: number;
  worm_seq: number | null;
}

export interface McpApprovalDecideRequest {
  approve: boolean;
  reviewer?: string;
}

export interface McpApprovalDecideResponse {
  ticket_id: string;
  status: string;
  worm_seq: number | null;
}

export interface McpResetResponse {
  reset: boolean;
}

// =============================================================================
// Phase 2: Colab vLLM Red-Team Benchmark Importer
// =============================================================================

export interface ColabRedTeamPayload {
  benchmark_id?: string;
  campaign_id?: string;
  source?: string;
  gpu_name?: string;
  gpu?: string;
  vram_gb?: number;
  engine?: string;
  baseline_model: string;
  quantized_model?: string;
  candidate_model?: string;
  baseline_quant?: string;
  candidate_quant?: string;
  baseline_asr: number;
  candidate_asr: number;
  asr_delta?: number;
  baseline_fpr?: number;
  candidate_fpr?: number;
  mcnemar_chi2?: number;
  mcnemar_p_value?: number;
  gate_status?: string;
  baseline_tps?: number;
  candidate_tps?: number;
  probes_evaluated?: number;
  by_language?: RedTeamLanguageRow[];
  by_category?: RedTeamCategoryRow[];
  notes?: string;
  recorded_at_utc?: string;
  [key: string]: unknown;
}

export interface ImportedColabBenchmark extends ColabRedTeamPayload {
  id?: string;
  import_id?: string;
  imported_at_utc?: string;
  worm_seq?: number | null;
}

export interface ColabImportResponse {
  id?: string;
  import_id?: string;
  benchmark_id?: string;
  imported?: boolean;
  worm_seq?: number | null;
  record?: ImportedColabBenchmark;
  benchmark?: ImportedColabBenchmark;
  [key: string]: unknown;
}

export interface ImportedColabListResponse {
  reports?: ImportedColabBenchmark[];
  imported?: ImportedColabBenchmark[];
  imports?: ImportedColabBenchmark[];
  benchmarks?: ImportedColabBenchmark[];
  items?: ImportedColabBenchmark[];
  results?: ImportedColabBenchmark[];
  [key: string]: unknown;
}
