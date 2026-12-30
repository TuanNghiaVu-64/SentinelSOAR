/**
 * TypeScript mirrors of the actual FastAPI backend health schemas
 * (`src/wazuh_soar/api/schemas.py`).
 */

export interface DatabaseHealth {
  status: string; // "ok" | "error"
  path_name: string;
  alerts_count: number | null;
  schema_version: number | null;
  error: string | null;
}

export type IndexerHealthStatus =
  | 'ok'
  | 'unconfigured'
  | 'unreachable'
  | 'auth_error'
  | 'tls_error'
  | 'error';

export interface IndexerHealth {
  status: IndexerHealthStatus | string;
  configured: boolean;
  cluster_name: string | null;
  version: string | null;
  alert_index: string | null;
  tls_verified: boolean | null;
  error: string | null;
}

export interface HealthResponse {
  status: 'ok' | 'degraded' | string;
  service: string;
  version: string;
  timestamp: string;
  database: DatabaseHealth;
  indexer: IndexerHealth;
}

export type ApiErrorKind =
  | 'missing_api_key'
  | 'unauthorized'
  | 'service_unavailable'
  | 'http_error'
  | 'network_error'
  | 'invalid_json';

export type ApiKeyVerificationState =
  | 'not_configured'
  | 'unverified'
  | 'verifying'
  | 'verified'
  | 'invalid_key'
  | 'backend_unconfigured'
  | 'unreachable'
  | 'error';

/**
 * TypeScript mirrors of Phase 4A/5B FastAPI alert schemas
 * (`src/wazuh_soar/api/schemas.py` & `routes/alerts.py`).
 */

export type AlertStatus = 'new' | 'acknowledged' | 'investigating' | 'closed';

export const ALERT_STATUS_OPTIONS: readonly AlertStatus[] = [
  'new',
  'acknowledged',
  'investigating',
  'closed',
] as const;

export interface AlertStatusHistoryItem {
  id: number;
  alert_identity: string;
  previous_status: string | null;
  new_status: string;
  changed_by: string;
  reason: string | null;
  changed_at: string;
}

export interface AlertSummary {
  alert_identity: string;
  index_name: string;
  doc_id: string;
  rule_id: string | null;
  rule_description: string | null;
  rule_level: number | null;
  rule_groups: string[];
  mitre_ids: string[];
  mitre_tactics: string[];
  mitre_techniques: string[];
  agent_id: string | null;
  agent_name: string | null;
  agent_ip: string | null;
  event_timestamp: string | null;
  ingestion_timestamp: string | null;
  indexed_timestamp: string | null;
  source_computer: string | null;
  event_id: string | null;
  event_record_id: string | null;
  channel: string | null;
  provider_name: string | null;
  source_image: string | null;
  target_image: string | null;
  granted_access: string | null;
  decoder_name: string | null;
  run_id?: string | null;
  source_mode?: SourceMode | null;
  source_ref_id?: string | null;
  event_fingerprint?: string | null;
  first_seen_at: string;
  last_seen_at: string;
  status: AlertStatus;
}

export interface AlertDetail extends AlertSummary {
  raw_alert: Record<string, unknown>;
  status_history: AlertStatusHistoryItem[];
}

export interface AlertListResponse {
  items: AlertSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface AlertFilters {
  min_level?: string;
  max_level?: string;
  rule_id?: string;
  rule_group?: string;
  agent_name?: string;
  source_computer?: string;
  status?: AlertStatus | '';
  mitre_id?: string;
  event_from?: string;
  event_to?: string;
  indexed_from?: string;
  indexed_to?: string;
  run_id?: string;
  source_mode?: SourceMode | '';
}

export interface AlertStatusUpdatePayload {
  status: AlertStatus;
  analyst: string;
  reason?: string | null;
}

/**
 * TypeScript mirrors of Phase 4B FastAPI incident & correlation schemas
 * (`src/wazuh_soar/api/incident_schemas.py` & `routes/incidents.py`).
 */

export type IncidentSeverity = 'low' | 'medium' | 'high' | 'critical';
export type IncidentPriority = 'p1' | 'p2' | 'p3' | 'p4';
export type IncidentStatus = 'new' | 'investigating' | 'contained' | 'resolved' | 'closed';
export type IncidentClassification =
  | 'unclassified'
  | 'true_positive'
  | 'false_positive'
  | 'benign_positive'
  | 'suspicious';

export const INCIDENT_SEVERITY_OPTIONS: readonly IncidentSeverity[] = [
  'low',
  'medium',
  'high',
  'critical',
] as const;

export const INCIDENT_PRIORITY_OPTIONS: readonly IncidentPriority[] = [
  'p1',
  'p2',
  'p3',
  'p4',
] as const;

export const INCIDENT_STATUS_OPTIONS: readonly IncidentStatus[] = [
  'new',
  'investigating',
  'contained',
  'resolved',
  'closed',
] as const;

export const INCIDENT_CLASSIFICATION_OPTIONS: readonly IncidentClassification[] = [
  'unclassified',
  'true_positive',
  'false_positive',
  'benign_positive',
  'suspicious',
] as const;

export interface IncidentAlertItem {
  alert_identity: string;
  rule_id: string | null;
  rule_description: string | null;
  rule_level: number | null;
  mitre_ids: string[];
  agent_name: string | null;
  source_computer: string | null;
  event_id: string | null;
  event_record_id: string | null;
  event_timestamp: string | null;
  indexed_timestamp: string | null;
  alert_status: string;
  added_at: string;
  added_by: string;
  reason: string;
  correlation_rule: string | null;
}

export interface IncidentSummary {
  incident_id: string;
  title: string;
  description: string | null;
  severity: IncidentSeverity;
  priority: IncidentPriority;
  status: IncidentStatus;
  classification: IncidentClassification;
  created_at: string;
  updated_at: string;
  created_by: string;
  assigned_to: string | null;
  resolved_at: string | null;
  alert_count: number;
}

export interface IncidentDetail extends IncidentSummary {
  alerts: IncidentAlertItem[];
}

export interface IncidentListResponse {
  items: IncidentSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface IncidentFilters {
  status?: IncidentStatus | '';
  severity?: IncidentSeverity | '';
  priority?: IncidentPriority | '';
  classification?: IncidentClassification | '';
  assigned_to?: string;
}

export interface IncidentCreatePayload {
  title: string;
  description?: string | null;
  severity: IncidentSeverity;
  priority: IncidentPriority;
  classification: IncidentClassification;
  created_by: string;
  assigned_to?: string | null;
  alert_ids?: string[];
  association_reason?: string;
}

export interface IncidentUpdatePayload {
  title?: string;
  description?: string | null;
  severity?: IncidentSeverity;
  priority?: IncidentPriority;
  status?: IncidentStatus;
  classification?: IncidentClassification;
  assigned_to?: string | null;
  updated_by: string;
}

export interface IncidentAlertLinkPayload {
  alert_ids: string[];
  added_by: string;
  reason: string;
  correlation_rule?: string | null;
}

export interface IncidentLinkResult {
  incident_id: string;
  added_count: number;
  duplicate_count: number;
  incident: IncidentDetail;
}

export interface IncidentUnlinkResponse {
  incident_id: string;
  alert_identity: string;
  removed: boolean;
  alert_preserved: boolean;
}

export interface CorrelationSuggestPayload {
  time_window_seconds: number;
  min_score: number;
  include_low_severity: boolean;
  alert_ids?: string[] | null;
}

export interface CorrelationEvidence {
  criterion: string;
  weight: number;
  detail: string;
}

export interface CorrelationPairExplanation {
  alert_a: string;
  alert_b: string;
  score: number;
  time_delta_seconds: number | null;
  evidence: CorrelationEvidence[];
}

export interface CorrelationSuggestion {
  suggestion_id: string;
  suggested_title: string;
  source_computer: string | null;
  event_time_start: string | null;
  event_time_end: string | null;
  mitre_ids: string[];
  alert_ids: string[];
  matched_criteria: string[];
  explanation: string;
  pair_evidence: CorrelationPairExplanation[];
  auto_created_incident: boolean;
  analyst_review_required: boolean;
}

export interface CorrelationSuggestResponse {
  time_window_seconds: number;
  min_score: number;
  alerts_evaluated: number;
  suggestions_count: number;
  suggestions: CorrelationSuggestion[];
}

/**
 * TypeScript mirrors of Phase 4C FastAPI Investigation Workspace schemas
 * (`src/wazuh_soar/api/investigation_schemas.py` & `routes/investigation.py`).
 */

export type FindingType =
  | 'observation'
  | 'hypothesis'
  | 'confirmed_evidence'
  | 'benign_explanation'
  | 'conclusion';

export type ConfidenceLevel = 'low' | 'medium' | 'high';
export type NoteChangeType = 'created' | 'updated' | 'soft_deleted';
export type TimelineSourceCategory = 'security_event' | 'analyst_action' | 'response_action';

export const FINDING_TYPE_OPTIONS: readonly FindingType[] = [
  'observation',
  'hypothesis',
  'confirmed_evidence',
  'benign_explanation',
  'conclusion',
] as const;

export const CONFIDENCE_LEVEL_OPTIONS: readonly ConfidenceLevel[] = [
  'low',
  'medium',
  'high',
] as const;

export interface NoteHistoryItem {
  history_id: number;
  note_id: string;
  incident_id: string;
  version: number;
  previous_content: string | null;
  new_content: string;
  edited_by: string;
  change_type: NoteChangeType;
  changed_at: string;
}

export interface NoteSummary {
  note_id: string;
  incident_id: string;
  author: string;
  content: string;
  is_deleted: boolean;
  deleted_at: string | null;
  deleted_by: string | null;
  created_at: string;
  updated_at: string;
  revision_count: number;
}

export interface NoteDetail extends NoteSummary {
  history: NoteHistoryItem[];
}

export interface NoteListResponse {
  incident_id: string;
  items: NoteSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface NoteCreatePayload {
  author: string;
  content: string;
}

export interface NoteUpdatePayload {
  editor: string;
  content: string;
}

export interface FindingRecord {
  finding_id: string;
  incident_id: string;
  analyst: string;
  finding_type: FindingType;
  title: string;
  description: string;
  confidence: ConfidenceLevel;
  created_at: string;
  updated_at: string;
}

export interface FindingListResponse {
  incident_id: string;
  items: FindingRecord[];
  total: number;
  limit: number;
  offset: number;
}

export interface FindingCreatePayload {
  analyst: string;
  finding_type: FindingType;
  title: string;
  description: string;
  confidence: ConfidenceLevel;
}

export interface FindingUpdatePayload {
  updated_by: string;
  finding_type?: FindingType;
  title?: string;
  description?: string;
  confidence?: ConfidenceLevel;
}

export interface TimelineEntry {
  event_id: string;
  incident_id: string;
  event_type: string;
  source_category: TimelineSourceCategory;
  description: string;
  actor: string;
  event_timestamp: string;
  metadata: Record<string, unknown>;
}

export interface TimelineResponse {
  incident_id: string;
  items: TimelineEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface EvidenceItem {
  alert_identity: string;
  index_name: string;
  doc_id: string;
  rule_id: string | null;
  rule_description: string | null;
  rule_level: number | null;
  rule_groups: string[];
  mitre_ids: string[];
  mitre_tactics: string[];
  mitre_techniques: string[];
  source_computer: string | null;
  agent: {
    agent_id: string | null;
    agent_name: string | null;
    agent_ip: string | null;
  };
  timestamps: {
    original_event_timestamp: string | null;
    wazuh_ingestion_timestamp: string | null;
    wazuh_indexed_timestamp: string | null;
    first_seen_at: string;
    last_seen_at: string;
  };
  event: {
    event_id: string | null;
    event_record_id: string | null;
    channel: string | null;
    provider_name: string | null;
    decoder_name: string | null;
  };
  process: {
    source_image: string | null;
    target_image: string | null;
    granted_access: string | null;
    command_line: string | null;
    parent_image: string | null;
    parent_command_line: string | null;
    user_account: string | null;
    source_process_guid: string | null;
    target_process_guid: string | null;
    call_trace: string | null;
  };
  alert_status: string;
  association: {
    added_at: string;
    added_by: string;
    reason: string;
    correlation_rule: string | null;
  };
  raw_alert: Record<string, unknown>;
}

export interface EvidenceListResponse {
  incident_id: string;
  items: EvidenceItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditLogEntry {
  audit_id: number;
  incident_id: string;
  action: string;
  actor: string;
  entity_type: string | null;
  entity_id: string | null;
  previous_value: unknown;
  new_value: unknown;
  description: string;
  occurred_at: string;
}

export interface AuditLogResponse {
  incident_id: string;
  items: AuditLogEntry[];
  total: number;
  limit: number;
  offset: number;
}

/**
 * TypeScript mirrors of Phases E1–E4 Backend APIs
 * (`lab_schemas.py`, `asset_schemas.py`, `response_schemas.py`).
 */

export type SourceMode = 'historical_replay' | 'synthetic_simulation';
export type RunStatus =
  | 'queued'
  | 'running'
  | 'paused'
  | 'stopped'
  | 'completed'
  | 'partial_failure'
  | 'failed';

export interface DatasetSummary {
  dataset_id: string;
  filename: string;
  display_name: string;
  size_bytes: number;
  format: string;
  supported: boolean;
  unsupported_reason: string | null;
}

export interface DatasetDetail extends DatasetSummary {
  sha256: string | null;
  event_count: number | null;
  malformed_count: number | null;
  event_id_distribution: Record<string, number>;
  earliest_event_time: string | null;
  latest_event_time: string | null;
}

export interface DatasetListResponse {
  items: DatasetSummary[];
  total: number;
}

export interface HistoricalReplayPayload {
  dataset_id: string;
  created_by: string;
  speed?: number;
  max_delay_seconds?: number;
  limit?: number;
  offset?: number;
  event_ids?: string[] | null;
  only_lsass_target?: boolean;
  sort_chronological?: boolean;
  skip_duplicates?: boolean;
}

export interface ScenarioStep {
  step_seq: number;
  event_id: string;
  event_type: string;
  description: string;
  expected_rule_id: string;
  expected_rule_level: number;
  expected_mitre_ids: string[];
}

export interface ScenarioSummary {
  scenario_id: string;
  name: string;
  description: string;
  mitre_techniques: string[];
  mitre_tactics: string[];
  event_count: number;
  expected_detection_summary: string;
  synthetic_only_notice: string;
}

export interface ScenarioDetail extends ScenarioSummary {
  objective: string;
  default_user: string;
  default_tool_image: string;
  default_lsass_pid: number;
  event_sequence: ScenarioStep[];
}

export interface ScenarioListResponse {
  items: ScenarioSummary[];
  total: number;
}

export interface SyntheticSimulationPayload {
  scenario_id: string;
  created_by: string;
  simulated_host?: string | null;
  simulated_user?: string | null;
  tool_image?: string | null;
  lsass_pid?: number | null;
  step_delay_seconds?: number;
}

export interface RunRecord {
  run_id: string;
  run_type: SourceMode;
  source_ref_id: string;
  source_name: string;
  simulated_host: string | null;
  config: Record<string, unknown>;
  status: RunStatus;
  created_by: string;
  auth_principal: string;
  planned_events: number;
  generated_events: number;
  delivered_events: number;
  skipped_duplicates: number;
  failed_events: number;
  linked_alerts_count: number;
  error_summary: string | null;
  started_at: string;
  ended_at: string | null;
  updated_at: string;
}

export interface RunListResponse {
  items: RunRecord[];
  total: number;
  limit: number;
  offset: number;
}

export interface TelemetryRecord {
  telemetry_id: string;
  run_id: string;
  event_seq: number;
  event_fingerprint: string;
  event_id: string | null;
  event_timestamp: string | null;
  generated_at: string;
  source_computer: string | null;
  delivery_status: string;
  delivery_error: string | null;
  payload: Record<string, unknown>;
}

export interface TelemetryListResponse {
  run_id: string;
  items: TelemetryRecord[];
  total: number;
  limit: number;
  offset: number;
}

export interface RunAlertsResponse {
  run_id: string;
  items: AlertSummary[];
  total: number;
  limit: number;
  offset: number;
}

/* --- Phase E4 Simulated Assets --- */

export type AssetType = 'host' | 'user' | 'process' | 'file' | 'ip';
export type AssetStatus =
  | 'active'
  | 'isolated'
  | 'disabled'
  | 'terminated'
  | 'quarantined'
  | 'blocked'
  | 'forensics_collected';

export const ASSET_TYPE_OPTIONS: readonly AssetType[] = [
  'host',
  'user',
  'process',
  'file',
  'ip',
] as const;

export const ASSET_STATUS_OPTIONS: readonly AssetStatus[] = [
  'active',
  'isolated',
  'disabled',
  'terminated',
  'quarantined',
  'blocked',
  'forensics_collected',
] as const;

export interface AssetEventRecord {
  event_id: number;
  asset_id: string;
  response_id: string | null;
  run_id: string | null;
  previous_status: string | null;
  new_status: string;
  action_type: string;
  actor: string;
  auth_principal: string;
  details: unknown;
  occurred_at: string;
}

export interface AssetSummary {
  asset_id: string;
  asset_type: AssetType;
  asset_key: string;
  scope_key: string;
  display_name: string;
  run_id: string | null;
  host_asset_id: string | null;
  status: AssetStatus;
  attributes: Record<string, unknown>;
  is_simulated: boolean;
  created_at: string;
  updated_at: string;
}

export interface AssetDetail extends AssetSummary {
  events: AssetEventRecord[];
}

export interface AssetListResponse {
  items: AssetSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface AssetCreatePayload {
  asset_type: AssetType;
  asset_key: string;
  display_name: string;
  run_id?: string | null;
  host_asset_id?: string | null;
  attributes?: Record<string, unknown>;
  created_by?: string;
}

/* --- Phase 4D / E4 Response Orchestration --- */

export type ResponseStatus =
  | 'pending_approval'
  | 'approved'
  | 'rejected'
  | 'cancelled'
  | 'executing'
  | 'completed'
  | 'failed';

export const RESPONSE_STATUS_OPTIONS: readonly ResponseStatus[] = [
  'pending_approval',
  'approved',
  'rejected',
  'cancelled',
  'executing',
  'completed',
  'failed',
] as const;

export interface ResponseActionCatalogItem {
  action_id: string;
  display_name: string;
  description: string;
  risk_level: string;
  requires_approval: boolean;
  required_parameters: string[];
  optional_parameters: string[];
  simulation_only: boolean;
  default_simulation_outcome: Record<string, unknown>;
}

export interface ResponseActionCatalogResponse {
  items: ResponseActionCatalogItem[];
  total: number;
  simulation_only: boolean;
}

export interface ResponseHistoryItem {
  history_id: number;
  response_id: string;
  previous_status: string | null;
  new_status: string;
  actor: string;
  auth_principal: string;
  reason: string | null;
  details: unknown;
  occurred_at: string;
}

export interface ResponseApprovalRecord {
  approval_id: number;
  response_id: string;
  decision: 'approved' | 'rejected';
  approver: string;
  auth_principal: string;
  reason: string;
  decided_at: string;
}

export interface ResponseActionSummary {
  response_id: string;
  incident_id: string | null;
  alert_identity: string | null;
  target_asset_id: string | null;
  run_id: string | null;
  action_id: string;
  action_name: string;
  risk_level: string;
  parameters: Record<string, unknown>;
  status: ResponseStatus;
  requested_by: string;
  requested_auth_principal: string;
  requested_at: string;
  request_reason: string;
  approved_by: string | null;
  approved_auth_principal: string | null;
  approved_at: string | null;
  rejected_by: string | null;
  rejected_auth_principal: string | null;
  rejected_at: string | null;
  rejection_reason: string | null;
  cancelled_by: string | null;
  cancelled_auth_principal: string | null;
  cancelled_at: string | null;
  cancellation_reason: string | null;
  executed_by: string | null;
  executed_auth_principal: string | null;
  executed_at: string | null;
  completed_at: string | null;
  simulation_result: Record<string, unknown> | null;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface ResponseActionDetail extends ResponseActionSummary {
  history: ResponseHistoryItem[];
  approvals: ResponseApprovalRecord[];
}

export interface ResponseActionListResponse {
  items: ResponseActionSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface ResponseRequestCreatePayload {
  action_id: string;
  incident_id?: string | null;
  alert_identity?: string | null;
  target_asset_id?: string | null;
  run_id?: string | null;
  parameters: Record<string, unknown>;
  requested_by: string;
  reason: string;
}
