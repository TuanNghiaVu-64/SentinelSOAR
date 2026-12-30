import { apiRequest } from './client';
import type {
  CorrelationSuggestPayload,
  CorrelationSuggestResponse,
  IncidentAlertLinkPayload,
  IncidentClassification,
  IncidentCreatePayload,
  IncidentDetail,
  IncidentFilters,
  IncidentLinkResult,
  IncidentListResponse,
  IncidentPriority,
  IncidentSeverity,
  IncidentStatus,
  IncidentUnlinkResponse,
  IncidentUpdatePayload,
} from './types';
import type { StatusTone } from '../components/StatusBadge';

function cleanParam(value: string | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function buildIncidentsQueryString(
  filters: IncidentFilters,
  limit: number,
  offset: number,
): string {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  params.set('offset', String(offset));

  const status = cleanParam(filters.status);
  const severity = cleanParam(filters.severity);
  const priority = cleanParam(filters.priority);
  const classification = cleanParam(filters.classification);
  const assignedTo = cleanParam(filters.assigned_to);

  if (status) params.set('status', status);
  if (severity) params.set('severity', severity);
  if (priority) params.set('priority', priority);
  if (classification) params.set('classification', classification);
  if (assignedTo) params.set('assigned_to', assignedTo);

  return `?${params.toString()}`;
}

export function fetchIncidents(
  apiKey: string,
  filters: IncidentFilters,
  limit: number,
  offset: number,
  signal?: AbortSignal,
): Promise<IncidentListResponse> {
  const qs = buildIncidentsQueryString(filters, limit, offset);
  return apiRequest<IncidentListResponse>(`/api/v1/incidents${qs}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function fetchIncidentDetail(
  apiKey: string,
  incidentId: string,
  signal?: AbortSignal,
): Promise<IncidentDetail> {
  return apiRequest<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(incidentId)}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function createIncident(
  apiKey: string,
  payload: IncidentCreatePayload,
  signal?: AbortSignal,
): Promise<IncidentDetail> {
  return apiRequest<IncidentDetail>('/api/v1/incidents', {
    method: 'POST',
    apiKey,
    requiresAuth: true,
    body: payload,
    signal,
  });
}

export function updateIncident(
  apiKey: string,
  incidentId: string,
  payload: IncidentUpdatePayload,
  signal?: AbortSignal,
): Promise<IncidentDetail> {
  return apiRequest<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(incidentId)}`, {
    method: 'PATCH',
    apiKey,
    requiresAuth: true,
    body: payload,
    signal,
  });
}

export function linkAlertsToIncident(
  apiKey: string,
  incidentId: string,
  payload: IncidentAlertLinkPayload,
  signal?: AbortSignal,
): Promise<IncidentLinkResult> {
  return apiRequest<IncidentLinkResult>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/alerts`,
    {
      method: 'POST',
      apiKey,
      requiresAuth: true,
      body: payload,
      signal,
    },
  );
}

export function unlinkAlertFromIncident(
  apiKey: string,
  incidentId: string,
  alertId: string,
  removedBy: string,
  reason?: string | null,
  signal?: AbortSignal,
): Promise<IncidentUnlinkResponse> {
  const params = new URLSearchParams();
  params.set('removed_by', removedBy.trim());
  if (reason && reason.trim()) {
    params.set('reason', reason.trim());
  }
  return apiRequest<IncidentUnlinkResponse>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/alerts/${encodeURIComponent(alertId)}?${params.toString()}`,
    {
      method: 'DELETE',
      apiKey,
      requiresAuth: true,
      signal,
    },
  );
}

export function suggestCorrelations(
  apiKey: string,
  payload: CorrelationSuggestPayload,
  signal?: AbortSignal,
): Promise<CorrelationSuggestResponse> {
  return apiRequest<CorrelationSuggestResponse>('/api/v1/incidents/correlations/suggest', {
    method: 'POST',
    apiKey,
    requiresAuth: true,
    body: payload,
    signal,
  });
}

// --- Display helpers ---

export function incidentSeverityTone(severity: IncidentSeverity | string): StatusTone {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    default:
      return 'neutral';
  }
}

export function incidentPriorityTone(priority: IncidentPriority | string): StatusTone {
  switch (priority) {
    case 'p1':
      return 'error';
    case 'p2':
      return 'warning';
    default:
      return 'neutral';
  }
}

export function incidentStatusTone(status: IncidentStatus | string): StatusTone {
  switch (status) {
    case 'new':
    case 'investigating':
      return 'warning';
    case 'contained':
      return 'neutral';
    case 'resolved':
    case 'closed':
      return 'ok';
    default:
      return 'neutral';
  }
}

export function formatClassificationLabel(value: IncidentClassification | string): string {
  return value.replace(/_/g, ' ');
}

const CRITERION_LABELS: Record<string, string> = {
  same_source_computer: 'Same source host',
  same_process_guid: 'Same Process GUID',
  same_source_image: 'Same source executable',
  same_user_account: 'Same user account (eventdata.user)',
  same_mitre_technique: 'Shared MITRE technique',
  within_time_window: 'Within time window',
  lsass_access_and_dump_file_chain: 'LSASS access + .dmp file chain',
  process_create_and_lsass_access_chain: 'Process creation + LSASS access chain',
  process_create_and_lsass_injection_chain: 'Process creation + LSASS remote thread chain',
  process_create_and_dump_file_chain: 'Process creation + .dmp file chain',
};

export function formatCriterionLabel(criterion: string): string {
  return CRITERION_LABELS[criterion] ?? criterion.replace(/_/g, ' ');
}

/**
 * Compute peak pairwise correlation score from backend `pair_evidence`.
 * Note: The backend does NOT emit a single cluster-level score; this strictly
 * summarizes the highest returned pairwise score (NOT a probability of compromise).
 */
export function getPeakPairScore(
  pairEvidence: { score: number }[],
): number | null {
  if (!pairEvidence || pairEvidence.length === 0) return null;
  return Math.max(...pairEvidence.map((p) => p.score));
}
