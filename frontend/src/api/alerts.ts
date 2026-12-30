import { apiRequest } from './client';
import type {
  AlertDetail,
  AlertFilters,
  AlertListResponse,
  AlertStatus,
  AlertStatusUpdatePayload,
} from './types';
import type { StatusTone } from '../components/StatusBadge';

/**
 * Normalize an optional text value into query-parameter form, returning null
 * for empty or whitespace-only inputs so blank parameters are never sent.
 */
function cleanParam(value: string | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Convert HTML `datetime-local` input (`YYYY-MM-DDTHH:mm` or with seconds)
 * to UTC ISO-8601 (`Z`) if valid; leaves already-qualified ISO strings intact.
 */
export function normalizeTimestampParam(value: string | undefined): string | null {
  const cleaned = cleanParam(value);
  if (!cleaned) return null;
  if (cleaned.endsWith('Z') || /[+-]\d{2}:\d{2}$/.test(cleaned)) {
    return cleaned;
  }
  const parsed = new Date(cleaned);
  if (Number.isNaN(parsed.getTime())) {
    return cleaned;
  }
  return parsed.toISOString();
}

export function buildAlertsQueryString(
  filters: AlertFilters,
  limit: number,
  offset: number,
): string {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  params.set('offset', String(offset));

  const minLevel = cleanParam(filters.min_level);
  const maxLevel = cleanParam(filters.max_level);
  const ruleId = cleanParam(filters.rule_id);
  const ruleGroup = cleanParam(filters.rule_group);
  const agentName = cleanParam(filters.agent_name);
  const sourceComputer = cleanParam(filters.source_computer);
  const status = cleanParam(filters.status);
  const mitreId = cleanParam(filters.mitre_id);
  const eventFrom = normalizeTimestampParam(filters.event_from);
  const eventTo = normalizeTimestampParam(filters.event_to);
  const indexedFrom = normalizeTimestampParam(filters.indexed_from);
  const indexedTo = normalizeTimestampParam(filters.indexed_to);
  const runId = cleanParam(filters.run_id);
  const sourceMode = cleanParam(filters.source_mode);

  if (minLevel !== null) params.set('min_level', minLevel);
  if (maxLevel !== null) params.set('max_level', maxLevel);
  if (ruleId !== null) params.set('rule_id', ruleId);
  if (ruleGroup !== null) params.set('rule_group', ruleGroup);
  if (agentName !== null) params.set('agent_name', agentName);
  if (sourceComputer !== null) params.set('source_computer', sourceComputer);
  if (status !== null) params.set('status', status);
  if (mitreId !== null) params.set('mitre_id', mitreId);
  if (eventFrom !== null) params.set('event_from', eventFrom);
  if (eventTo !== null) params.set('event_to', eventTo);
  if (indexedFrom !== null) params.set('indexed_from', indexedFrom);
  if (indexedTo !== null) params.set('indexed_to', indexedTo);
  if (runId !== null) params.set('run_id', runId);
  if (sourceMode !== null) params.set('source_mode', sourceMode);

  return `?${params.toString()}`;
}

export function fetchAlerts(
  apiKey: string,
  filters: AlertFilters,
  limit: number,
  offset: number,
  signal?: AbortSignal,
): Promise<AlertListResponse> {
  const qs = buildAlertsQueryString(filters, limit, offset);
  return apiRequest<AlertListResponse>(`/api/v1/alerts${qs}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function fetchAlertDetail(
  apiKey: string,
  alertId: string,
  signal?: AbortSignal,
): Promise<AlertDetail> {
  const encodedId = encodeURIComponent(alertId);
  return apiRequest<AlertDetail>(`/api/v1/alerts/${encodedId}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function updateAlertStatus(
  apiKey: string,
  alertId: string,
  payload: AlertStatusUpdatePayload,
  signal?: AbortSignal,
): Promise<AlertDetail> {
  const encodedId = encodeURIComponent(alertId);
  return apiRequest<AlertDetail>(`/api/v1/alerts/${encodedId}`, {
    method: 'PATCH',
    apiKey,
    requiresAuth: true,
    body: {
      status: payload.status,
      analyst: payload.analyst.trim(),
      reason: payload.reason && payload.reason.trim().length > 0 ? payload.reason.trim() : null,
    },
    signal,
  });
}

/**
 * Format an ISO-8601 UTC timestamp for compact table/detail display while
 * preserving exact raw precision in tooltips and raw JSON evidence.
 */
export function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) return '—';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

/**
 * Map Wazuh technical rule level (0–16) to a semantic tone.
 * Kept distinct from analyst workflow status.
 */
export function ruleLevelTone(level: number | null): StatusTone {
  if (level === null || level === undefined) return 'neutral';
  if (level >= 12) return 'error';
  if (level >= 7) return 'warning';
  return 'neutral';
}

export function alertStatusTone(status: AlertStatus | string): StatusTone {
  switch (status) {
    case 'new':
      return 'warning';
    case 'acknowledged':
      return 'neutral';
    case 'investigating':
      return 'warning';
    case 'closed':
      return 'ok';
    default:
      return 'neutral';
  }
}

/**
 * Safely extract an optional string field from `raw_alert.data.win.eventdata`
 * without inventing values or confusing System.Security.UserID (S-1-5-18) with
 * the real actor account.
 */
export function extractRawEventDataField(
  rawAlert: Record<string, unknown>,
  fieldName: string,
): string | null {
  const data = rawAlert['data'];
  if (!data || typeof data !== 'object') return null;
  const win = (data as Record<string, unknown>)['win'];
  if (!win || typeof win !== 'object') return null;
  const eventdata = (win as Record<string, unknown>)['eventdata'];
  if (!eventdata || typeof eventdata !== 'object') return null;
  const raw = (eventdata as Record<string, unknown>)[fieldName];
  if (raw === null || raw === undefined) return null;
  const text = String(raw).trim();
  if (!text || text === '-') return null;
  return text;
}
