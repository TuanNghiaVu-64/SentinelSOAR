import { apiRequest } from './client';
import type {
  AuditLogResponse,
  ConfidenceLevel,
  EvidenceListResponse,
  FindingCreatePayload,
  FindingListResponse,
  FindingRecord,
  FindingType,
  FindingUpdatePayload,
  NoteCreatePayload,
  NoteDetail,
  NoteListResponse,
  NoteUpdatePayload,
  TimelineResponse,
} from './types';
import type { StatusTone } from '../components/StatusBadge';

function basePath(incidentId: string): string {
  return `/api/v1/incidents/${encodeURIComponent(incidentId)}`;
}

// --- Timeline ---

export function fetchIncidentTimeline(
  apiKey: string,
  incidentId: string,
  options: {
    limit?: number;
    offset?: number;
    includeSecurityEvents?: boolean;
    eventType?: string;
  } = {},
  signal?: AbortSignal,
): Promise<TimelineResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(options.limit ?? 100));
  params.set('offset', String(options.offset ?? 0));
  params.set('include_security_events', String(options.includeSecurityEvents ?? true));
  if (options.eventType && options.eventType.trim()) {
    params.set('event_type', options.eventType.trim());
  }
  return apiRequest<TimelineResponse>(`${basePath(incidentId)}/timeline?${params.toString()}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

// --- Evidence ---

export function fetchIncidentEvidence(
  apiKey: string,
  incidentId: string,
  limit = 50,
  offset = 0,
  signal?: AbortSignal,
): Promise<EvidenceListResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  params.set('offset', String(offset));
  return apiRequest<EvidenceListResponse>(`${basePath(incidentId)}/evidence?${params.toString()}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

// --- Notes ---

export function fetchIncidentNotes(
  apiKey: string,
  incidentId: string,
  options: { limit?: number; offset?: number; includeDeleted?: boolean } = {},
  signal?: AbortSignal,
): Promise<NoteListResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(options.limit ?? 50));
  params.set('offset', String(options.offset ?? 0));
  params.set('include_deleted', String(options.includeDeleted ?? false));
  return apiRequest<NoteListResponse>(`${basePath(incidentId)}/notes?${params.toString()}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function fetchNoteDetail(
  apiKey: string,
  incidentId: string,
  noteId: string,
  signal?: AbortSignal,
): Promise<NoteDetail> {
  return apiRequest<NoteDetail>(
    `${basePath(incidentId)}/notes/${encodeURIComponent(noteId)}`,
    { method: 'GET', apiKey, requiresAuth: true, signal },
  );
}

export function createIncidentNote(
  apiKey: string,
  incidentId: string,
  payload: NoteCreatePayload,
  signal?: AbortSignal,
): Promise<NoteDetail> {
  return apiRequest<NoteDetail>(`${basePath(incidentId)}/notes`, {
    method: 'POST',
    apiKey,
    requiresAuth: true,
    body: payload,
    signal,
  });
}

export function updateIncidentNote(
  apiKey: string,
  incidentId: string,
  noteId: string,
  payload: NoteUpdatePayload,
  signal?: AbortSignal,
): Promise<NoteDetail> {
  return apiRequest<NoteDetail>(
    `${basePath(incidentId)}/notes/${encodeURIComponent(noteId)}`,
    { method: 'PATCH', apiKey, requiresAuth: true, body: payload, signal },
  );
}

export function softDeleteIncidentNote(
  apiKey: string,
  incidentId: string,
  noteId: string,
  deletedBy: string,
  signal?: AbortSignal,
): Promise<NoteDetail> {
  const params = new URLSearchParams({ deleted_by: deletedBy.trim() });
  return apiRequest<NoteDetail>(
    `${basePath(incidentId)}/notes/${encodeURIComponent(noteId)}?${params.toString()}`,
    { method: 'DELETE', apiKey, requiresAuth: true, signal },
  );
}

// --- Findings ---

export function fetchIncidentFindings(
  apiKey: string,
  incidentId: string,
  options: {
    limit?: number;
    offset?: number;
    findingType?: FindingType | '';
    confidence?: ConfidenceLevel | '';
  } = {},
  signal?: AbortSignal,
): Promise<FindingListResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(options.limit ?? 50));
  params.set('offset', String(options.offset ?? 0));
  if (options.findingType) params.set('finding_type', options.findingType);
  if (options.confidence) params.set('confidence', options.confidence);
  return apiRequest<FindingListResponse>(`${basePath(incidentId)}/findings?${params.toString()}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function createIncidentFinding(
  apiKey: string,
  incidentId: string,
  payload: FindingCreatePayload,
  signal?: AbortSignal,
): Promise<FindingRecord> {
  return apiRequest<FindingRecord>(`${basePath(incidentId)}/findings`, {
    method: 'POST',
    apiKey,
    requiresAuth: true,
    body: payload,
    signal,
  });
}

export function updateIncidentFinding(
  apiKey: string,
  incidentId: string,
  findingId: string,
  payload: FindingUpdatePayload,
  signal?: AbortSignal,
): Promise<FindingRecord> {
  return apiRequest<FindingRecord>(
    `${basePath(incidentId)}/findings/${encodeURIComponent(findingId)}`,
    { method: 'PATCH', apiKey, requiresAuth: true, body: payload, signal },
  );
}

// --- Audit Log (Append-Only) ---

export function fetchIncidentAuditLog(
  apiKey: string,
  incidentId: string,
  options: { limit?: number; offset?: number; action?: string } = {},
  signal?: AbortSignal,
): Promise<AuditLogResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(options.limit ?? 100));
  params.set('offset', String(options.offset ?? 0));
  if (options.action && options.action.trim()) {
    params.set('action', options.action.trim());
  }
  return apiRequest<AuditLogResponse>(`${basePath(incidentId)}/audit?${params.toString()}`, {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

// --- Labels & Tones ---

export function formatFindingTypeLabel(value: FindingType | string): string {
  return value.replace(/_/g, ' ');
}

export function confidenceTone(level: ConfidenceLevel | string): StatusTone {
  switch (level) {
    case 'high':
      return 'ok';
    case 'medium':
      return 'warning';
    default:
      return 'neutral';
  }
}

export function findingTypeTone(type: FindingType | string): StatusTone {
  switch (type) {
    case 'confirmed_evidence':
      return 'error';
    case 'hypothesis':
      return 'warning';
    case 'benign_explanation':
      return 'ok';
    default:
      return 'neutral';
  }
}

export function timelineVisualCategory(
  sourceCategory: string,
  eventType: string,
): { cssClass: string; badgeLabel: string; tone: StatusTone } {
  if (sourceCategory === 'security_event') {
    return {
      cssClass: 'security',
      badgeLabel: 'Security Telemetry',
      tone: 'error',
    };
  }
  if (sourceCategory === 'response_action') {
    return {
      cssClass: 'response',
      badgeLabel: 'Response Action',
      tone: 'warning',
    };
  }
  if (eventType === 'alert_status_changed') {
    return {
      cssClass: 'alert-status',
      badgeLabel: 'Alert Status Change',
      tone: 'neutral',
    };
  }
  if (
    eventType === 'incident_created' ||
    eventType === 'status_changed' ||
    eventType === 'severity_changed' ||
    eventType === 'priority_changed' ||
    eventType === 'classification_changed' ||
    eventType === 'assignment_changed' ||
    eventType === 'incident_updated'
  ) {
    return {
      cssClass: 'lifecycle',
      badgeLabel: 'Incident Lifecycle',
      tone: 'ok',
    };
  }
  return {
    cssClass: 'analyst',
    badgeLabel: 'Analyst Action',
    tone: 'neutral',
  };
}
