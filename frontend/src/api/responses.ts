import { apiRequest } from './client';
import type {
  AssetType,
  ResponseActionCatalogResponse,
  ResponseActionDetail,
  ResponseActionListResponse,
  ResponseRequestCreatePayload,
} from './types';

export const ACTION_ASSET_TYPE_MAP: Record<string, AssetType> = {
  isolate_host: 'host',
  disable_user: 'user',
  terminate_process: 'process',
  quarantine_file: 'file',
  block_ip: 'ip',
  collect_forensics: 'host',
};

export function fetchResponseCatalog(
  apiKey: string,
  signal?: AbortSignal,
): Promise<ResponseActionCatalogResponse> {
  return apiRequest<ResponseActionCatalogResponse>('/api/v1/response/actions', {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function fetchResponseRequests(
  apiKey: string,
  opts: {
    limit?: number;
    offset?: number;
    status?: string;
    action_id?: string;
    incident_id?: string;
    alert_identity?: string;
    target_asset_id?: string;
    run_id?: string;
  } = {},
  signal?: AbortSignal,
): Promise<ResponseActionListResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(opts.limit ?? 50));
  params.set('offset', String(opts.offset ?? 0));
  if (opts.status) params.set('status', opts.status);
  if (opts.action_id) params.set('action_id', opts.action_id);
  if (opts.incident_id) params.set('incident_id', opts.incident_id);
  if (opts.alert_identity) params.set('alert_identity', opts.alert_identity);
  if (opts.target_asset_id) params.set('target_asset_id', opts.target_asset_id);
  if (opts.run_id) params.set('run_id', opts.run_id);
  return apiRequest<ResponseActionListResponse>(`/api/v1/response/requests?${params.toString()}`, {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function fetchResponseDetail(
  apiKey: string,
  responseId: string,
  signal?: AbortSignal,
): Promise<ResponseActionDetail> {
  return apiRequest<ResponseActionDetail>(
    `/api/v1/response/requests/${encodeURIComponent(responseId)}`,
    { apiKey, requiresAuth: true, signal },
  );
}

export function createResponseRequest(
  apiKey: string,
  payload: ResponseRequestCreatePayload,
): Promise<ResponseActionDetail> {
  return apiRequest<ResponseActionDetail>('/api/v1/response/requests', {
    method: 'POST',
    apiKey,
    requiresAuth: true,
    body: payload,
  });
}

export function approveResponseRequest(
  apiKey: string,
  responseId: string,
  approver: string,
  reason: string,
): Promise<ResponseActionDetail> {
  return apiRequest<ResponseActionDetail>(
    `/api/v1/response/requests/${encodeURIComponent(responseId)}/approve`,
    { method: 'POST', apiKey, requiresAuth: true, body: { approver, reason } },
  );
}

export function rejectResponseRequest(
  apiKey: string,
  responseId: string,
  approver: string,
  reason: string,
): Promise<ResponseActionDetail> {
  return apiRequest<ResponseActionDetail>(
    `/api/v1/response/requests/${encodeURIComponent(responseId)}/reject`,
    { method: 'POST', apiKey, requiresAuth: true, body: { approver, reason } },
  );
}

export function cancelResponseRequest(
  apiKey: string,
  responseId: string,
  cancelledBy: string,
  reason: string,
): Promise<ResponseActionDetail> {
  return apiRequest<ResponseActionDetail>(
    `/api/v1/response/requests/${encodeURIComponent(responseId)}/cancel`,
    { method: 'POST', apiKey, requiresAuth: true, body: { cancelled_by: cancelledBy, reason } },
  );
}

export function executeResponseRequest(
  apiKey: string,
  responseId: string,
  executedBy = 'soar-simulator',
): Promise<ResponseActionDetail> {
  return apiRequest<ResponseActionDetail>(
    `/api/v1/response/requests/${encodeURIComponent(responseId)}/execute`,
    { method: 'POST', apiKey, requiresAuth: true, body: { executed_by: executedBy } },
  );
}
