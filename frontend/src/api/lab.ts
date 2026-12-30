import { apiRequest } from './client';
import type {
  DatasetDetail,
  DatasetListResponse,
  HistoricalReplayPayload,
  RunAlertsResponse,
  RunListResponse,
  RunRecord,
  ScenarioDetail,
  ScenarioListResponse,
  SyntheticSimulationPayload,
  TelemetryListResponse,
} from './types';

export function fetchDatasets(apiKey: string, signal?: AbortSignal): Promise<DatasetListResponse> {
  return apiRequest<DatasetListResponse>('/api/v1/lab/datasets', {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function fetchDatasetDetail(
  apiKey: string,
  datasetId: string,
  signal?: AbortSignal,
): Promise<DatasetDetail> {
  return apiRequest<DatasetDetail>(`/api/v1/lab/datasets/${encodeURIComponent(datasetId)}`, {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function startHistoricalReplay(
  apiKey: string,
  payload: HistoricalReplayPayload,
): Promise<RunRecord> {
  return apiRequest<RunRecord>('/api/v1/lab/replays', {
    method: 'POST',
    apiKey,
    requiresAuth: true,
    body: payload,
  });
}

export function fetchScenarios(apiKey: string, signal?: AbortSignal): Promise<ScenarioListResponse> {
  return apiRequest<ScenarioListResponse>('/api/v1/lab/scenarios', {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function fetchScenarioDetail(
  apiKey: string,
  scenarioId: string,
  signal?: AbortSignal,
): Promise<ScenarioDetail> {
  return apiRequest<ScenarioDetail>(`/api/v1/lab/scenarios/${encodeURIComponent(scenarioId)}`, {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function startSyntheticSimulation(
  apiKey: string,
  payload: SyntheticSimulationPayload,
): Promise<RunRecord> {
  return apiRequest<RunRecord>('/api/v1/lab/simulations', {
    method: 'POST',
    apiKey,
    requiresAuth: true,
    body: payload,
  });
}

export function fetchRuns(
  apiKey: string,
  opts: {
    limit?: number;
    offset?: number;
    run_type?: string;
    status?: string;
    source_ref_id?: string;
  } = {},
  signal?: AbortSignal,
): Promise<RunListResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(opts.limit ?? 25));
  params.set('offset', String(opts.offset ?? 0));
  if (opts.run_type) params.set('run_type', opts.run_type);
  if (opts.status) params.set('status', opts.status);
  if (opts.source_ref_id) params.set('source_ref_id', opts.source_ref_id);
  return apiRequest<RunListResponse>(`/api/v1/lab/runs?${params.toString()}`, {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function fetchRunDetail(
  apiKey: string,
  runId: string,
  signal?: AbortSignal,
): Promise<RunRecord> {
  return apiRequest<RunRecord>(`/api/v1/lab/runs/${encodeURIComponent(runId)}`, {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function stopRun(apiKey: string, runId: string): Promise<RunRecord> {
  return apiRequest<RunRecord>(`/api/v1/lab/runs/${encodeURIComponent(runId)}/stop`, {
    method: 'POST',
    apiKey,
    requiresAuth: true,
  });
}

export function fetchRunTelemetry(
  apiKey: string,
  runId: string,
  limit = 50,
  offset = 0,
  deliveryStatus?: string,
  signal?: AbortSignal,
): Promise<TelemetryListResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  params.set('offset', String(offset));
  if (deliveryStatus) params.set('delivery_status', deliveryStatus);
  return apiRequest<TelemetryListResponse>(
    `/api/v1/lab/runs/${encodeURIComponent(runId)}/telemetry?${params.toString()}`,
    { apiKey, requiresAuth: true, signal },
  );
}

export function fetchRunAlerts(
  apiKey: string,
  runId: string,
  limit = 50,
  offset = 0,
  signal?: AbortSignal,
): Promise<RunAlertsResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  params.set('offset', String(offset));
  return apiRequest<RunAlertsResponse>(
    `/api/v1/lab/runs/${encodeURIComponent(runId)}/alerts?${params.toString()}`,
    { apiKey, requiresAuth: true, signal },
  );
}
