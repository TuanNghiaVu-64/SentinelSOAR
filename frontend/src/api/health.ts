import { apiRequest } from './client';
import type { HealthResponse } from './types';

/**
 * Retrieve public backend health information (`GET /api/v1/health`).
 * Does not require `X-API-Key` and never leaks credentials or secrets.
 */
export function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return apiRequest<HealthResponse>('/api/v1/health', {
    method: 'GET',
    requiresAuth: false,
    signal,
  });
}

/**
 * Probe a lightweight authenticated read-only endpoint strictly to verify that
 * the in-memory `X-API-Key` is accepted by the backend.
 *
 * Uses `/api/v1/response/actions` (static catalog) so zero operational alerts,
 * incidents, or response records are fetched or displayed in Phase 5A.
 */
export async function verifyApiKey(
  apiKey: string,
  signal?: AbortSignal,
): Promise<void> {
  await apiRequest<unknown>('/api/v1/response/actions', {
    method: 'GET',
    apiKey,
    requiresAuth: true,
    signal,
  });
}

/**
 * Determine whether all reported backend dependencies are healthy.
 * Note: The FastAPI `/api/v1/health` endpoint sets top-level `status = "ok"`
 * based only on SQLite connectivity. We explicitly inspect `indexer.status`
 * too so an unhealthy or unconfigured Indexer is never shown as healthy.
 */
export function isOverallHealthy(health: HealthResponse): boolean {
  return (
    health.status === 'ok' &&
    health.database.status === 'ok' &&
    health.indexer.status === 'ok'
  );
}
