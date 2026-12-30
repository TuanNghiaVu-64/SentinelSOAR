import { describe, expect, it, vi } from 'vitest';
import { ApiError, apiRequest } from '../api/client';
import { isOverallHealthy } from '../api/health';
import type { HealthResponse } from '../api/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('apiRequest client foundation', () => {
  it('constructs URL cleanly without double slashes and parses JSON', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ status: 'ok' }));

    const result = await apiRequest<{ status: string }>('api/v1/health', {
      baseUrl: 'http://127.0.0.1:8000///',
    });

    expect(result).toEqual({ status: 'ok' });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [url, init] = fetchSpy.mock.calls[0];
    expect(url).toBe('http://127.0.0.1:8000/api/v1/health');
    expect((init?.headers as Record<string, string>)['Accept']).toBe('application/json');
    expect((init?.headers as Record<string, string>)['X-API-Key']).toBeUndefined();
  });

  it('sends the API key exclusively through the X-API-Key header', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ items: [] }));

    await apiRequest('/api/v1/response/actions', {
      baseUrl: 'http://127.0.0.1:8000',
      apiKey: '  secret-demo-key  ',
      requiresAuth: true,
    });

    const [, init] = fetchSpy.mock.calls[0];
    expect((init?.headers as Record<string, string>)['X-API-Key']).toBe('secret-demo-key');
  });

  it('fails fast with missing_api_key when requiresAuth is true and key is blank', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    await expect(
      apiRequest('/api/v1/response/actions', {
        baseUrl: 'http://127.0.0.1:8000',
        apiKey: '   ',
        requiresAuth: true,
      }),
    ).rejects.toMatchObject({
      name: 'ApiError',
      kind: 'missing_api_key',
      status: null,
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('maps HTTP 401 to unauthorized error without echoing the API key', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({ detail: 'Invalid or missing X-API-Key header.' }, 401),
    );

    const secret = 'ultra-secret-test-key-123';
    try {
      await apiRequest('/api/v1/response/actions', {
        baseUrl: 'http://127.0.0.1:8000',
        apiKey: secret,
        requiresAuth: true,
      });
      expect.unreachable('Expected ApiError to be thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.kind).toBe('unauthorized');
      expect(apiErr.status).toBe(401);
      expect(apiErr.message).not.toContain(secret);
      expect(apiErr.detail ?? '').not.toContain(secret);
    }
  });

  it('maps HTTP 503 to service_unavailable error', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({ detail: 'SOAR_API_KEY is not configured.' }, 503),
    );

    await expect(
      apiRequest('/api/v1/response/actions', {
        baseUrl: 'http://127.0.0.1:8000',
        apiKey: 'any-key',
        requiresAuth: true,
      }),
    ).rejects.toMatchObject({
      kind: 'service_unavailable',
      status: 503,
    });
  });

  it('maps network failure to network_error', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch'));

    await expect(
      apiRequest('/api/v1/health', { baseUrl: 'http://127.0.0.1:8000' }),
    ).rejects.toMatchObject({
      kind: 'network_error',
      status: null,
    });
  });

  it('flags unhealthy or unconfigured dependencies even when top-level status is ok', () => {
    const base: HealthResponse = {
      status: 'ok',
      service: 'wazuh-soar-api',
      version: '0.4.0a',
      timestamp: '2026-12-30T00:00:00+00:00',
      database: {
        status: 'ok',
        path_name: 'soar.db',
        alerts_count: 17,
        schema_version: 4,
        error: null,
      },
      indexer: {
        status: 'ok',
        configured: true,
        cluster_name: 'wazuh-cluster',
        version: '7.10.2',
        alert_index: 'wazuh-alerts-4.x-*',
        tls_verified: true,
        error: null,
      },
    };

    expect(isOverallHealthy(base)).toBe(true);
    expect(
      isOverallHealthy({
        ...base,
        indexer: { ...base.indexer, status: 'unconfigured', configured: false, tls_verified: null },
      }),
    ).toBe(false);
    expect(
      isOverallHealthy({
        ...base,
        indexer: { ...base.indexer, status: 'tls_error', tls_verified: false },
      }),
    ).toBe(false);
  });
});
