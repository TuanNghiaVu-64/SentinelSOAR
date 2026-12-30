import type { ApiErrorKind } from './types';

const DEFAULT_BASE_URL = 'http://127.0.0.1:8000';

/**
 * Resolve the configured backend base URL from Vite environment variables.
 * Trailing slashes are stripped so endpoint joins remain deterministic.
 */
export function getApiBaseUrl(): string {
  const raw = import.meta.env.VITE_API_BASE_URL;
  const candidate = typeof raw === 'string' && raw.trim().length > 0
    ? raw.trim()
    : DEFAULT_BASE_URL;
  return candidate.replace(/\/+$/, '');
}

/**
 * Structured API error that never includes raw API keys or credentials.
 */
export class ApiError extends Error {
  public readonly kind: ApiErrorKind;
  public readonly status: number | null;
  public readonly detail: string | null;

  constructor(
    message: string,
    kind: ApiErrorKind,
    status: number | null = null,
    detail: string | null = null,
  ) {
    super(message);
    this.name = 'ApiError';
    this.kind = kind;
    this.status = status;
    this.detail = detail;
  }
}

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  apiKey?: string | null;
  requiresAuth?: boolean;
  body?: unknown;
  signal?: AbortSignal;
  baseUrl?: string;
}

function buildUrl(path: string, baseUrl?: string): string {
  const resolvedBase = (baseUrl ?? getApiBaseUrl()).replace(/\/+$/, '');
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${resolvedBase}${normalizedPath}`;
}

async function extractErrorDetail(response: Response): Promise<string | null> {
  try {
    const contentType = response.headers.get('content-type') ?? '';
    if (!contentType.includes('application/json')) {
      return null;
    }
    const payload = (await response.json()) as { detail?: unknown };
    return typeof payload?.detail === 'string' ? payload.detail : null;
  } catch {
    return null;
  }
}

/**
 * Centralized Fetch wrapper used by all frontend API modules.
 * - Attaches `X-API-Key` only when an API key is provided.
 * - Fails fast with `missing_api_key` when `requiresAuth` is true and no key is set.
 * - Never logs or echoes the API key in error messages.
 */
export async function apiRequest<T>(
  path: string,
  options: ApiRequestOptions = {},
): Promise<T> {
  const {
    method = 'GET',
    apiKey = null,
    requiresAuth = false,
    body,
    signal,
    baseUrl,
  } = options;

  const trimmedKey = typeof apiKey === 'string' ? apiKey.trim() : '';
  if (requiresAuth && !trimmedKey) {
    throw new ApiError(
      'An API key is required for this endpoint. Enter your local X-API-Key in the connection panel.',
      'missing_api_key',
      null,
      null,
    );
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (trimmedKey) {
    headers['X-API-Key'] = trimmedKey;
  }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  let response: Response;
  try {
    response = await fetch(buildUrl(path, baseUrl), {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    });
  } catch {
    throw new ApiError(
      'Unable to reach the SOAR backend API. Confirm it is running and CORS allows this origin.',
      'network_error',
      null,
      null,
    );
  }

  if (!response.ok) {
    const detail = await extractErrorDetail(response);
    if (response.status === 401) {
      throw new ApiError(
        'Authentication failed (HTTP 401). The provided X-API-Key was rejected by the backend.',
        'unauthorized',
        401,
        detail,
      );
    }
    if (response.status === 503) {
      throw new ApiError(
        detail ?? 'Backend service is unavailable or not configured (HTTP 503).',
        'service_unavailable',
        503,
        detail,
      );
    }
    throw new ApiError(
      detail ?? `Backend request failed with HTTP ${response.status}.`,
      'http_error',
      response.status,
      detail,
    );
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError(
      'Backend returned an invalid or non-JSON response.',
      'invalid_json',
      response.status,
      null,
    );
  }
}
