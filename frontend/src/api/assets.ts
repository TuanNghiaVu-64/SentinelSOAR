import { apiRequest } from './client';
import type {
  AssetCreatePayload,
  AssetDetail,
  AssetListResponse,
} from './types';

export function fetchAssets(
  apiKey: string,
  opts: {
    limit?: number;
    offset?: number;
    asset_type?: string;
    status?: string;
    run_id?: string;
    search?: string;
  } = {},
  signal?: AbortSignal,
): Promise<AssetListResponse> {
  const params = new URLSearchParams();
  params.set('limit', String(opts.limit ?? 50));
  params.set('offset', String(opts.offset ?? 0));
  if (opts.asset_type) params.set('asset_type', opts.asset_type);
  if (opts.status) params.set('status', opts.status);
  if (opts.run_id) params.set('run_id', opts.run_id);
  if (opts.search && opts.search.trim()) params.set('search', opts.search.trim());
  return apiRequest<AssetListResponse>(`/api/v1/assets?${params.toString()}`, {
    apiKey,
    requiresAuth: true,
    signal,
  });
}

export function createAsset(apiKey: string, payload: AssetCreatePayload): Promise<AssetDetail> {
  return apiRequest<AssetDetail>('/api/v1/assets', {
    method: 'POST',
    apiKey,
    requiresAuth: true,
    body: payload,
  });
}

export function fetchAssetDetail(
  apiKey: string,
  assetId: string,
  signal?: AbortSignal,
): Promise<AssetDetail> {
  return apiRequest<AssetDetail>(`/api/v1/assets/${encodeURIComponent(assetId)}`, {
    apiKey,
    requiresAuth: true,
    signal,
  });
}
