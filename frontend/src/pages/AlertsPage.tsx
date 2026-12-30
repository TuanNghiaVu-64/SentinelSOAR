import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { fetchAlerts } from '../api/alerts';
import { ApiError } from '../api/client';
import type { AlertFilters, AlertListResponse } from '../api/types';
import { AlertFiltersBar } from '../components/alerts/AlertFiltersBar';
import { AlertTable } from '../components/alerts/AlertTable';
import { useApiKey } from '../context/ApiKeyContext';

const PAGE_SIZE_OPTIONS = [10, 25, 50, 100] as const;

export function AlertsPage() {
  const { apiKey, hasApiKey } = useApiKey();
  const [searchParams] = useSearchParams();
  const initialRunId = searchParams.get('run_id') ?? undefined;

  const [filters, setFilters] = useState<AlertFilters>(() =>
    initialRunId ? { run_id: initialRunId } : {},
  );
  const [limit, setLimit] = useState<number>(25);
  const [offset, setOffset] = useState<number>(0);

  const [data, setData] = useState<AlertListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  const loadAlerts = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) {
        setData(null);
        setErrorMsg(null);
        setLoading(false);
        return;
      }

      setLoading(true);
      setErrorMsg(null);
      try {
        const response = await fetchAlerts(apiKey, filters, limit, offset, signal);
        setData(response);
      } catch (err) {
        if (signal?.aborted) return;
        setData(null);
        if (err instanceof ApiError) {
          setErrorMsg(err.message);
        } else {
          setErrorMsg('Unexpected error while retrieving alerts from backend.');
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [apiKey, hasApiKey, filters, limit, offset],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAlerts(controller.signal);
    return () => controller.abort();
  }, [loadAlerts, reloadTick]);

  function handleApplyFilters(next: AlertFilters) {
    setOffset(0);
    setFilters(next);
  }

  function handleClearFilters() {
    setOffset(0);
    setFilters({});
  }

  function handlePageSizeChange(nextLimit: number) {
    setOffset(0);
    setLimit(nextLimit);
  }

  const total = data?.total ?? 0;
  const items = data?.items ?? [];
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = total === 0 ? 0 : Math.min(offset + items.length, total);

  if (!hasApiKey) {
    return (
      <section className="placeholder-box" aria-labelledby="alerts-auth-needed">
        <h2 id="alerts-auth-needed">API Key Required</h2>
        <p>
          <code>GET /api/v1/alerts</code> requires your local <code>X-API-Key</code>. Enter it in
          memory on the Overview page to load real Wazuh detections from the backend.
        </p>
        <Link to="/" className="btn btn-primary">
          Configure API Key on Overview
        </Link>
      </section>
    );
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Alerts</h2>
          <p className="page-subtitle">
            Wazuh detections stored in the SOAR backend. Alerts indicate suspicious activity requiring investigation — not automatically confirmed compromises.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-primary"
          disabled={loading}
          onClick={() => setReloadTick((prev) => prev + 1)}
        >
          {loading ? 'Loading…' : 'Refresh'}
        </button>
      </div>

      <div className="summary-strip" aria-label="Query summary">
        <div className="summary-pill">
          <div className="summary-label">Matching Alerts</div>
          <div className="summary-value mono">{data ? total : '—'}</div>
        </div>
        <div className="summary-pill">
          <div className="summary-label">Showing Range</div>
          <div className="summary-value mono">
            {data ? `${rangeStart}–${rangeEnd}` : '—'}
          </div>
        </div>
        <div className="summary-pill">
          <div className="summary-label">Page</div>
          <div className="summary-value mono">
            {data ? `${currentPage} / ${totalPages}` : '—'}
          </div>
        </div>
      </div>

      <AlertFiltersBar
        appliedFilters={filters}
        disabled={loading}
        onApply={handleApplyFilters}
        onClear={handleClearFilters}
      />

      {errorMsg ? (
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">Unable to Load Alerts</div>
            <div className="banner-text">{errorMsg}</div>
          </div>
        </div>
      ) : null}

      <div className="table-card">
        {loading && !data ? (
          <div className="empty-state" role="status">
            Loading alerts from backend…
          </div>
        ) : loading && data ? (
          <div className="empty-state" role="status">
            Refreshing alert page…
          </div>
        ) : items.length === 0 && !errorMsg ? (
          <div className="empty-state">
            No alerts matched the current server-side filters.
          </div>
        ) : items.length > 0 ? (
          <AlertTable items={items} />
        ) : null}

        {data ? (
          <div className="pagination-bar">
            <div className="pagination-controls">
              <label htmlFor="page-size-select">Page size:</label>
              <select
                id="page-size-select"
                className="filter-select"
                value={limit}
                disabled={loading}
                onChange={(e) => handlePageSizeChange(Number(e.target.value))}
              >
                {PAGE_SIZE_OPTIONS.map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </select>
              <span>
                Showing {rangeStart}–{rangeEnd} of {total}
              </span>
            </div>

            <div className="pagination-controls">
              <button
                type="button"
                className="btn"
                disabled={loading || offset === 0}
                onClick={() => setOffset((prev) => Math.max(0, prev - limit))}
              >
                Previous
              </button>
              <span className="mono">
                Page {currentPage} of {totalPages}
              </span>
              <button
                type="button"
                className="btn"
                disabled={loading || offset + limit >= total}
                onClick={() => setOffset((prev) => prev + limit)}
              >
                Next
              </button>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
