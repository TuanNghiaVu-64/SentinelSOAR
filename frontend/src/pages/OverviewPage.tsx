import { useCallback, useEffect, useState } from 'react';
import { ApiError, getApiBaseUrl } from '../api/client';
import { fetchHealth, isOverallHealthy } from '../api/health';
import type { HealthResponse } from '../api/types';
import { ApiKeyPanel } from '../components/ApiKeyPanel';
import { StatusBadge, type StatusTone } from '../components/StatusBadge';

const AUTO_REFRESH_MS = 30_000;

function formatTimestamp(iso: string | null): string {
  if (!iso) return 'N/A';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

function indexerTone(status: string): StatusTone {
  if (status === 'ok') return 'ok';
  if (status === 'unconfigured') return 'warning';
  return 'error';
}

function tlsLabel(verified: boolean | null): { tone: StatusTone; label: string } {
  if (verified === true) return { tone: 'ok', label: 'Verified' };
  if (verified === false) return { tone: 'error', label: 'Failed' };
  return { tone: 'neutral', label: 'Unknown / N/A' };
}

export function OverviewPage() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);

  const loadHealth = useCallback(async (isInitial: boolean, signal?: AbortSignal) => {
    if (isInitial) {
      setLoading(true);
    } else {
      setRefreshing(true);
    }
    setErrorMessage(null);

    try {
      const data = await fetchHealth(signal);
      setHealth(data);
      setLastCheckedAt(new Date().toISOString());
    } catch (err) {
      if (signal?.aborted) return;
      setHealth(null);
      if (err instanceof ApiError) {
        setErrorMessage(err.message);
      } else {
        setErrorMessage('Unexpected error while checking backend health.');
      }
      setLastCheckedAt(new Date().toISOString());
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadHealth(true, controller.signal);
    return () => controller.abort();
  }, [loadHealth]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadHealth(false);
    }, AUTO_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadHealth]);

  const allHealthy = health ? isOverallHealthy(health) : false;
  const dbHealthy = health?.database.status === 'ok';
  const idxHealthy = health?.indexer.status === 'ok';
  const tls = tlsLabel(health?.indexer.tls_verified ?? null);

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">System Overview</h2>
          <p className="page-subtitle">
            Live connectivity check against <code className="mono">GET /api/v1/health</code>{' '}
            on <code className="mono">{getApiBaseUrl()}</code>.
          </p>
        </div>

        <div className="toolbar">
          <label className="auto-refresh-label">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
            />
            Auto-refresh (30s)
          </label>
          <button
            type="button"
            className="btn btn-primary"
            disabled={loading || refreshing}
            onClick={() => void loadHealth(false)}
          >
            {loading || refreshing ? 'Checking…' : 'Refresh Health'}
          </button>
        </div>
      </div>

      {loading && !health && !errorMessage ? (
        <div className="banner neutral" role="status">
          <div>
            <div className="banner-title">Checking backend connectivity…</div>
            <div className="banner-text">
              Contacting the FastAPI SOAR backend to retrieve live dependency status.
            </div>
          </div>
          <StatusBadge tone="neutral" label="Loading" />
        </div>
      ) : errorMessage ? (
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">Backend API Unavailable</div>
            <div className="banner-text">{errorMessage}</div>
          </div>
          <StatusBadge tone="error" label="Unreachable" />
        </div>
      ) : health && allHealthy ? (
        <div className="banner ok" role="status">
          <div>
            <div className="banner-title">Backend and Dependencies Healthy</div>
            <div className="banner-text">
              FastAPI backend, SQLite database, and Wazuh Indexer all reported healthy status.
            </div>
          </div>
          <StatusBadge tone="ok" label="Healthy" />
        </div>
      ) : health ? (
        <div className="banner warning" role="alert">
          <div>
            <div className="banner-title">
              Backend Reachable — Dependency Attention Required
            </div>
            <div className="banner-text">
              The FastAPI backend responded (reported <code>status: &quot;{health.status}&quot;</code>),
              but one or more dependencies are unhealthy or unconfigured. Review the cards below.
            </div>
          </div>
          <StatusBadge tone={dbHealthy ? 'warning' : 'error'} label="Degraded" />
        </div>
      ) : null}

      <div className="cards-grid">
        {/* Backend API Card */}
        <section className="card" aria-labelledby="card-api-heading">
          <div className="card-header">
            <h3 id="card-api-heading" className="card-title">
              Backend API
            </h3>
            <StatusBadge
              tone={
                loading && !health && !errorMessage
                  ? 'neutral'
                  : errorMessage
                    ? 'error'
                    : health?.status === 'ok'
                      ? 'ok'
                      : 'warning'
              }
              label={
                loading && !health && !errorMessage
                  ? 'Checking'
                  : errorMessage
                    ? 'Unreachable'
                    : health?.status === 'ok'
                      ? 'Reachable'
                      : health?.status ?? 'Unknown'
              }
            />
          </div>
          <dl className="kv-list">
            <dt>Service</dt>
            <dd className="mono">{health?.service ?? '—'}</dd>
            <dt>Reported Version</dt>
            <dd className="mono">{health?.version ?? '—'}</dd>
            <dt>Backend Timestamp</dt>
            <dd>{formatTimestamp(health?.timestamp ?? null)}</dd>
            <dt>Last Checked</dt>
            <dd>{formatTimestamp(lastCheckedAt)}</dd>
          </dl>
        </section>

        {/* Database Card */}
        <section className="card" aria-labelledby="card-db-heading">
          <div className="card-header">
            <h3 id="card-db-heading" className="card-title">
              Database (SQLite)
            </h3>
            <StatusBadge
              tone={!health ? 'neutral' : dbHealthy ? 'ok' : 'error'}
              label={!health ? 'Unknown' : health.database.status}
            />
          </div>
          <dl className="kv-list">
            <dt>File</dt>
            <dd className="mono">{health?.database.path_name ?? '—'}</dd>
            <dt>Schema Version</dt>
            <dd className="mono">
              {health?.database.schema_version !== null &&
              health?.database.schema_version !== undefined
                ? `v${health.database.schema_version}`
                : '—'}
            </dd>
            <dt>Stored Alerts</dt>
            <dd className="mono">
              {health?.database.alerts_count !== null &&
              health?.database.alerts_count !== undefined
                ? health.database.alerts_count
                : '—'}
            </dd>
          </dl>
          {health?.database.error ? (
            <div className="inline-error">{health.database.error}</div>
          ) : null}
        </section>

        {/* Wazuh Indexer Card */}
        <section className="card" aria-labelledby="card-indexer-heading">
          <div className="card-header">
            <h3 id="card-indexer-heading" className="card-title">
              Wazuh Indexer
            </h3>
            <StatusBadge
              tone={!health ? 'neutral' : indexerTone(health.indexer.status)}
              label={!health ? 'Unknown' : health.indexer.status}
            />
          </div>
          <dl className="kv-list">
            <dt>Configured</dt>
            <dd>{!health ? '—' : health.indexer.configured ? 'Yes' : 'No'}</dd>
            <dt>Cluster</dt>
            <dd className="mono">{health?.indexer.cluster_name ?? '—'}</dd>
            <dt>Version</dt>
            <dd className="mono">{health?.indexer.version ?? '—'}</dd>
            <dt>Alert Index</dt>
            <dd className="mono">{health?.indexer.alert_index ?? '—'}</dd>
          </dl>
          {health && !idxHealthy && health.indexer.error ? (
            <div className="inline-error">{health.indexer.error}</div>
          ) : null}
        </section>

        {/* TLS Verification Card */}
        <section className="card" aria-labelledby="card-tls-heading">
          <div className="card-header">
            <h3 id="card-tls-heading" className="card-title">
              TLS Verification
            </h3>
            <StatusBadge tone={!health ? 'neutral' : tls.tone} label={!health ? 'Unknown' : tls.label} />
          </div>
          <dl className="kv-list">
            <dt>Indexer TLS</dt>
            <dd>
              {!health || health.indexer.tls_verified === null
                ? 'Not verified / N/A'
                : health.indexer.tls_verified
                  ? 'Certificate Verified'
                  : 'Verification Failed'}
            </dd>
            <dt>Policy</dt>
            <dd>Strict verification required</dd>
          </dl>
        </section>
      </div>

      <ApiKeyPanel />
    </div>
  );
}
