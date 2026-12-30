import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { formatUtcTimestamp } from '../api/alerts';
import { ApiError } from '../api/client';
import { fetchIncidents } from '../api/incidents';
import type { IncidentListResponse } from '../api/types';
import {
  IncidentSeverityBadge,
  IncidentStatusBadge,
} from '../components/incidents/IncidentBadges';
import { useApiKey } from '../context/ApiKeyContext';

/**
 * Index route (`/investigations`) letting analysts pick an existing incident
 * to open its dedicated Investigation Workspace (`/incidents/:id/investigation`).
 */
export function InvestigationsIndexPage() {
  const { apiKey, hasApiKey } = useApiKey();
  const [data, setData] = useState<IncidentListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) return;
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchIncidents(apiKey, {}, 50, 0, signal);
        setData(res);
      } catch (err) {
        if (signal?.aborted) return;
        setData(null);
        setErrorMsg(err instanceof ApiError ? err.detail ?? err.message : 'Unable to load incidents.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, hasApiKey],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadList(controller.signal);
    return () => controller.abort();
  }, [loadList]);

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>
          Configure your local <code>X-API-Key</code> on the Overview page to select an incident for
          investigation.
        </p>
        <Link to="/" className="btn btn-primary">
          Configure API Key on Overview
        </Link>
      </section>
    );
  }

  const items = data?.items ?? [];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Investigations</h2>
          <p className="page-subtitle">
            Select an existing incident to open its chronological timeline, evidence explorer, notes, structured findings, and audit log.
          </p>
        </div>
        <button type="button" className="btn" disabled={loading} onClick={() => void loadList()}>
          {loading ? 'Loading…' : 'Refresh'}
        </button>
      </div>

      {errorMsg ? (
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">Unable to Load Incidents</div>
            <div className="banner-text">{errorMsg}</div>
          </div>
        </div>
      ) : null}

      <div className="table-card">
        {loading && !data ? (
          <div className="empty-state" role="status">Loading incidents…</div>
        ) : items.length === 0 && !errorMsg ? (
          <div className="empty-state">
            No incidents exist yet. Create one under{' '}
            <Link to="/incidents" className="table-link">
              Incidents
            </Link>{' '}
            to begin an investigation.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Incident ID</th>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Linked Alerts</th>
                  <th>Updated (UTC)</th>
                  <th>Workspace</th>
                </tr>
              </thead>
              <tbody>
                {items.map((inc) => (
                  <tr key={inc.incident_id}>
                    <td className="mono nowrap">{inc.incident_id}</td>
                    <td className="table-desc-cell">{inc.title}</td>
                    <td>
                      <IncidentSeverityBadge severity={inc.severity} />
                    </td>
                    <td>
                      <IncidentStatusBadge status={inc.status} />
                    </td>
                    <td className="mono">{inc.alert_count}</td>
                    <td className="nowrap">{formatUtcTimestamp(inc.updated_at)}</td>
                    <td>
                      <Link
                        className="btn btn-primary"
                        to={`/incidents/${encodeURIComponent(inc.incident_id)}/investigation`}
                      >
                        Open Workspace
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
