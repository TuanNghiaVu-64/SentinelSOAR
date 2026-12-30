import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { formatUtcTimestamp } from '../api/alerts';
import { ApiError } from '../api/client';
import { fetchIncidents, formatClassificationLabel } from '../api/incidents';
import {
  INCIDENT_CLASSIFICATION_OPTIONS,
  INCIDENT_PRIORITY_OPTIONS,
  INCIDENT_SEVERITY_OPTIONS,
  INCIDENT_STATUS_OPTIONS,
  type IncidentClassification,
  type IncidentFilters,
  type IncidentListResponse,
  type IncidentPriority,
  type IncidentSeverity,
  type IncidentStatus,
} from '../api/types';
import { CorrelationWorkspace } from '../components/incidents/CorrelationWorkspace';
import {
  IncidentPriorityBadge,
  IncidentSeverityBadge,
  IncidentStatusBadge,
} from '../components/incidents/IncidentBadges';
import { IncidentCreateForm } from '../components/incidents/IncidentCreateForm';
import { useApiKey } from '../context/ApiKeyContext';

const PAGE_SIZE_OPTIONS = [10, 25, 50, 100] as const;

export function IncidentsPage() {
  const { apiKey, hasApiKey } = useApiKey();
  const navigate = useNavigate();

  const [activeTab, setActiveTab] = useState<'list' | 'correlation'>('list');
  const [showCreateForm, setShowCreateForm] = useState(false);

  const [draftFilters, setDraftFilters] = useState<IncidentFilters>({});
  const [appliedFilters, setAppliedFilters] = useState<IncidentFilters>({});
  const [limit, setLimit] = useState<number>(25);
  const [offset, setOffset] = useState<number>(0);

  const [data, setData] = useState<IncidentListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  const loadIncidents = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) {
        setData(null);
        setLoading(false);
        return;
      }
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchIncidents(apiKey, appliedFilters, limit, offset, signal);
        setData(res);
      } catch (err) {
        if (signal?.aborted) return;
        setData(null);
        if (err instanceof ApiError) {
          setErrorMsg(err.detail ?? err.message);
        } else {
          setErrorMsg('Unexpected error while loading incidents.');
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [apiKey, hasApiKey, appliedFilters, limit, offset],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadIncidents(controller.signal);
    return () => controller.abort();
  }, [loadIncidents, reloadTick]);

  function handleApplyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setOffset(0);
    setAppliedFilters(draftFilters);
  }

  function handleClearFilters() {
    setDraftFilters({});
    setAppliedFilters({});
    setOffset(0);
  }

  if (!hasApiKey) {
    return (
      <section className="placeholder-box" aria-labelledby="incidents-auth-needed">
        <h2 id="incidents-auth-needed">API Key Required</h2>
        <p>
          Incident and correlation endpoints require your local <code>X-API-Key</code>. Enter it in
          memory on the Overview page first.
        </p>
        <Link to="/" className="btn btn-primary">
          Configure API Key on Overview
        </Link>
      </section>
    );
  }

  const total = data?.total ?? 0;
  const items = data?.items ?? [];
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = total === 0 ? 0 : Math.min(offset + items.length, total);

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Incidents &amp; Explainable Correlation</h2>
          <p className="page-subtitle">
            Manage analyst incidents separately from raw Wazuh alerts, and inspect read-only deterministic correlation suggestions.
          </p>
        </div>

        <div className="toolbar">
          {activeTab === 'list' ? (
            <>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setShowCreateForm((prev) => !prev)}
              >
                {showCreateForm ? 'Close Form' : 'Create Incident'}
              </button>
              <button
                type="button"
                className="btn"
                disabled={loading}
                onClick={() => setReloadTick((prev) => prev + 1)}
              >
                {loading ? 'Loading…' : 'Refresh'}
              </button>
            </>
          ) : null}
        </div>
      </div>

      <div className="tab-bar" role="tablist" aria-label="Incidents workspace tabs">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'list'}
          className={`tab-btn${activeTab === 'list' ? ' active' : ''}`}
          onClick={() => setActiveTab('list')}
        >
          Incidents List {data ? `(${total})` : ''}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'correlation'}
          className={`tab-btn${activeTab === 'correlation' ? ' active' : ''}`}
          onClick={() => setActiveTab('correlation')}
        >
          Correlation Suggestions
        </button>
      </div>

      {activeTab === 'correlation' ? (
        <CorrelationWorkspace
          apiKey={apiKey}
          onIncidentCreated={() => setReloadTick((prev) => prev + 1)}
        />
      ) : (
        <div>
          {showCreateForm ? (
            <IncidentCreateForm
              apiKey={apiKey}
              onCreated={(created) => {
                setShowCreateForm(false);
                navigate(`/incidents/${encodeURIComponent(created.incident_id)}`);
              }}
              onCancel={() => setShowCreateForm(false)}
            />
          ) : null}

          <section className="filters-card" aria-label="Incident filters">
            <form onSubmit={handleApplyFilters}>
              <div className="filters-grid">
                <div className="filter-field">
                  <label htmlFor="inc-filter-status">Status</label>
                  <select
                    id="inc-filter-status"
                    className="filter-select"
                    value={draftFilters.status ?? ''}
                    onChange={(e) =>
                      setDraftFilters((p) => ({
                        ...p,
                        status: e.target.value as IncidentStatus | '',
                      }))
                    }
                  >
                    <option value="">All statuses</option>
                    {INCIDENT_STATUS_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="filter-field">
                  <label htmlFor="inc-filter-severity">Severity</label>
                  <select
                    id="inc-filter-severity"
                    className="filter-select"
                    value={draftFilters.severity ?? ''}
                    onChange={(e) =>
                      setDraftFilters((p) => ({
                        ...p,
                        severity: e.target.value as IncidentSeverity | '',
                      }))
                    }
                  >
                    <option value="">All severities</option>
                    {INCIDENT_SEVERITY_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="filter-field">
                  <label htmlFor="inc-filter-priority">Priority</label>
                  <select
                    id="inc-filter-priority"
                    className="filter-select"
                    value={draftFilters.priority ?? ''}
                    onChange={(e) =>
                      setDraftFilters((p) => ({
                        ...p,
                        priority: e.target.value as IncidentPriority | '',
                      }))
                    }
                  >
                    <option value="">All priorities</option>
                    {INCIDENT_PRIORITY_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt.toUpperCase()}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="filter-field">
                  <label htmlFor="inc-filter-class">Classification</label>
                  <select
                    id="inc-filter-class"
                    className="filter-select"
                    value={draftFilters.classification ?? ''}
                    onChange={(e) =>
                      setDraftFilters((p) => ({
                        ...p,
                        classification: e.target.value as IncidentClassification | '',
                      }))
                    }
                  >
                    <option value="">All classifications</option>
                    {INCIDENT_CLASSIFICATION_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {formatClassificationLabel(opt)}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="filter-field">
                  <label htmlFor="inc-filter-assigned">Assigned Analyst</label>
                  <input
                    id="inc-filter-assigned"
                    className="filter-input"
                    type="text"
                    placeholder="e.g. analyst1"
                    value={draftFilters.assigned_to ?? ''}
                    onChange={(e) =>
                      setDraftFilters((p) => ({ ...p, assigned_to: e.target.value }))
                    }
                  />
                </div>
              </div>

              <div className="filters-actions">
                <span className="helper-text" style={{ margin: 0 }}>
                  Server-side filters on <code>GET /api/v1/incidents</code>.
                </span>
                <div className="toolbar">
                  <button type="button" className="btn" onClick={handleClearFilters}>
                    Clear Filters
                  </button>
                  <button type="submit" className="btn btn-primary" disabled={loading}>
                    Apply Filters
                  </button>
                </div>
              </div>
            </form>
          </section>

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
              <div className="empty-state" role="status">
                Loading incidents…
              </div>
            ) : items.length === 0 && !errorMsg ? (
              <div className="empty-state">
                No incidents found. Create one manually or review the{' '}
                <button
                  type="button"
                  className="btn"
                  style={{ marginLeft: 6 }}
                  onClick={() => setActiveTab('correlation')}
                >
                  Correlation Suggestions
                </button>{' '}
                tab.
              </div>
            ) : items.length > 0 ? (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Incident ID</th>
                      <th>Title</th>
                      <th>Severity</th>
                      <th>Priority</th>
                      <th>Status</th>
                      <th>Classification</th>
                      <th>Assigned</th>
                      <th>Alerts</th>
                      <th>Created (UTC)</th>
                      <th>Updated (UTC)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((inc) => {
                      const path = `/incidents/${encodeURIComponent(inc.incident_id)}`;
                      return (
                        <tr key={inc.incident_id}>
                          <td className="nowrap mono">
                            <Link className="table-link" to={path}>
                              {inc.incident_id}
                            </Link>
                          </td>
                          <td className="table-desc-cell">
                            <Link className="table-link" to={path}>
                              {inc.title}
                            </Link>
                          </td>
                          <td className="nowrap">
                            <IncidentSeverityBadge severity={inc.severity} />
                          </td>
                          <td className="nowrap">
                            <IncidentPriorityBadge priority={inc.priority} />
                          </td>
                          <td className="nowrap">
                            <IncidentStatusBadge status={inc.status} />
                          </td>
                          <td className="nowrap">{formatClassificationLabel(inc.classification)}</td>
                          <td className="mono">{inc.assigned_to ?? '—'}</td>
                          <td className="mono">{inc.alert_count}</td>
                          <td className="nowrap">{formatUtcTimestamp(inc.created_at)}</td>
                          <td className="nowrap">{formatUtcTimestamp(inc.updated_at)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : null}

            {data ? (
              <div className="pagination-bar">
                <div className="pagination-controls">
                  <label htmlFor="inc-page-size">Page size:</label>
                  <select
                    id="inc-page-size"
                    className="filter-select"
                    value={limit}
                    onChange={(e) => {
                      setOffset(0);
                      setLimit(Number(e.target.value));
                    }}
                  >
                    {PAGE_SIZE_OPTIONS.map((sz) => (
                      <option key={sz} value={sz}>
                        {sz}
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
                    onClick={() => setOffset((p) => Math.max(0, p - limit))}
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
                    onClick={() => setOffset((p) => p + limit)}
                  >
                    Next
                  </button>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}
