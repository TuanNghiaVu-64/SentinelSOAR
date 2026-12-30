import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { formatUtcTimestamp } from '../../api/alerts';
import { ApiError } from '../../api/client';
import { fetchIncidentTimeline, timelineVisualCategory } from '../../api/investigation';
import type { TimelineResponse } from '../../api/types';
import { StatusBadge } from '../StatusBadge';

interface TimelinePanelProps {
  apiKey: string;
  incidentId: string;
}

export function TimelinePanel({ apiKey, incidentId }: TimelinePanelProps) {
  const [includeSecurity, setIncludeSecurity] = useState(true);
  const [eventTypeFilter, setEventTypeFilter] = useState('');
  const [appliedEventType, setAppliedEventType] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 100;

  const [data, setData] = useState<TimelineResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadTimeline = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchIncidentTimeline(
          apiKey,
          incidentId,
          {
            limit,
            offset,
            includeSecurityEvents: includeSecurity,
            eventType: appliedEventType,
          },
          signal,
        );
        setData(res);
      } catch (err) {
        if (signal?.aborted) return;
        setData(null);
        setErrorMsg(err instanceof ApiError ? err.detail ?? err.message : 'Unable to load timeline.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, incidentId, offset, includeSecurity, appliedEventType],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadTimeline(controller.signal);
    return () => controller.abort();
  }, [loadTimeline]);

  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <div>
      <section className="filters-card" aria-label="Timeline controls">
        <div className="filters-actions" style={{ marginTop: 0 }}>
          <div className="toolbar">
            <label className="auto-refresh-label">
              <input
                type="checkbox"
                checked={includeSecurity}
                onChange={(e) => {
                  setOffset(0);
                  setIncludeSecurity(e.target.checked);
                }}
              />
              Include linked security telemetry
            </label>
            <input
              aria-label="Filter by event type"
              className="filter-input"
              type="text"
              placeholder="Event type (e.g. alert_status_changed)"
              value={eventTypeFilter}
              onChange={(e) => setEventTypeFilter(e.target.value)}
            />
            <button
              type="button"
              className="btn"
              onClick={() => {
                setOffset(0);
                setAppliedEventType(eventTypeFilter.trim());
              }}
            >
              Filter
            </button>
          </div>
          <button type="button" className="btn btn-primary" disabled={loading} onClick={() => void loadTimeline()}>
            {loading ? 'Loading…' : 'Refresh Timeline'}
          </button>
        </div>
        <p className="note-callout">
          Chronological backend view distinguishing <strong>Security Telemetry</strong> (sorted by original Sysmon event time), <strong>Incident Lifecycle</strong>, <strong>Alert Status Changes</strong>, <strong>Analyst Actions</strong>, and <strong>Response Actions</strong>.
        </p>
      </section>

      {errorMsg ? (
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">Unable to Load Timeline</div>
            <div className="banner-text">{errorMsg}</div>
          </div>
        </div>
      ) : null}

      {loading && !data ? (
        <div className="card empty-state" role="status">
          Loading chronological timeline…
        </div>
      ) : items.length === 0 && !errorMsg ? (
        <div className="card empty-state">No timeline entries found for this incident.</div>
      ) : (
        <div className="timeline-list">
          {items.map((entry) => {
            const vis = timelineVisualCategory(entry.source_category, entry.event_type);
            const meta = entry.metadata ?? {};
            const isSecurity = entry.source_category === 'security_event';
            const alertId =
              typeof meta['alert_identity'] === 'string' ? meta['alert_identity'] : null;
            const entityId = typeof meta['entity_id'] === 'string' ? meta['entity_id'] : null;
            const indexedTs =
              typeof meta['wazuh_indexed_timestamp'] === 'string'
                ? meta['wazuh_indexed_timestamp']
                : null;
            const origTs =
              typeof meta['original_event_timestamp'] === 'string'
                ? meta['original_event_timestamp']
                : null;
            const sourceHost =
              typeof meta['source_computer'] === 'string' ? meta['source_computer'] : null;
            const agentName =
              typeof meta['collecting_agent_name'] === 'string'
                ? meta['collecting_agent_name']
                : null;

            return (
              <article key={entry.event_id} className={`timeline-entry ${vis.cssClass}`}>
                <div className="timeline-header">
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                    <StatusBadge tone={vis.tone} label={vis.badgeLabel} />
                    <span className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {entry.event_type}
                    </span>
                  </div>
                  <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    {isSecurity
                      ? `Original Event: ${origTs ? formatUtcTimestamp(origTs) : '—'}`
                      : `Action Time: ${entry.event_timestamp ? formatUtcTimestamp(entry.event_timestamp) : '—'}`}
                  </span>
                </div>

                <p className="timeline-desc">{entry.description}</p>

                <div className="timeline-meta">
                  <span>
                    <strong>{isSecurity ? 'Source:' : 'Actor (claimed):'}</strong>{' '}
                    <span className="mono">{entry.actor || '—'}</span>
                  </span>

                  {isSecurity ? (
                    <>
                      <span>
                        <strong>Wazuh Indexed:</strong>{' '}
                        <span className="mono">{indexedTs ? formatUtcTimestamp(indexedTs) : '—'}</span>
                      </span>
                      <span>
                        <strong>Source Host:</strong>{' '}
                        <span className="mono">{sourceHost ?? '—'}</span>
                      </span>
                      <span>
                        <strong>Collecting Agent:</strong>{' '}
                        <span className="mono">{agentName ?? '—'}</span>
                      </span>
                    </>
                  ) : null}

                  {alertId ? (
                    <span>
                      <strong>Alert:</strong>{' '}
                      <Link className="table-link mono" to={`/alerts/${encodeURIComponent(alertId)}`}>
                        {alertId}
                      </Link>
                    </span>
                  ) : null}

                  {!alertId && entityId ? (
                    <span>
                      <strong>Entity:</strong> <span className="mono">{entityId}</span>
                    </span>
                  ) : null}
                </div>
              </article>
            );
          })}
        </div>
      )}

      {data && total > limit ? (
        <div className="pagination-bar" style={{ marginTop: 12, borderRadius: 'var(--radius-sm)' }}>
          <span>
            Showing {offset + 1}–{Math.min(offset + items.length, total)} of {total}
          </span>
          <div className="pagination-controls">
            <button
              type="button"
              className="btn"
              disabled={loading || offset === 0}
              onClick={() => setOffset((p) => Math.max(0, p - limit))}
            >
              Previous
            </button>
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
  );
}
