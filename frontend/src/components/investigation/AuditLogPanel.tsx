import { useCallback, useEffect, useState } from 'react';
import { formatUtcTimestamp } from '../../api/alerts';
import { ApiError } from '../../api/client';
import { fetchIncidentAuditLog } from '../../api/investigation';
import type { AuditLogResponse } from '../../api/types';
import { StatusBadge } from '../StatusBadge';

interface AuditLogPanelProps {
  apiKey: string;
  incidentId: string;
}

/**
 * Read-only view of the append-only `incident_audit_log`.
 * Represents application & analyst actions — NOT security telemetry.
 * Intentionally exposes NO edit or delete controls.
 */
export function AuditLogPanel({ apiKey, incidentId }: AuditLogPanelProps) {
  const [actionDraft, setActionDraft] = useState('');
  const [appliedAction, setAppliedAction] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 100;

  const [data, setData] = useState<AuditLogResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadAudit = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchIncidentAuditLog(
          apiKey,
          incidentId,
          { limit, offset, action: appliedAction },
          signal,
        );
        setData(res);
      } catch (err) {
        if (signal?.aborted) return;
        setData(null);
        setErrorMsg(err instanceof ApiError ? err.detail ?? err.message : 'Unable to load audit log.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, incidentId, offset, appliedAction],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAudit(controller.signal);
    return () => controller.abort();
  }, [loadAudit]);

  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <div>
      <section className="filters-card" aria-label="Audit log filter">
        <div className="filters-actions" style={{ marginTop: 0 }}>
          <div className="toolbar">
            <StatusBadge tone="neutral" label="Append-Only — Application Actions" />
            <input
              aria-label="Filter by audit action"
              className="filter-input"
              type="text"
              placeholder="Action (e.g. note_updated)"
              value={actionDraft}
              onChange={(e) => setActionDraft(e.target.value)}
            />
            <button
              type="button"
              className="btn"
              onClick={() => {
                setOffset(0);
                setAppliedAction(actionDraft.trim());
              }}
            >
              Filter
            </button>
          </div>
          <button type="button" className="btn btn-primary" disabled={loading} onClick={() => void loadAudit()}>
            {loading ? 'Loading…' : 'Refresh Audit Log'}
          </button>
        </div>
        <p className="note-callout">
          Records SOAR application and analyst actions committed transactionally (not raw security telemetry). Audit records cannot be edited or deleted.
        </p>
      </section>

      {errorMsg ? (
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">Unable to Load Audit Log</div>
            <div className="banner-text">{errorMsg}</div>
          </div>
        </div>
      ) : null}

      <div className="table-card">
        {loading && !data ? (
          <div className="empty-state" role="status">
            Loading audit log…
          </div>
        ) : items.length === 0 && !errorMsg ? (
          <div className="empty-state">No audit records found.</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Timestamp (UTC)</th>
                  <th>Action</th>
                  <th>Actor (Claimed)</th>
                  <th>Entity</th>
                  <th>Description &amp; Change Values</th>
                </tr>
              </thead>
              <tbody>
                {items.map((entry) => (
                  <tr key={entry.audit_id}>
                    <td className="nowrap mono">#{entry.audit_id}</td>
                    <td className="nowrap mono">{formatUtcTimestamp(entry.occurred_at)}</td>
                    <td className="nowrap mono">{entry.action}</td>
                    <td className="mono">{entry.actor}</td>
                    <td className="mono">
                      {entry.entity_type ?? '—'}
                      {entry.entity_id ? ` / ${entry.entity_id}` : ''}
                    </td>
                    <td>
                      <div>{entry.description}</div>
                      {entry.previous_value !== null || entry.new_value !== null ? (
                        <pre className="json-mini">
                          {JSON.stringify(
                            { previous: entry.previous_value, next: entry.new_value },
                            null,
                            2,
                          )}
                        </pre>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {data && total > limit ? (
          <div className="pagination-bar">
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
    </div>
  );
}
