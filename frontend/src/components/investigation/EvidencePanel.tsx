import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { formatUtcTimestamp } from '../../api/alerts';
import { ApiError } from '../../api/client';
import { fetchIncidentEvidence } from '../../api/investigation';
import type { EvidenceItem, EvidenceListResponse } from '../../api/types';
import { RawEvidencePanel } from '../alerts/RawEvidencePanel';
import { SeverityBadge } from '../alerts/SeverityBadge';

interface EvidencePanelProps {
  apiKey: string;
  incidentId: string;
}

export function EvidencePanel({ apiKey, incidentId }: EvidencePanelProps) {
  const [offset, setOffset] = useState(0);
  const limit = 25;
  const [data, setData] = useState<EvidenceListResponse | null>(null);
  const [selected, setSelected] = useState<EvidenceItem | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadEvidence = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchIncidentEvidence(apiKey, incidentId, limit, offset, signal);
        setData(res);
        setSelected((prev) =>
          prev && res.items.some((i) => i.alert_identity === prev.alert_identity)
            ? res.items.find((i) => i.alert_identity === prev.alert_identity) ?? res.items[0] ?? null
            : res.items[0] ?? null,
        );
      } catch (err) {
        if (signal?.aborted) return;
        setData(null);
        setSelected(null);
        setErrorMsg(err instanceof ApiError ? err.detail ?? err.message : 'Unable to load evidence.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, incidentId, offset],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadEvidence(controller.signal);
    return () => controller.abort();
  }, [loadEvidence]);

  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <div>
      <div className="detail-topbar" style={{ marginBottom: 12 }}>
        <p className="note-callout" style={{ margin: 0 }}>
          Original Wazuh alert telemetry linked to this incident. Raw evidence is read-only and never modified.
        </p>
        <button type="button" className="btn btn-primary" disabled={loading} onClick={() => void loadEvidence()}>
          {loading ? 'Loading…' : 'Refresh Evidence'}
        </button>
      </div>

      {errorMsg ? (
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">Unable to Load Evidence</div>
            <div className="banner-text">{errorMsg}</div>
          </div>
        </div>
      ) : null}

      <div className="table-card" style={{ marginBottom: 16 }}>
        {loading && !data ? (
          <div className="empty-state" role="status">
            Loading linked evidence…
          </div>
        ) : items.length === 0 && !errorMsg ? (
          <div className="empty-state">No alerts are currently linked as evidence for this incident.</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule Level</th>
                  <th>Rule</th>
                  <th>Event ID</th>
                  <th>Source Host</th>
                  <th>Collecting Agent</th>
                  <th>Original Event Time</th>
                  <th>Wazuh Indexed Time</th>
                  <th>MITRE</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {items.map((ev) => {
                  const isSel = selected?.alert_identity === ev.alert_identity;
                  return (
                    <tr
                      key={ev.alert_identity}
                      className={isSel ? 'evidence-row-selected' : undefined}
                    >
                      <td className="nowrap">
                        <SeverityBadge level={ev.rule_level} />
                      </td>
                      <td className="table-desc-cell">
                        <span className="mono">{ev.rule_id ?? '—'}</span>
                        <div>{ev.rule_description ?? '—'}</div>
                      </td>
                      <td className="nowrap mono">{ev.event.event_id ?? '—'}</td>
                      <td className="mono">{ev.source_computer ?? '—'}</td>
                      <td className="mono">{ev.agent.agent_name ?? '—'}</td>
                      <td className="nowrap">{formatUtcTimestamp(ev.timestamps.original_event_timestamp)}</td>
                      <td className="nowrap">{formatUtcTimestamp(ev.timestamps.wazuh_indexed_timestamp)}</td>
                      <td>
                        {ev.mitre_ids.length > 0 ? (
                          <div className="mitre-tags">
                            {ev.mitre_ids.map((m) => (
                              <span key={m} className="mitre-tag">
                                {m}
                              </span>
                            ))}
                          </div>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td>
                        <button
                          type="button"
                          className={`btn${isSel ? ' btn-primary' : ''}`}
                          onClick={() => setSelected(ev)}
                        >
                          {isSel ? 'Selected' : 'Inspect'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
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

      {selected ? (
        <div>
          <section className="card" style={{ marginBottom: 16 }} aria-labelledby="ev-detail-heading">
            <div className="card-header">
              <div>
                <h3 id="ev-detail-heading" className="card-title">
                  Normalized Evidence Details
                </h3>
                <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  {selected.alert_identity}
                </span>
              </div>
              <Link
                className="btn"
                to={`/alerts/${encodeURIComponent(selected.alert_identity)}`}
              >
                Open Alert Detail
              </Link>
            </div>

            <div className="detail-grid" style={{ marginBottom: 0 }}>
              <dl className="kv-list-left">
                <dt>Source Host (Sysmon)</dt>
                <dd className="mono">{selected.source_computer ?? '—'}</dd>
                <dt>Collecting Agent</dt>
                <dd className="mono">
                  {selected.agent.agent_name ?? '—'}
                  {selected.agent.agent_id ? ` (ID ${selected.agent.agent_id})` : ''}
                </dd>
                <dt>Agent IP</dt>
                <dd className="mono">{selected.agent.agent_ip ?? '—'}</dd>
                <dt>Original Event Time</dt>
                <dd className="mono">{formatUtcTimestamp(selected.timestamps.original_event_timestamp)}</dd>
                <dt>Wazuh Indexed Time</dt>
                <dd className="mono">{formatUtcTimestamp(selected.timestamps.wazuh_indexed_timestamp)}</dd>
                <dt>User Account</dt>
                <dd className="mono">{selected.process.user_account ?? '—'}</dd>
              </dl>

              <dl className="kv-list-left">
                <dt>Source Image</dt>
                <dd className="mono">{selected.process.source_image ?? '—'}</dd>
                <dt>Target Image / File</dt>
                <dd className="mono">{selected.process.target_image ?? '—'}</dd>
                <dt>Granted Access</dt>
                <dd className="mono">{selected.process.granted_access ?? '—'}</dd>
                <dt>Command Line</dt>
                <dd className="mono">{selected.process.command_line ?? '—'}</dd>
                <dt>Parent Image</dt>
                <dd className="mono">{selected.process.parent_image ?? '—'}</dd>
                <dt>Call Trace</dt>
                <dd className="mono">{selected.process.call_trace ?? '—'}</dd>
              </dl>
            </div>
          </section>

          <RawEvidencePanel rawAlert={selected.raw_alert} />
        </div>
      ) : null}
    </div>
  );
}
