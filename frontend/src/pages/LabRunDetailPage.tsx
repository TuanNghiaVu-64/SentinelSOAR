import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { formatUtcTimestamp } from '../api/alerts';
import { ApiError } from '../api/client';
import { fetchRunAlerts, fetchRunDetail, fetchRunTelemetry, stopRun } from '../api/lab';
import type { AlertSummary, RunRecord, TelemetryRecord } from '../api/types';
import { SeverityBadge } from '../components/alerts/SeverityBadge';
import { ProvenanceBadge, runStatusTone } from '../components/ProvenanceBadge';
import { StatusBadge } from '../components/StatusBadge';
import { useApiKey } from '../context/ApiKeyContext';

export function LabRunDetailPage() {
  const { runId } = useParams<{ runId: string }>();
  const { apiKey, hasApiKey } = useApiKey();

  const [run, setRun] = useState<RunRecord | null>(null);
  const [tab, setTab] = useState<'telemetry' | 'alerts'>('telemetry');
  const [telemetry, setTelemetry] = useState<TelemetryRecord[]>([]);
  const [alerts, setAlerts] = useState<AlertSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadAll = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey || !runId) return;
      setLoading(true);
      setErrorMsg(null);
      try {
        const [r, tel, al] = await Promise.all([
          fetchRunDetail(apiKey, runId, signal),
          fetchRunTelemetry(apiKey, runId, 50, 0, undefined, signal),
          fetchRunAlerts(apiKey, runId, 50, 0, signal),
        ]);
        setRun(r);
        setTelemetry(tel.items);
        setAlerts(al.items);
      } catch (err) {
        if (signal?.aborted) return;
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load run detail.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, hasApiKey, runId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => controller.abort();
  }, [loadAll]);

  // Poll gently ONLY while the run is actively executing.
  useEffect(() => {
    if (!run || run.status !== 'running') return;
    const timer = window.setInterval(() => {
      void loadAll();
    }, 2500);
    return () => window.clearInterval(timer);
  }, [run, loadAll]);

  async function handleStop() {
    if (!runId) return;
    try {
      await stopRun(apiKey, runId);
      await loadAll();
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to stop run.');
    }
  }

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <Link to="/" className="btn btn-primary">Configure API Key on Overview</Link>
      </section>
    );
  }

  if (!run && loading) {
    return <div className="banner neutral"><div className="banner-title">Loading run…</div></div>;
  }

  if (errorMsg && !run) {
    return (
      <div>
        <Link to="/lab/runs" className="btn" style={{ marginBottom: 12 }}>Back to Runs</Link>
        <div className="banner error" role="alert"><div className="banner-text">{errorMsg}</div></div>
      </div>
    );
  }

  if (!run) return null;

  const pct = run.planned_events > 0 ? Math.min(100, Math.round((run.generated_events / run.planned_events) * 100)) : 0;

  return (
    <div>
      <div className="detail-topbar">
        <div>
          <Link to="/lab/runs" className="btn" style={{ marginRight: 10 }}>Back to Runs</Link>
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>{run.run_id}</span>
        </div>
        <div className="toolbar">
          <ProvenanceBadge sourceMode={run.run_type} runId={run.run_id} />
          <StatusBadge tone={runStatusTone(run.status)} label={run.status} />
          {run.status === 'running' ? (
            <button type="button" className="btn" onClick={() => void handleStop()}>Stop Run</button>
          ) : null}
          <Link to={`/assets?run_id=${encodeURIComponent(run.run_id)}`} className="btn">
            Simulated Assets
          </Link>
          <button type="button" className="btn" onClick={() => void loadAll()} disabled={loading}>Refresh</button>
        </div>
      </div>

      <div className="page-header" style={{ marginBottom: 12 }}>
        <div>
          <h2 className="page-title">{run.source_name}</h2>
          <p className="page-subtitle mono">{run.source_ref_id}</p>
        </div>
      </div>

      <div className={run.run_type === 'synthetic_simulation' ? 'banner warning' : 'banner neutral'}>
        <div className="banner-text">
          {run.run_type === 'synthetic_simulation'
            ? 'Synthetic Simulation — telemetry generated in Python (synthetic=true). No real OS attack was executed.'
            : 'Historical Replay — read-only Splunk Attack Data (synthetic=false). Original Sysmon timestamps and hostnames preserved.'}
        </div>
      </div>

      {errorMsg ? (
        <div className="banner error" role="alert"><div className="banner-text">{errorMsg}</div></div>
      ) : null}

      <div className="card" style={{ marginBottom: 16 }}>
        <dl className="kv-list-left">
          <dt>Operator (Claimed / Auth)</dt>
          <dd className="mono">{run.created_by} / {run.auth_principal}</dd>
          <dt>Simulated Host</dt>
          <dd className="mono">{run.simulated_host ?? '— (preserves original computer)'}</dd>
          <dt>Progress</dt>
          <dd className="mono">
            {run.delivered_events} delivered, {run.skipped_duplicates} skipped, {run.failed_events} failed (of {run.planned_events} planned)
          </dd>
          <dt>Linked Wazuh Alerts</dt>
          <dd className="mono">{run.linked_alerts_count}</dd>
          <dt>Started / Ended</dt>
          <dd className="mono">{formatUtcTimestamp(run.started_at)} / {formatUtcTimestamp(run.ended_at)}</dd>
        </dl>
        <div className="progress-track" aria-label={`Progress ${pct}%`}>
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
        {run.error_summary ? <div className="inline-error">{run.error_summary}</div> : null}
      </div>

      <div className="tab-bar" role="tablist">
        <button type="button" role="tab" aria-selected={tab === 'telemetry'} className={`tab-btn${tab === 'telemetry' ? ' active' : ''}`} onClick={() => setTab('telemetry')}>
          Generated Telemetry ({telemetry.length})
        </button>
        <button type="button" role="tab" aria-selected={tab === 'alerts'} className={`tab-btn${tab === 'alerts' ? ' active' : ''}`} onClick={() => setTab('alerts')}>
          Linked Wazuh Alerts ({alerts.length})
        </button>
      </div>

      {tab === 'telemetry' ? (
        <div className="table-card">
          {telemetry.length === 0 ? (
            <div className="empty-state">No telemetry records recorded for this run yet.</div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Event ID</th>
                    <th>Source Computer</th>
                    <th>Event Timestamp</th>
                    <th>Delivery</th>
                    <th>Fingerprint</th>
                  </tr>
                </thead>
                <tbody>
                  {telemetry.map((t) => (
                    <tr key={t.telemetry_id}>
                      <td className="mono">{t.event_seq}</td>
                      <td className="mono">{t.event_id ?? '—'}</td>
                      <td className="mono">{t.source_computer ?? '—'}</td>
                      <td className="nowrap mono">{formatUtcTimestamp(t.event_timestamp)}</td>
                      <td>
                        <StatusBadge
                          tone={t.delivery_status === 'delivered' ? 'ok' : t.delivery_status === 'failed' ? 'error' : 'neutral'}
                          label={t.delivery_status}
                        />
                        {t.delivery_error ? <div className="danger-text" style={{ fontSize: 11 }}>{t.delivery_error}</div> : null}
                      </td>
                      <td className="mono" style={{ fontSize: 11 }}>{t.event_fingerprint.slice(0, 16)}…</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <div className="table-card">
          {alerts.length === 0 ? (
            <div className="empty-state">
              No Wazuh alerts are linked to this run yet. Wait a few seconds for the Wazuh Agent &rarr; Indexer pipeline, then run <code>POST /api/v1/alerts/sync</code>.
            </div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Rule Level</th>
                    <th>Rule ID</th>
                    <th>Description</th>
                    <th>Event ID</th>
                    <th>Source Host</th>
                    <th>Agent</th>
                    <th>Indexed Time</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((a) => (
                    <tr key={a.alert_identity}>
                      <td><SeverityBadge level={a.rule_level} /></td>
                      <td className="mono">
                        <Link className="table-link" to={`/alerts/${encodeURIComponent(a.alert_identity)}`}>{a.rule_id ?? '—'}</Link>
                      </td>
                      <td>{a.rule_description ?? '—'}</td>
                      <td className="mono">{a.event_id ?? '—'}</td>
                      <td className="mono">{a.source_computer ?? '—'}</td>
                      <td className="mono">{a.agent_name ?? '—'}</td>
                      <td className="nowrap">{formatUtcTimestamp(a.indexed_timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
