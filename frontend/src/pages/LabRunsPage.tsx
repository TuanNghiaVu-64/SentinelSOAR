import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { formatUtcTimestamp } from '../api/alerts';
import { ApiError } from '../api/client';
import { fetchRuns, stopRun } from '../api/lab';
import type { RunRecord } from '../api/types';
import { ProvenanceBadge, runStatusTone } from '../components/ProvenanceBadge';
import { StatusBadge } from '../components/StatusBadge';
import { useApiKey } from '../context/ApiKeyContext';

export function LabRunsPage() {
  const { apiKey, hasApiKey } = useApiKey();
  const [runs, setRuns] = useState<RunRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [runType, setRunType] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) return;
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchRuns(
          apiKey,
          { limit: 50, offset: 0, run_type: runType || undefined, status: statusFilter || undefined },
          signal,
        );
        setRuns(res.items);
        setTotal(res.total);
      } catch (err) {
        if (signal?.aborted) return;
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load runs.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, hasApiKey, runType, statusFilter],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  async function handleStop(runId: string) {
    try {
      await stopRun(apiKey, runId);
      await load();
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to stop run.');
    }
  }

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>Configure your local <code>X-API-Key</code> on the Overview page to view runs.</p>
        <Link to="/" className="btn btn-primary">Configure API Key on Overview</Link>
      </section>
    );
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Attack Lab Runs &amp; Provenance</h2>
          <p className="page-subtitle">All tracked historical replay and synthetic simulation executions ({total}).</p>
        </div>
        <div className="toolbar">
          <select className="filter-select" value={runType} onChange={(e) => setRunType(e.target.value)} aria-label="Filter by run type">
            <option value="">All modes</option>
            <option value="historical_replay">Historical Replay</option>
            <option value="synthetic_simulation">Synthetic Simulation</option>
          </select>
          <select className="filter-select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Filter by status">
            <option value="">All statuses</option>
            <option value="running">running</option>
            <option value="completed">completed</option>
            <option value="stopped">stopped</option>
            <option value="partial_failure">partial_failure</option>
            <option value="failed">failed</option>
          </select>
          <button type="button" className="btn" onClick={() => void load()} disabled={loading}>Refresh</button>
        </div>
      </div>

      {errorMsg ? (
        <div className="banner error" role="alert"><div className="banner-text">{errorMsg}</div></div>
      ) : null}

      <div className="table-card">
        {loading && runs.length === 0 ? (
          <div className="empty-state">Loading runs…</div>
        ) : runs.length === 0 ? (
          <div className="empty-state">No replay or simulation runs recorded yet.</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Run ID</th>
                  <th>Mode</th>
                  <th>Source</th>
                  <th>Simulated Host</th>
                  <th>Status</th>
                  <th>Delivered / Planned</th>
                  <th>Linked Alerts</th>
                  <th>Started</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((r) => (
                  <tr key={r.run_id}>
                    <td className="mono nowrap">
                      <Link className="table-link" to={`/lab/runs/${encodeURIComponent(r.run_id)}`}>{r.run_id}</Link>
                    </td>
                    <td><ProvenanceBadge sourceMode={r.run_type} runId={r.run_id} /></td>
                    <td>
                      <div>{r.source_name}</div>
                      <div className="muted-cell mono" style={{ fontSize: 11 }}>{r.source_ref_id}</div>
                    </td>
                    <td className="mono">{r.simulated_host ?? '— (original)'}</td>
                    <td><StatusBadge tone={runStatusTone(r.status)} label={r.status} /></td>
                    <td className="mono nowrap">{r.delivered_events} / {r.planned_events}</td>
                    <td className="mono nowrap">
                      <Link className="table-link" to={`/alerts?run_id=${encodeURIComponent(r.run_id)}`}>
                        {r.linked_alerts_count}
                      </Link>
                    </td>
                    <td className="nowrap">{formatUtcTimestamp(r.started_at)}</td>
                    <td>
                      {r.status === 'running' ? (
                        <button type="button" className="btn" onClick={() => void handleStop(r.run_id)}>Stop</button>
                      ) : (
                        <Link className="btn" to={`/lab/runs/${encodeURIComponent(r.run_id)}`}>Inspect</Link>
                      )}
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
