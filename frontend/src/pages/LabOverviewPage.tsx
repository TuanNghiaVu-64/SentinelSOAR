import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiError } from '../api/client';
import { fetchDatasets, fetchRuns, fetchScenarios } from '../api/lab';
import { useApiKey } from '../context/ApiKeyContext';

export function LabOverviewPage() {
  const { apiKey, hasApiKey } = useApiKey();
  const [counts, setCounts] = useState<{
    supportedDatasets: number;
    totalDatasets: number;
    scenarios: number;
    runs: number;
  } | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) {
        setCounts(null);
        return;
      }
      setLoading(true);
      setErrorMsg(null);
      try {
        const [ds, sc, runs] = await Promise.all([
          fetchDatasets(apiKey, signal),
          fetchScenarios(apiKey, signal),
          fetchRuns(apiKey, { limit: 1, offset: 0 }, signal),
        ]);
        setCounts({
          supportedDatasets: ds.items.filter((d) => d.supported).length,
          totalDatasets: ds.total,
          scenarios: sc.total,
          runs: runs.total,
        });
      } catch (err) {
        if (signal?.aborted) return;
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load Attack Lab summary.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, hasApiKey],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>
          Configure your local <code>X-API-Key</code> on the Overview page to access Attack Lab
          datasets, synthetic scenarios, and run tracking.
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
          <h2 className="page-title">Attack Lab</h2>
          <p className="page-subtitle">
            Generate controlled Sysmon telemetry through the real Wazuh Agent &rarr; Manager &rarr; Indexer detection pipeline without running real attacks.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void load()} disabled={loading}>
          {loading ? 'Loading…' : 'Refresh'}
        </button>
      </div>

      <div className="banner neutral">
        <div>
          <div className="banner-title">Safety &amp; Provenance Separation</div>
          <div className="banner-text">
            <strong>Historical Replay</strong> preserves original timestamps and computer names from read-only Splunk Attack Data.{' '}
            <strong>Synthetic Simulation</strong> emits deterministic Sysmon-shaped JSON tagged <code>synthetic=true</code> with unique <code>sim-win-*.lab.local</code> hostnames — zero real OS commands or endpoint attacks are executed.
          </div>
        </div>
      </div>

      {errorMsg ? (
        <div className="banner error" role="alert">
          <div className="banner-text">{errorMsg}</div>
        </div>
      ) : null}

      <div className="cards-grid">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Historical Replay</h3>
          </div>
          <p className="helper-text" style={{ marginBottom: 12 }}>
            Supported Sysmon XML datasets:{' '}
            <strong className="mono">{counts ? `${counts.supportedDatasets} / ${counts.totalDatasets}` : '—'}</strong>
          </p>
          <Link to="/lab/replay" className="btn btn-primary">
            Open Replay Workspace
          </Link>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Synthetic Simulation</h3>
          </div>
          <p className="helper-text" style={{ marginBottom: 12 }}>
            Ready attack scenarios:{' '}
            <strong className="mono">{counts ? counts.scenarios : '—'}</strong>
          </p>
          <Link to="/lab/simulate" className="btn btn-primary">
            Open Simulation Workspace
          </Link>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Runs &amp; Provenance</h3>
          </div>
          <p className="helper-text" style={{ marginBottom: 12 }}>
            Tracked execution runs:{' '}
            <strong className="mono">{counts ? counts.runs : '—'}</strong>
          </p>
          <Link to="/lab/runs" className="btn">
            View Run History
          </Link>
        </div>
      </div>
    </div>
  );
}
