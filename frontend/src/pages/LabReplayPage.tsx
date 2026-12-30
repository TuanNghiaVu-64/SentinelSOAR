import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ApiError } from '../api/client';
import { fetchDatasetDetail, fetchDatasets, startHistoricalReplay } from '../api/lab';
import type { DatasetDetail, DatasetSummary } from '../api/types';
import { StatusBadge } from '../components/StatusBadge';
import { useApiKey } from '../context/ApiKeyContext';

export function LabReplayPage() {
  const { apiKey, hasApiKey } = useApiKey();
  const navigate = useNavigate();

  const [datasets, setDatasets] = useState<DatasetSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [detail, setDetail] = useState<DatasetDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [createdBy, setCreatedBy] = useState('');
  const [limit, setLimit] = useState('10');
  const [offset, setOffset] = useState('0');
  const [speed, setSpeed] = useState('0');
  const [maxDelay, setMaxDelay] = useState('1.0');
  const [onlyLsass, setOnlyLsass] = useState(false);
  const [skipDuplicates, setSkipDuplicates] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [submitErr, setSubmitErr] = useState<string | null>(null);

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) return;
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchDatasets(apiKey, signal);
        setDatasets(res.items);
        if (!selectedId) {
          const firstSupported = res.items.find((d) => d.supported);
          if (firstSupported) setSelectedId(firstSupported.dataset_id);
        }
      } catch (err) {
        if (signal?.aborted) return;
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load datasets.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, hasApiKey, selectedId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadList(controller.signal);
    return () => controller.abort();
  }, [loadList]);

  useEffect(() => {
    if (!hasApiKey || !selectedId) {
      setDetail(null);
      return;
    }
    const controller = new AbortController();
    setDetailLoading(true);
    fetchDatasetDetail(apiKey, selectedId, controller.signal)
      .then((d) => setDetail(d))
      .catch((err) => {
        if (controller.signal.aborted) return;
        setDetail(null);
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to inspect dataset.');
      })
      .finally(() => {
        if (!controller.signal.aborted) setDetailLoading(false);
      });
    return () => controller.abort();
  }, [apiKey, hasApiKey, selectedId]);

  async function handleStartReplay(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!detail?.supported || submitting) return;
    setSubmitErr(null);

    if (!createdBy.trim()) {
      setSubmitErr('Operator name (claimed attribution) is required.');
      return;
    }
    const limitNum = Number(limit);
    const offsetNum = Number(offset);
    const speedNum = Number(speed);
    const delayNum = Number(maxDelay);
    if (!Number.isInteger(limitNum) || limitNum < 1 || limitNum > 10000) {
      setSubmitErr('Limit must be an integer between 1 and 10,000.');
      return;
    }
    if (!Number.isInteger(offsetNum) || offsetNum < 0) {
      setSubmitErr('Offset must be a non-negative integer.');
      return;
    }
    if (Number.isNaN(speedNum) || speedNum < 0) {
      setSubmitErr('Speed must be >= 0 (0 = fast batch).');
      return;
    }
    if (Number.isNaN(delayNum) || delayNum < 0 || delayNum > 10) {
      setSubmitErr('Max delay must be between 0 and 10 seconds.');
      return;
    }

    setSubmitting(true);
    try {
      const run = await startHistoricalReplay(apiKey, {
        dataset_id: detail.dataset_id,
        created_by: createdBy.trim(),
        limit: limitNum,
        offset: offsetNum,
        speed: speedNum,
        max_delay_seconds: delayNum,
        only_lsass_target: onlyLsass,
        skip_duplicates: skipDuplicates,
        sort_chronological: true,
      });
      navigate(`/lab/runs/${encodeURIComponent(run.run_id)}`);
    } catch (err) {
      setSubmitErr(err instanceof ApiError ? err.message : 'Unable to start historical replay.');
    } finally {
      setSubmitting(false);
    }
  }

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>Configure your local <code>X-API-Key</code> on the Overview page to start replays.</p>
        <Link to="/" className="btn btn-primary">Configure API Key on Overview</Link>
      </section>
    );
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Historical Attack Replay</h2>
          <p className="page-subtitle">
            Read-only Splunk Attack Data (T1003.001). Original event timestamps and source hostnames are preserved verbatim.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadList()} disabled={loading}>
          Refresh
        </button>
      </div>

      <div className="banner neutral">
        <div>
          <div className="banner-title">Historical Replay — Original Timestamps Preserved</div>
          <div className="banner-text">
            Events are tagged <code>mode=historical_replay</code> and <code>synthetic=false</code>. Original files under <code>attack_data</code> are never modified.
          </div>
        </div>
      </div>

      {errorMsg ? (
        <div className="banner error" role="alert"><div className="banner-text">{errorMsg}</div></div>
      ) : null}

      <div className="lab-split">
        <section className="card" aria-label="Dataset catalog">
          <div className="card-header">
            <h3 className="card-title">Datasets ({datasets.length})</h3>
          </div>
          {loading ? (
            <p className="helper-text">Loading dataset catalog…</p>
          ) : (
            <ul className="step-list">
              {datasets.map((ds) => (
                <li
                  key={ds.dataset_id}
                  className={`step-item${selectedId === ds.dataset_id ? ' lab-card-selected' : ''}`}
                >
                  <div className="step-item-head">
                    <button
                      type="button"
                      className="btn"
                      onClick={() => setSelectedId(ds.dataset_id)}
                      style={{ textAlign: 'left', flex: 1 }}
                    >
                      {ds.display_name}
                    </button>
                    <StatusBadge
                      tone={ds.supported ? 'ok' : 'neutral'}
                      label={ds.supported ? 'Supported' : 'Unsupported'}
                    />
                  </div>
                  <div className="helper-text mono" style={{ marginTop: 4 }}>
                    {ds.filename} &bull; {(ds.size_bytes / 1024).toFixed(1)} KB
                  </div>
                  {!ds.supported && ds.unsupported_reason ? (
                    <div className="helper-text" style={{ marginTop: 4 }}>{ds.unsupported_reason}</div>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="card" aria-label="Dataset detail and replay configuration">
          <div className="card-header">
            <h3 className="card-title">Dataset Inspection &amp; Replay Controls</h3>
          </div>
          {detailLoading ? (
            <p className="helper-text">Inspecting dataset SHA-256 and Event IDs…</p>
          ) : !detail ? (
            <p className="helper-text">Select a dataset to inspect its metadata.</p>
          ) : (
            <div>
              <dl className="kv-list-left" style={{ marginBottom: 16 }}>
                <dt>Dataset ID</dt><dd className="mono">{detail.dataset_id}</dd>
                <dt>SHA-256</dt><dd className="mono" style={{ fontSize: 11 }}>{detail.sha256 ?? '—'}</dd>
                <dt>Events</dt><dd className="mono">{detail.event_count ?? '—'}</dd>
                <dt>Malformed</dt><dd className="mono">{detail.malformed_count ?? '—'}</dd>
                <dt>Earliest Time</dt><dd className="mono">{detail.earliest_event_time ?? '—'}</dd>
                <dt>Latest Time</dt><dd className="mono">{detail.latest_event_time ?? '—'}</dd>
                <dt>Event IDs</dt>
                <dd className="mono">
                  {Object.keys(detail.event_id_distribution).length > 0
                    ? Object.entries(detail.event_id_distribution).map(([k, v]) => `EID ${k}: ${v}`).join(', ')
                    : '—'}
                </dd>
              </dl>

              {!detail.supported ? (
                <div className="banner warning">
                  <div className="banner-text">
                    {detail.unsupported_reason ?? 'This dataset format is not supported by the current Sysmon XML parser.'}
                  </div>
                </div>
              ) : (
                <form onSubmit={handleStartReplay} noValidate>
                  <div className="incident-form-grid">
                    <div className="filter-field">
                      <label htmlFor="replay-operator">Operator (Claimed) *</label>
                      <input
                        id="replay-operator"
                        className="filter-input"
                        value={createdBy}
                        onChange={(e) => setCreatedBy(e.target.value)}
                        placeholder="e.g. analyst1"
                      />
                    </div>
                    <div className="filter-field">
                      <label htmlFor="replay-limit">Batch Limit (1–10000)</label>
                      <input
                        id="replay-limit"
                        className="filter-input"
                        type="number"
                        value={limit}
                        onChange={(e) => setLimit(e.target.value)}
                      />
                    </div>
                    <div className="filter-field">
                      <label htmlFor="replay-offset">Start Offset</label>
                      <input
                        id="replay-offset"
                        className="filter-input"
                        type="number"
                        value={offset}
                        onChange={(e) => setOffset(e.target.value)}
                      />
                    </div>
                    <div className="filter-field">
                      <label htmlFor="replay-speed">Replay Speed (0 = fast)</label>
                      <input
                        id="replay-speed"
                        className="filter-input"
                        type="number"
                        step="0.5"
                        value={speed}
                        onChange={(e) => setSpeed(e.target.value)}
                      />
                    </div>
                    <div className="filter-field">
                      <label htmlFor="replay-delay">Max Delay (s)</label>
                      <input
                        id="replay-delay"
                        className="filter-input"
                        type="number"
                        step="0.5"
                        value={maxDelay}
                        onChange={(e) => setMaxDelay(e.target.value)}
                      />
                    </div>
                  </div>

                  <div className="action-row" style={{ marginBottom: 12 }}>
                    <label className="auto-refresh-label">
                      <input type="checkbox" checked={onlyLsass} onChange={(e) => setOnlyLsass(e.target.checked)} />
                      Only LSASS-targeting events
                    </label>
                    <label className="auto-refresh-label">
                      <input type="checkbox" checked={skipDuplicates} onChange={(e) => setSkipDuplicates(e.target.checked)} />
                      Skip duplicate fingerprints
                    </label>
                  </div>

                  {submitErr ? <div className="inline-error" role="alert" style={{ marginBottom: 10 }}>{submitErr}</div> : null}

                  <button type="submit" className="btn btn-primary" disabled={submitting}>
                    {submitting ? 'Starting Replay…' : 'Start Historical Replay'}
                  </button>
                </form>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
