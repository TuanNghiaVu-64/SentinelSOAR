import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ApiError } from '../api/client';
import { fetchScenarioDetail, fetchScenarios, startSyntheticSimulation } from '../api/lab';
import type { ScenarioDetail, ScenarioSummary } from '../api/types';
import { SeverityBadge } from '../components/alerts/SeverityBadge';
import { useApiKey } from '../context/ApiKeyContext';

export function LabSimulatePage() {
  const { apiKey, hasApiKey } = useApiKey();
  const navigate = useNavigate();

  const [scenarios, setScenarios] = useState<ScenarioSummary[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [detail, setDetail] = useState<ScenarioDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [createdBy, setCreatedBy] = useState('');
  const [simHost, setSimHost] = useState('');
  const [simUser, setSimUser] = useState('');
  const [toolImage, setToolImage] = useState('');
  const [lsassPid, setLsassPid] = useState('');
  const [stepDelay, setStepDelay] = useState('0');
  const [submitting, setSubmitting] = useState(false);
  const [submitErr, setSubmitErr] = useState<string | null>(null);

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) return;
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchScenarios(apiKey, signal);
        setScenarios(res.items);
        if (!selectedId && res.items.length > 0) {
          setSelectedId(res.items[0].scenario_id);
        }
      } catch (err) {
        if (signal?.aborted) return;
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load scenarios.');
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
    fetchScenarioDetail(apiKey, selectedId, controller.signal)
      .then((d) => {
        setDetail(d);
        setSimUser(d.default_user);
        setToolImage(d.default_tool_image);
        setLsassPid(String(d.default_lsass_pid));
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load scenario detail.');
      });
    return () => controller.abort();
  }, [apiKey, hasApiKey, selectedId]);

  async function handleRun(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!detail || submitting) return;
    setSubmitErr(null);

    if (!createdBy.trim()) {
      setSubmitErr('Operator name (claimed attribution) is required.');
      return;
    }
    const delayNum = Number(stepDelay);
    if (Number.isNaN(delayNum) || delayNum < 0 || delayNum > 5) {
      setSubmitErr('Step delay must be between 0 and 5 seconds.');
      return;
    }
    const pidNum = lsassPid.trim() ? Number(lsassPid) : null;
    if (pidNum !== null && (!Number.isInteger(pidNum) || pidNum < 4 || pidNum > 65535)) {
      setSubmitErr('LSASS PID must be an integer between 4 and 65535.');
      return;
    }

    setSubmitting(true);
    try {
      const run = await startSyntheticSimulation(apiKey, {
        scenario_id: detail.scenario_id,
        created_by: createdBy.trim(),
        simulated_host: simHost.trim() || null,
        simulated_user: simUser.trim() || null,
        tool_image: toolImage.trim() || null,
        lsass_pid: pidNum,
        step_delay_seconds: delayNum,
      });
      navigate(`/lab/runs/${encodeURIComponent(run.run_id)}`);
    } catch (err) {
      setSubmitErr(err instanceof ApiError ? err.message : 'Unable to launch synthetic simulation.');
    } finally {
      setSubmitting(false);
    }
  }

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>Configure your local <code>X-API-Key</code> on the Overview page to launch simulations.</p>
        <Link to="/" className="btn btn-primary">Configure API Key on Overview</Link>
      </section>
    );
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Synthetic Attack Simulation</h2>
          <p className="page-subtitle">
            Generate Sysmon-shaped telemetry that triggers real Wazuh rules and auto-registers simulated assets.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadList()} disabled={loading}>
          Refresh
        </button>
      </div>

      <div className="banner warning">
        <div>
          <div className="banner-title">Synthetic Telemetry Only — No Real Attack Executed</div>
          <div className="banner-text">
            Generates deterministic JSON events tagged <code>mode=synthetic_simulation</code> and <code>synthetic=true</code>. Zero OS commands, binaries, or endpoint modifications occur.
          </div>
        </div>
      </div>

      {errorMsg ? (
        <div className="banner error" role="alert"><div className="banner-text">{errorMsg}</div></div>
      ) : null}

      <div className="lab-split">
        <section className="card" aria-label="Scenario catalog">
          <div className="card-header">
            <h3 className="card-title">Scenarios ({scenarios.length})</h3>
          </div>
          <ul className="step-list">
            {scenarios.map((sc) => (
              <li
                key={sc.scenario_id}
                className={`step-item${selectedId === sc.scenario_id ? ' lab-card-selected' : ''}`}
              >
                <div className="step-item-head">
                  <button
                    type="button"
                    className="btn"
                    style={{ textAlign: 'left', flex: 1 }}
                    onClick={() => setSelectedId(sc.scenario_id)}
                  >
                    {sc.name}
                  </button>
                </div>
                <div className="helper-text" style={{ marginTop: 4 }}>{sc.description}</div>
                <div className="mitre-tags" style={{ marginTop: 6 }}>
                  {sc.mitre_techniques.map((t) => (
                    <span key={t} className="mitre-tag">{t}</span>
                  ))}
                  <span className="nav-tag">{sc.event_count} events</span>
                </div>
              </li>
            ))}
          </ul>
        </section>

        <section className="card" aria-label="Scenario detail and launch form">
          <div className="card-header">
            <h3 className="card-title">{detail ? detail.name : 'Select a Scenario'}</h3>
          </div>
          {!detail ? (
            <p className="helper-text">Choose a scenario from the catalog.</p>
          ) : (
            <div>
              <p className="helper-text" style={{ marginBottom: 12 }}>
                <strong>Objective:</strong> {detail.objective}
              </p>

              <h4 className="card-title" style={{ marginBottom: 8 }}>Event Sequence &amp; Expected Wazuh Rules</h4>
              <ul className="step-list" style={{ marginBottom: 16 }}>
                {detail.event_sequence.map((st) => (
                  <li key={st.step_seq} className="step-item">
                    <div className="step-item-head">
                      <span className="mono">
                        Step {st.step_seq} &bull; EID {st.event_id} ({st.event_type})
                      </span>
                      <span className="action-row">
                        <span className="mono">Rule {st.expected_rule_id}</span>
                        <SeverityBadge level={st.expected_rule_level} />
                      </span>
                    </div>
                    <div className="helper-text">{st.description}</div>
                  </li>
                ))}
              </ul>

              <form onSubmit={handleRun} noValidate>
                <div className="incident-form-grid">
                  <div className="filter-field">
                    <label htmlFor="sim-operator">Operator (Claimed) *</label>
                    <input
                      id="sim-operator"
                      className="filter-input"
                      value={createdBy}
                      onChange={(e) => setCreatedBy(e.target.value)}
                      placeholder="e.g. analyst1"
                    />
                  </div>
                  <div className="filter-field">
                    <label htmlFor="sim-host">Simulated Host (blank = unique auto)</label>
                    <input
                      id="sim-host"
                      className="filter-input mono"
                      value={simHost}
                      onChange={(e) => setSimHost(e.target.value)}
                      placeholder="sim-win-<auto>.lab.local"
                    />
                  </div>
                  <div className="filter-field">
                    <label htmlFor="sim-user">Simulated User</label>
                    <input
                      id="sim-user"
                      className="filter-input mono"
                      value={simUser}
                      onChange={(e) => setSimUser(e.target.value)}
                    />
                  </div>
                  <div className="filter-field">
                    <label htmlFor="sim-tool">Tool Image Path</label>
                    <input
                      id="sim-tool"
                      className="filter-input mono"
                      value={toolImage}
                      onChange={(e) => setToolImage(e.target.value)}
                    />
                  </div>
                  <div className="filter-field">
                    <label htmlFor="sim-pid">Target LSASS PID</label>
                    <input
                      id="sim-pid"
                      className="filter-input"
                      type="number"
                      value={lsassPid}
                      onChange={(e) => setLsassPid(e.target.value)}
                    />
                  </div>
                  <div className="filter-field">
                    <label htmlFor="sim-delay">Step Delay (0–5 s)</label>
                    <input
                      id="sim-delay"
                      className="filter-input"
                      type="number"
                      step="0.5"
                      value={stepDelay}
                      onChange={(e) => setStepDelay(e.target.value)}
                    />
                  </div>
                </div>

                {submitErr ? <div className="inline-error" role="alert" style={{ marginBottom: 10 }}>{submitErr}</div> : null}

                <button type="submit" className="btn btn-primary" disabled={submitting}>
                  {submitting ? 'Launching Simulation…' : 'Launch Synthetic Simulation'}
                </button>
              </form>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
