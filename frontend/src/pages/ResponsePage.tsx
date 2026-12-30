import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { formatUtcTimestamp } from '../api/alerts';
import { fetchAssets } from '../api/assets';
import { ApiError } from '../api/client';
import {
  ACTION_ASSET_TYPE_MAP,
  approveResponseRequest,
  cancelResponseRequest,
  createResponseRequest,
  executeResponseRequest,
  fetchResponseCatalog,
  fetchResponseDetail,
  fetchResponseRequests,
  rejectResponseRequest,
} from '../api/responses';
import {
  RESPONSE_STATUS_OPTIONS,
  type AssetSummary,
  type ResponseActionCatalogItem,
  type ResponseActionDetail,
  type ResponseActionSummary,
} from '../api/types';
import { responseStatusTone } from '../components/ProvenanceBadge';
import { StatusBadge } from '../components/StatusBadge';
import { useApiKey } from '../context/ApiKeyContext';

export function ResponsePage() {
  const { apiKey, hasApiKey } = useApiKey();
  const [searchParams] = useSearchParams();

  const [catalog, setCatalog] = useState<ResponseActionCatalogItem[]>([]);
  const [requests, setRequests] = useState<ResponseActionSummary[]>([]);
  const [assets, setAssets] = useState<AssetSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);

  // Request creation form
  const [actionId, setActionId] = useState('isolate_host');
  const [incidentId, setIncidentId] = useState(searchParams.get('incident_id') ?? '');
  const [alertId, setAlertId] = useState(searchParams.get('alert_id') ?? '');
  const [targetAssetId, setTargetAssetId] = useState('');
  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [requestedBy, setRequestedBy] = useState('');
  const [reason, setReason] = useState('');
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  // Detail & approval workflow
  const [selected, setSelected] = useState<ResponseActionDetail | null>(null);
  const [actorName, setActorName] = useState('');
  const [actionReason, setActionReason] = useState('');
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAll = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) return;
      setLoading(true);
      setErrorMsg(null);
      try {
        const [cat, reqs, asts] = await Promise.all([
          fetchResponseCatalog(apiKey, signal),
          fetchResponseRequests(apiKey, { limit: 50, status: statusFilter || undefined }, signal),
          fetchAssets(apiKey, { limit: 100 }, signal),
        ]);
        setCatalog(cat.items);
        setRequests(reqs.items);
        setAssets(asts.items);
      } catch (err) {
        if (signal?.aborted) return;
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load response orchestration data.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, hasApiKey, statusFilter],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => controller.abort();
  }, [loadAll]);

  const currentDef = catalog.find((c) => c.action_id === actionId) ?? catalog[0] ?? null;
  const requiredAssetType = ACTION_ASSET_TYPE_MAP[actionId];
  const compatibleAssets = requiredAssetType
    ? assets.filter((a) => a.asset_type === requiredAssetType)
    : [];

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCreateErr(null);
    setFeedbackMsg(null);
    if (!currentDef) return;
    if (!incidentId.trim() && !alertId.trim()) {
      setCreateErr('Provide at least one target Incident ID or Alert Identity.');
      return;
    }
    if (!requestedBy.trim() || !reason.trim()) {
      setCreateErr('Requested By and Reason are required.');
      return;
    }
    const params: Record<string, unknown> = {};
    for (const p of currentDef.required_parameters) {
      const val = (paramValues[p] ?? '').trim();
      if (!val) {
        setCreateErr(`Parameter '${p}' is required for ${currentDef.display_name}.`);
        return;
      }
      params[p] = val;
    }

    setCreating(true);
    try {
      const created = await createResponseRequest(apiKey, {
        action_id: currentDef.action_id,
        incident_id: incidentId.trim() || null,
        alert_identity: alertId.trim() || null,
        target_asset_id: targetAssetId || null,
        parameters: params,
        requested_by: requestedBy.trim(),
        reason: reason.trim(),
      });
      setSelected(created);
      setReason('');
      setFeedbackMsg(`Created response request ${created.response_id} (pending_approval).`);
      await loadAll();
    } catch (err) {
      setCreateErr(err instanceof ApiError ? err.message : 'Unable to create response request.');
    } finally {
      setCreating(false);
    }
  }

  async function handleInspect(responseId: string) {
    setActionErr(null);
    try {
      const det = await fetchResponseDetail(apiKey, responseId);
      setSelected(det);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load response detail.');
    }
  }

  async function runWorkflow(kind: 'approve' | 'reject' | 'cancel' | 'execute') {
    if (!selected || busy) return;
    setActionErr(null);
    setFeedbackMsg(null);
    if (kind !== 'execute' && (!actorName.trim() || !actionReason.trim())) {
      setActionErr('Actor name and reason are required.');
      return;
    }
    setBusy(true);
    try {
      let updated: ResponseActionDetail;
      if (kind === 'approve') {
        updated = await approveResponseRequest(apiKey, selected.response_id, actorName.trim(), actionReason.trim());
      } else if (kind === 'reject') {
        updated = await rejectResponseRequest(apiKey, selected.response_id, actorName.trim(), actionReason.trim());
      } else if (kind === 'cancel') {
        updated = await cancelResponseRequest(apiKey, selected.response_id, actorName.trim(), actionReason.trim());
      } else {
        updated = await executeResponseRequest(apiKey, selected.response_id, actorName.trim() || 'soar-simulator');
      }
      setSelected(updated);
      setActionReason('');
      setFeedbackMsg(`Response ${updated.response_id} transitioned to '${updated.status}'.`);
      await loadAll();
    } catch (err) {
      setActionErr(err instanceof ApiError ? err.message : 'Workflow action failed.');
    } finally {
      setBusy(false);
    }
  }

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>Configure your local <code>X-API-Key</code> on the Overview page to use Response Orchestration.</p>
        <Link to="/" className="btn btn-primary">Configure API Key on Overview</Link>
      </section>
    );
  }

  const isSelfApprovalAttempt =
    selected &&
    actorName.trim().length > 0 &&
    actorName.trim().toLowerCase() === selected.requested_by.trim().toLowerCase();

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Response Orchestration &amp; Approvals</h2>
          <p className="page-subtitle">
            Approval-gated SOAR response workflow with separation of duties and simulated asset state updates.
          </p>
        </div>
        <div className="toolbar">
          <Link to="/assets" className="btn">Simulated Assets</Link>
          <button type="button" className="btn" onClick={() => void loadAll()} disabled={loading}>Refresh</button>
        </div>
      </div>

      <div className="banner warning">
        <div className="banner-text">
          <strong>Simulated Asset Effect Only — No Real Endpoint Modified.</strong> Approving and executing actions mutates the local SQLite <code>simulated_assets</code> inventory and append-only audit ledgers only. No real OS host, account, process, file, or firewall is changed.
        </div>
      </div>

      {errorMsg ? <div className="banner error" role="alert"><div className="banner-text">{errorMsg}</div></div> : null}
      {feedbackMsg ? <div className="banner ok" role="status"><div className="banner-text">{feedbackMsg}</div></div> : null}

      <div className="lab-split" style={{ marginBottom: 16 }}>
        {/* Action Catalog */}
        <section className="card" aria-label="Predefined response action catalog">
          <div className="card-header"><h3 className="card-title">Static Action Catalog ({catalog.length})</h3></div>
          <ul className="step-list">
            {catalog.map((c) => (
              <li key={c.action_id} className={`step-item${actionId === c.action_id ? ' lab-card-selected' : ''}`}>
                <div className="step-item-head">
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      setActionId(c.action_id);
                      setTargetAssetId('');
                      setParamValues({});
                    }}
                  >
                    {c.display_name}
                  </button>
                  <StatusBadge tone={c.risk_level === 'high' ? 'error' : c.risk_level === 'medium' ? 'warning' : 'neutral'} label={c.risk_level} />
                </div>
                <div className="helper-text" style={{ marginTop: 4 }}>{c.description}</div>
              </li>
            ))}
          </ul>
        </section>

        {/* Create Request Form */}
        <section className="card" aria-label="Create response request">
          <div className="card-header">
            <h3 className="card-title">Request Response — {currentDef?.display_name ?? actionId}</h3>
          </div>
          <form onSubmit={handleCreate} noValidate>
            <div className="incident-form-grid">
              <div className="filter-field">
                <label htmlFor="resp-incident">Incident ID</label>
                <input id="resp-incident" className="filter-input mono" value={incidentId} onChange={(e) => setIncidentId(e.target.value)} placeholder="INC-..." />
              </div>
              <div className="filter-field">
                <label htmlFor="resp-alert">Alert Identity</label>
                <input id="resp-alert" className="filter-input mono" value={alertId} onChange={(e) => setAlertId(e.target.value)} placeholder="wazuh-alerts-4.x-...::..." />
              </div>
              <div className="filter-field">
                <label htmlFor="resp-asset">Target Simulated Asset ({requiredAssetType ?? 'any'})</label>
                <select id="resp-asset" className="filter-select" value={targetAssetId} onChange={(e) => setTargetAssetId(e.target.value)}>
                  <option value="">(None — JSON simulation only)</option>
                  {compatibleAssets.map((a) => (
                    <option key={a.asset_id} value={a.asset_id}>
                      {a.display_name} [{a.status}]
                    </option>
                  ))}
                </select>
              </div>
              <div className="filter-field">
                <label htmlFor="resp-req-by">Requested By (Claimed) *</label>
                <input id="resp-req-by" className="filter-input" value={requestedBy} onChange={(e) => setRequestedBy(e.target.value)} placeholder="e.g. Alice" />
              </div>
              {currentDef?.required_parameters.map((p) => (
                <div key={p} className="filter-field">
                  <label htmlFor={`resp-param-${p}`}>Parameter: {p} *</label>
                  <input
                    id={`resp-param-${p}`}
                    className="filter-input mono"
                    value={paramValues[p] ?? ''}
                    onChange={(e) => setParamValues((prev) => ({ ...prev, [p]: e.target.value }))}
                  />
                </div>
              ))}
            </div>
            <div className="filter-field" style={{ marginBottom: 10 }}>
              <label htmlFor="resp-reason">Justification / Reason *</label>
              <input id="resp-reason" className="filter-input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why is this simulated response requested?" />
            </div>
            {createErr ? <div className="inline-error" role="alert" style={{ marginBottom: 8 }}>{createErr}</div> : null}
            <button type="submit" className="btn btn-primary" disabled={creating}>
              {creating ? 'Submitting…' : 'Submit for Approval'}
            </button>
          </form>
        </section>
      </div>

      {/* Requests Queue */}
      <div className="table-card" style={{ marginBottom: 16 }}>
        <div className="card-header" style={{ padding: '12px 16px', marginBottom: 0 }}>
          <h3 className="card-title">Response Requests &amp; Approvals Queue ({requests.length})</h3>
          <select className="filter-select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Filter response requests by status">
            <option value="">All statuses</option>
            {RESPONSE_STATUS_OPTIONS.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        {requests.length === 0 ? (
          <div className="empty-state">No response requests recorded yet.</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Response ID</th>
                  <th>Action</th>
                  <th>Status</th>
                  <th>Requested By</th>
                  <th>Target Asset</th>
                  <th>Run ID</th>
                  <th>Requested At</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {requests.map((r) => (
                  <tr key={r.response_id}>
                    <td className="mono nowrap">{r.response_id}</td>
                    <td>{r.action_name}</td>
                    <td><StatusBadge tone={responseStatusTone(r.status)} label={r.status} /></td>
                    <td className="mono">{r.requested_by}</td>
                    <td className="mono">{r.target_asset_id ?? '—'}</td>
                    <td className="mono">
                      {r.run_id ? (
                        <Link className="table-link" to={`/lab/runs/${encodeURIComponent(r.run_id)}`}>{r.run_id}</Link>
                      ) : '—'}
                    </td>
                    <td className="nowrap">{formatUtcTimestamp(r.requested_at)}</td>
                    <td>
                      <button type="button" className="btn" onClick={() => void handleInspect(r.response_id)}>Manage</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Selected Response Detail & Workflow Controls */}
      {selected ? (
        <section className="card" aria-label="Response request detail and approvals">
          <div className="card-header">
            <div>
              <h3 className="card-title">
                {selected.action_name} — <span className="mono">{selected.response_id}</span>
              </h3>
              <p className="helper-text">
                Requested by <strong>{selected.requested_by}</strong> (auth principal: <code>{selected.requested_auth_principal}</code>) — simulated separation of duties enforced.
              </p>
            </div>
            <div className="toolbar">
              <StatusBadge tone={responseStatusTone(selected.status)} label={selected.status} />
              <button type="button" className="btn" onClick={() => setSelected(null)}>Close</button>
            </div>
          </div>

          {selected.status === 'pending_approval' || selected.status === 'approved' ? (
            <div className="step-item" style={{ marginBottom: 14 }}>
              <div className="incident-form-grid" style={{ marginBottom: 8 }}>
                <div className="filter-field">
                  <label htmlFor="wf-actor">Reviewer / Executor Name (Claimed)</label>
                  <input id="wf-actor" className="filter-input" value={actorName} onChange={(e) => setActorName(e.target.value)} placeholder="Must differ from requester to approve" />
                </div>
                <div className="filter-field">
                  <label htmlFor="wf-reason">Decision / Cancellation Reason</label>
                  <input id="wf-reason" className="filter-input" value={actionReason} onChange={(e) => setActionReason(e.target.value)} placeholder="Audit justification" />
                </div>
              </div>
              {isSelfApprovalAttempt && selected.status === 'pending_approval' ? (
                <div className="inline-error" role="alert" style={{ marginBottom: 8 }}>
                  Separation of duties: <strong>{actorName}</strong> cannot approve a request submitted by <strong>{selected.requested_by}</strong>.
                </div>
              ) : null}
              {actionErr ? <div className="inline-error" role="alert" style={{ marginBottom: 8 }}>{actionErr}</div> : null}
              <div className="action-row">
                {selected.status === 'pending_approval' ? (
                  <>
                    <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void runWorkflow('approve')}>Approve</button>
                    <button type="button" className="btn" disabled={busy} onClick={() => void runWorkflow('reject')}>Reject</button>
                  </>
                ) : (
                  <>
                    <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void runWorkflow('execute')}>Execute Simulation</button>
                    <button type="button" className="btn" disabled={busy} onClick={() => void runWorkflow('cancel')}>Cancel</button>
                  </>
                )}
              </div>
            </div>
          ) : null}

          {selected.simulation_result ? (
            <div style={{ marginBottom: 14 }}>
              <h4 className="card-title" style={{ marginBottom: 6 }}>Simulation Result (No Real Endpoint Modified)</h4>
              <pre className="code-block">{JSON.stringify(selected.simulation_result, null, 2)}</pre>
            </div>
          ) : null}

          <h4 className="card-title" style={{ marginBottom: 6 }}>Execution &amp; Approval History ({selected.history.length})</h4>
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Transition</th>
                  <th>Actor (Claimed / Auth)</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {selected.history.map((h) => (
                  <tr key={h.history_id}>
                    <td className="nowrap mono">{formatUtcTimestamp(h.occurred_at)}</td>
                    <td className="mono">{h.previous_status ?? '—'} &rarr; {h.new_status}</td>
                    <td className="mono">{h.actor} / {h.auth_principal}</td>
                    <td>{h.reason ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </div>
  );
}
