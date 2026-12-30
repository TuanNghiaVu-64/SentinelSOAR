import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { alertStatusTone, formatUtcTimestamp } from '../api/alerts';
import { ApiError } from '../api/client';
import {
  fetchIncidentDetail,
  formatClassificationLabel,
  linkAlertsToIncident,
  unlinkAlertFromIncident,
  updateIncident,
} from '../api/incidents';
import {
  INCIDENT_CLASSIFICATION_OPTIONS,
  INCIDENT_PRIORITY_OPTIONS,
  INCIDENT_SEVERITY_OPTIONS,
  INCIDENT_STATUS_OPTIONS,
  type IncidentClassification,
  type IncidentDetail,
  type IncidentPriority,
  type IncidentSeverity,
  type IncidentStatus,
} from '../api/types';
import { SeverityBadge } from '../components/alerts/SeverityBadge';
import {
  IncidentLifecycleBar,
  IncidentPriorityBadge,
  IncidentSeverityBadge,
  IncidentStatusBadge,
} from '../components/incidents/IncidentBadges';
import { StatusBadge } from '../components/StatusBadge';
import { useApiKey } from '../context/ApiKeyContext';

export function IncidentDetailPage() {
  const { incidentId } = useParams<{ incidentId: string }>();
  const { apiKey, hasApiKey } = useApiKey();

  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);

  // Edit incident form
  const [status, setStatus] = useState<IncidentStatus>('new');
  const [severity, setSeverity] = useState<IncidentSeverity>('medium');
  const [priority, setPriority] = useState<IncidentPriority>('p3');
  const [classification, setClassification] = useState<IncidentClassification>('unclassified');
  const [assignedTo, setAssignedTo] = useState('');
  const [updatedBy, setUpdatedBy] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState<string | null>(null);
  const [saveErr, setSaveErr] = useState<string | null>(null);

  // Link alert form
  const [linkAlertId, setLinkAlertId] = useState('');
  const [linkActor, setLinkActor] = useState('');
  const [linkReason, setLinkReason] = useState('');
  const [linking, setLinking] = useState(false);
  const [linkMsg, setLinkMsg] = useState<string | null>(null);
  const [linkErr, setLinkErr] = useState<string | null>(null);

  // Unlink confirmation
  const [unlinkTarget, setUnlinkTarget] = useState<string | null>(null);
  const [unlinkActor, setUnlinkActor] = useState('');
  const [unlinkReason, setUnlinkReason] = useState('');
  const [unlinking, setUnlinking] = useState(false);

  const syncForm = (rec: IncidentDetail) => {
    setStatus(rec.status);
    setSeverity(rec.severity);
    setPriority(rec.priority);
    setClassification(rec.classification);
    setAssignedTo(rec.assigned_to ?? '');
  };

  const loadDetail = useCallback(
    async (signal?: AbortSignal) => {
      if (!incidentId || !hasApiKey) {
        setIncident(null);
        setLoading(false);
        return;
      }
      setLoading(true);
      setErrorMsg(null);
      setNotFound(false);
      try {
        const rec = await fetchIncidentDetail(apiKey, incidentId, signal);
        setIncident(rec);
        syncForm(rec);
      } catch (err) {
        if (signal?.aborted) return;
        setIncident(null);
        if (err instanceof ApiError) {
          setNotFound(err.status === 404);
          setErrorMsg(err.detail ?? err.message);
        } else {
          setErrorMsg('Unexpected error while loading incident detail.');
        }
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [incidentId, apiKey, hasApiKey],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadDetail(controller.signal);
    return () => controller.abort();
  }, [loadDetail]);

  async function handleSaveUpdate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!incident || saving) return;
    setSaveErr(null);
    setSaveMsg(null);
    if (!updatedBy.trim()) {
      setSaveErr('Updated By (claimed analyst attribution) is required.');
      return;
    }

    setSaving(true);
    try {
      const updated = await updateIncident(apiKey, incident.incident_id, {
        status,
        severity,
        priority,
        classification,
        assigned_to: assignedTo.trim() || null,
        updated_by: updatedBy.trim(),
      });
      setIncident(updated);
      syncForm(updated);
      setSaveMsg('Incident updated successfully.');
    } catch (err) {
      if (err instanceof ApiError) {
        setSaveErr(err.detail ?? err.message);
      } else {
        setSaveErr('Unexpected error while updating incident.');
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleLinkAlert(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!incident || linking) return;
    setLinkErr(null);
    setLinkMsg(null);

    if (!linkAlertId.trim()) {
      setLinkErr('Enter an existing Alert Identity to link.');
      return;
    }
    if (!linkActor.trim()) {
      setLinkErr('Added By (claimed analyst attribution) is required.');
      return;
    }
    if (!linkReason.trim()) {
      setLinkErr('Link reason is required.');
      return;
    }

    setLinking(true);
    try {
      const res = await linkAlertsToIncident(apiKey, incident.incident_id, {
        alert_ids: [linkAlertId.trim()],
        added_by: linkActor.trim(),
        reason: linkReason.trim(),
      });
      setIncident(res.incident);
      syncForm(res.incident);
      setLinkAlertId('');
      setLinkReason('');
      setLinkMsg(
        res.added_count > 0
          ? `Linked alert successfully (added: ${res.added_count}, duplicates skipped: ${res.duplicate_count}).`
          : `Alert was already linked (duplicates skipped: ${res.duplicate_count}).`,
      );
    } catch (err) {
      if (err instanceof ApiError) {
        setLinkErr(err.detail ?? err.message);
      } else {
        setLinkErr('Unexpected error while linking alert.');
      }
    } finally {
      setLinking(false);
    }
  }

  async function handleConfirmUnlink(alertId: string) {
    if (!incident || unlinking) return;
    setLinkErr(null);
    setLinkMsg(null);
    if (!unlinkActor.trim()) {
      setLinkErr('Removed By (claimed analyst attribution) is required to unlink an alert.');
      return;
    }

    setUnlinking(true);
    try {
      await unlinkAlertFromIncident(
        apiKey,
        incident.incident_id,
        alertId,
        unlinkActor.trim(),
        unlinkReason.trim() || null,
      );
      setUnlinkTarget(null);
      setUnlinkReason('');
      await loadDetail();
      setLinkMsg(`Unlinked ${alertId}. The original alert record in Wazuh SOAR remains preserved.`);
    } catch (err) {
      if (err instanceof ApiError) {
        setLinkErr(err.detail ?? err.message);
      } else {
        setLinkErr('Unexpected error while unlinking alert.');
      }
    } finally {
      setUnlinking(false);
    }
  }

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>
          Configure your local <code>X-API-Key</code> on the Overview page before inspecting an
          incident.
        </p>
        <Link to="/" className="btn btn-primary">
          Configure API Key on Overview
        </Link>
      </section>
    );
  }

  if (loading && !incident) {
    return (
      <div className="banner neutral" role="status">
        <div>
          <div className="banner-title">Loading Incident Detail…</div>
        </div>
      </div>
    );
  }

  if (errorMsg) {
    return (
      <div>
        <div className="detail-topbar">
          <Link to="/incidents" className="btn">
            Back to Incidents
          </Link>
        </div>
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">{notFound ? 'Incident Not Found' : 'Unable to Load Incident'}</div>
            <div className="banner-text">{errorMsg}</div>
          </div>
        </div>
      </div>
    );
  }

  if (!incident) return null;

  return (
    <div>
      <div className="detail-topbar">
        <div>
          <Link to="/incidents" className="btn" style={{ marginRight: 10 }}>
            Back to Incidents
          </Link>
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {incident.incident_id}
          </span>
        </div>
        <div className="toolbar">
          <IncidentSeverityBadge severity={incident.severity} />
          <IncidentPriorityBadge priority={incident.priority} />
          <IncidentStatusBadge status={incident.status} />
          <Link
            to={`/incidents/${encodeURIComponent(incident.incident_id)}/investigation`}
            className="btn btn-primary"
          >
            Open Investigation Workspace
          </Link>
          <Link
            to={`/response?incident_id=${encodeURIComponent(incident.incident_id)}`}
            className="btn"
          >
            Request Response
          </Link>
          <button type="button" className="btn" onClick={() => void loadDetail()} disabled={loading}>
            Refresh
          </button>
        </div>
      </div>

      <div className="page-header" style={{ marginBottom: 12 }}>
        <div>
          <h2 className="page-title">{incident.title}</h2>
          <p className="page-subtitle">
            {incident.description ?? 'No description recorded.'}
          </p>
        </div>
      </div>

      <IncidentLifecycleBar current={incident.status} />

      <div className="detail-grid">
        {/* Metadata Card */}
        <section className="card" aria-labelledby="inc-meta-heading">
          <div className="card-header">
            <h3 id="inc-meta-heading" className="card-title">
              Incident Metadata
            </h3>
          </div>
          <dl className="kv-list-left">
            <dt>Incident ID</dt>
            <dd className="mono">{incident.incident_id}</dd>
            <dt>Classification</dt>
            <dd>{formatClassificationLabel(incident.classification)}</dd>
            <dt>Created By</dt>
            <dd className="mono">{incident.created_by}</dd>
            <dt>Assigned Analyst</dt>
            <dd className="mono">{incident.assigned_to ?? '—'}</dd>
            <dt>Created At</dt>
            <dd className="mono">{formatUtcTimestamp(incident.created_at)}</dd>
            <dt>Updated At</dt>
            <dd className="mono">{formatUtcTimestamp(incident.updated_at)}</dd>
            <dt>Resolved At</dt>
            <dd className="mono">{formatUtcTimestamp(incident.resolved_at)}</dd>
            <dt>Linked Alerts</dt>
            <dd className="mono">{incident.alert_count}</dd>
          </dl>
        </section>

        {/* Update Form Card */}
        <section className="card" aria-labelledby="inc-update-heading">
          <div className="card-header">
            <h3 id="inc-update-heading" className="card-title">
              Update Incident Workflow
            </h3>
          </div>
          <form onSubmit={handleSaveUpdate}>
            <div className="incident-form-grid">
              <div className="filter-field">
                <label htmlFor="inc-edit-status">Status</label>
                <select
                  id="inc-edit-status"
                  className="filter-select"
                  value={status}
                  onChange={(e) => setStatus(e.target.value as IncidentStatus)}
                >
                  {INCIDENT_STATUS_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>
              <div className="filter-field">
                <label htmlFor="inc-edit-severity">Severity</label>
                <select
                  id="inc-edit-severity"
                  className="filter-select"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as IncidentSeverity)}
                >
                  {INCIDENT_SEVERITY_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>
              <div className="filter-field">
                <label htmlFor="inc-edit-priority">Priority</label>
                <select
                  id="inc-edit-priority"
                  className="filter-select"
                  value={priority}
                  onChange={(e) => setPriority(e.target.value as IncidentPriority)}
                >
                  {INCIDENT_PRIORITY_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt.toUpperCase()}
                    </option>
                  ))}
                </select>
              </div>
              <div className="filter-field">
                <label htmlFor="inc-edit-class">Classification</label>
                <select
                  id="inc-edit-class"
                  className="filter-select"
                  value={classification}
                  onChange={(e) => setClassification(e.target.value as IncidentClassification)}
                >
                  {INCIDENT_CLASSIFICATION_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {formatClassificationLabel(opt)}
                    </option>
                  ))}
                </select>
              </div>
              <div className="filter-field">
                <label htmlFor="inc-edit-assigned">Assigned Analyst</label>
                <input
                  id="inc-edit-assigned"
                  className="filter-input"
                  type="text"
                  maxLength={100}
                  value={assignedTo}
                  onChange={(e) => setAssignedTo(e.target.value)}
                />
              </div>
              <div className="filter-field">
                <label htmlFor="inc-edit-by">Updated By (Claimed) *</label>
                <input
                  id="inc-edit-by"
                  className="filter-input"
                  type="text"
                  maxLength={100}
                  placeholder="e.g. analyst1"
                  value={updatedBy}
                  onChange={(e) => setUpdatedBy(e.target.value)}
                />
              </div>
            </div>

            {saveErr ? <div className="inline-error" role="alert" style={{ marginBottom: 8 }}>{saveErr}</div> : null}
            {saveMsg ? <div className="inline-success" role="status" style={{ marginBottom: 8 }}>{saveMsg}</div> : null}

            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? 'Saving…' : 'Save Changes'}
            </button>
          </form>
        </section>
      </div>

      {/* Linked Alerts Section */}
      <section className="card" aria-labelledby="linked-alerts-heading">
        <div className="card-header">
          <div>
            <h3 id="linked-alerts-heading" className="card-title">
              Linked Alerts ({incident.alerts.length})
            </h3>
            <p className="note-callout">
              Unlinking an alert removes only the incident association — it never deletes or modifies the original Wazuh alert.
            </p>
          </div>
        </div>

        <form onSubmit={handleLinkAlert} style={{ marginBottom: 16 }}>
          <div className="incident-form-grid">
            <div className="filter-field">
              <label htmlFor="link-alert-id">Alert Identity *</label>
              <input
                id="link-alert-id"
                className="filter-input mono"
                type="text"
                placeholder="wazuh-alerts-4.x-...::..."
                value={linkAlertId}
                onChange={(e) => setLinkAlertId(e.target.value)}
              />
            </div>
            <div className="filter-field">
              <label htmlFor="link-actor">Added By (Claimed) *</label>
              <input
                id="link-actor"
                className="filter-input"
                type="text"
                placeholder="e.g. analyst1"
                value={linkActor}
                onChange={(e) => setLinkActor(e.target.value)}
              />
            </div>
            <div className="filter-field">
              <label htmlFor="link-reason">Reason *</label>
              <input
                id="link-reason"
                className="filter-input"
                type="text"
                maxLength={500}
                placeholder="Why does this alert belong here?"
                value={linkReason}
                onChange={(e) => setLinkReason(e.target.value)}
              />
            </div>
          </div>
          <button type="submit" className="btn btn-primary" disabled={linking}>
            {linking ? 'Linking…' : 'Link Alert'}
          </button>
        </form>

        {linkErr ? <div className="inline-error" role="alert" style={{ marginBottom: 10 }}>{linkErr}</div> : null}
        {linkMsg ? <div className="inline-success" role="status" style={{ marginBottom: 10 }}>{linkMsg}</div> : null}

        {incident.alerts.length === 0 ? (
          <p className="helper-text">No alerts are currently linked to this incident.</p>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule Level</th>
                  <th>Rule</th>
                  <th>Source Host</th>
                  <th>Collecting Agent</th>
                  <th>Original Event Time</th>
                  <th>Alert Status</th>
                  <th>Linked Reason / Rule</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {incident.alerts.map((al) => {
                  const alertPath = `/alerts/${encodeURIComponent(al.alert_identity)}`;
                  const isUnlinkOpen = unlinkTarget === al.alert_identity;
                  return (
                    <tr key={al.alert_identity}>
                      <td className="nowrap">
                        <SeverityBadge level={al.rule_level} />
                      </td>
                      <td className="table-desc-cell">
                        <Link className="table-link mono" to={alertPath}>
                          {al.rule_id ?? '—'}
                        </Link>
                        <div>{al.rule_description ?? '—'}</div>
                      </td>
                      <td className="mono">{al.source_computer ?? '—'}</td>
                      <td className="mono">{al.agent_name ?? '—'}</td>
                      <td className="nowrap">{formatUtcTimestamp(al.event_timestamp)}</td>
                      <td className="nowrap">
                        <StatusBadge tone={alertStatusTone(al.alert_status)} label={al.alert_status} />
                      </td>
                      <td>
                        <div>{al.reason}</div>
                        <div className="muted-cell" style={{ fontSize: 11 }}>
                          by {al.added_by}
                          {al.correlation_rule ? ` • ${al.correlation_rule}` : ''}
                        </div>
                      </td>
                      <td>
                        {!isUnlinkOpen ? (
                          <button
                            type="button"
                            className="btn"
                            onClick={() => {
                              setUnlinkTarget(al.alert_identity);
                              setUnlinkReason('');
                            }}
                          >
                            Unlink
                          </button>
                        ) : (
                          <div className="unlink-confirm">
                            <div>Remove link only? (Original alert is preserved.)</div>
                            <input
                              className="filter-input"
                              style={{ marginTop: 6, width: '100%' }}
                              type="text"
                              placeholder="Removed by (required)"
                              value={unlinkActor}
                              onChange={(e) => setUnlinkActor(e.target.value)}
                            />
                            <input
                              className="filter-input"
                              style={{ marginTop: 4, width: '100%' }}
                              type="text"
                              placeholder="Reason (optional)"
                              value={unlinkReason}
                              onChange={(e) => setUnlinkReason(e.target.value)}
                            />
                            <div className="confirm-actions">
                              <button
                                type="button"
                                className="btn btn-primary"
                                disabled={unlinking}
                                onClick={() => void handleConfirmUnlink(al.alert_identity)}
                              >
                                {unlinking ? 'Unlinking…' : 'Confirm Unlink'}
                              </button>
                              <button
                                type="button"
                                className="btn"
                                disabled={unlinking}
                                onClick={() => setUnlinkTarget(null)}
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
