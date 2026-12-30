import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  alertStatusTone,
  extractRawEventDataField,
  fetchAlertDetail,
  formatUtcTimestamp,
} from '../api/alerts';
import { ApiError } from '../api/client';
import type { AlertDetail } from '../api/types';
import { AlertStatusForm } from '../components/alerts/AlertStatusForm';
import { RawEvidencePanel } from '../components/alerts/RawEvidencePanel';
import { SeverityBadge } from '../components/alerts/SeverityBadge';
import { ProvenanceBadge } from '../components/ProvenanceBadge';
import { StatusBadge } from '../components/StatusBadge';
import { useApiKey } from '../context/ApiKeyContext';

export function AlertDetailPage() {
  const { alertId } = useParams<{ alertId: string }>();
  const { apiKey, hasApiKey } = useApiKey();

  const [alert, setAlert] = useState<AlertDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);

  const loadDetail = useCallback(
    async (signal?: AbortSignal) => {
      if (!alertId || !hasApiKey) {
        setAlert(null);
        setLoading(false);
        return;
      }

      setLoading(true);
      setErrorMsg(null);
      setNotFound(false);
      try {
        const record = await fetchAlertDetail(apiKey, alertId, signal);
        setAlert(record);
      } catch (err) {
        if (signal?.aborted) return;
        setAlert(null);
        if (err instanceof ApiError) {
          if (err.status === 404) {
            setNotFound(true);
            setErrorMsg(`Alert not found: ${alertId}`);
          } else {
            setErrorMsg(err.message);
          }
        } else {
          setErrorMsg('Unexpected error while retrieving alert detail.');
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [alertId, apiKey, hasApiKey],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadDetail(controller.signal);
    return () => controller.abort();
  }, [loadDetail]);

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>
          Configure your local <code>X-API-Key</code> on the Overview page before viewing alert
          details.
        </p>
        <Link to="/" className="btn btn-primary">
          Configure API Key on Overview
        </Link>
      </section>
    );
  }

  if (loading && !alert) {
    return (
      <div className="banner neutral" role="status">
        <div>
          <div className="banner-title">Loading Alert Detail…</div>
          <div className="banner-text">Fetching normalized record, status history, and raw evidence.</div>
        </div>
      </div>
    );
  }

  if (errorMsg) {
    return (
      <div>
        <div className="detail-topbar">
          <Link to="/alerts" className="btn">
            Back to Alerts
          </Link>
        </div>
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">{notFound ? 'Alert Not Found' : 'Unable to Load Alert'}</div>
            <div className="banner-text">{errorMsg}</div>
          </div>
        </div>
      </div>
    );
  }

  if (!alert) return null;

  // Read optional Sysmon eventdata fields strictly from raw_alert (never invent values;
  // deliberately ignore System.Security.UserID=S-1-5-18 service account).
  const userAccount = extractRawEventDataField(alert.raw_alert, 'user');
  const commandLine = extractRawEventDataField(alert.raw_alert, 'commandLine');
  const parentImage = extractRawEventDataField(alert.raw_alert, 'parentImage');
  const callTrace = extractRawEventDataField(alert.raw_alert, 'callTrace');

  return (
    <div>
      <div className="detail-topbar">
        <div>
          <Link to="/alerts" className="btn" style={{ marginRight: 10 }}>
            Back to Alerts
          </Link>
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {alert.alert_identity}
          </span>
        </div>
        <div className="toolbar">
          <SeverityBadge level={alert.rule_level} />
          <StatusBadge tone={alertStatusTone(alert.status)} label={`Status: ${alert.status}`} />
          <ProvenanceBadge sourceMode={alert.source_mode} runId={alert.run_id} linkToRun={Boolean(alert.run_id)} />
          <Link to={`/response?alert_id=${encodeURIComponent(alert.alert_identity)}`} className="btn">
            Request Response
          </Link>
          <button type="button" className="btn" onClick={() => void loadDetail()} disabled={loading}>
            Refresh
          </button>
        </div>
      </div>

      <div className="page-header" style={{ marginBottom: 16 }}>
        <div>
          <h2 className="page-title">
            Rule {alert.rule_id ?? '—'}: {alert.rule_description ?? 'Untitled Alert'}
          </h2>
          <p className="page-subtitle">
            Detection alert requiring analyst investigation — not automatically a confirmed compromise.
          </p>
        </div>
      </div>

      <div className="detail-grid">
        {/* Rule Information */}
        <section className="card" aria-labelledby="rule-info-heading">
          <div className="card-header">
            <h3 id="rule-info-heading" className="card-title">
              Rule Information &amp; Classification
            </h3>
          </div>
          <dl className="kv-list-left">
            <dt>Rule ID</dt>
            <dd className="mono">{alert.rule_id ?? '—'}</dd>
            <dt>Rule Level</dt>
            <dd>
              <SeverityBadge level={alert.rule_level} />
            </dd>
            <dt>Workflow Status</dt>
            <dd>
              <StatusBadge tone={alertStatusTone(alert.status)} label={alert.status} />
            </dd>
            <dt>Rule Groups</dt>
            <dd className="mono">
              {alert.rule_groups.length > 0 ? alert.rule_groups.join(', ') : '—'}
            </dd>
            <dt>MITRE IDs</dt>
            <dd>
              {alert.mitre_ids.length > 0 ? (
                <div className="mitre-tags">
                  {alert.mitre_ids.map((id) => (
                    <span key={id} className="mitre-tag">
                      {id}
                    </span>
                  ))}
                </div>
              ) : (
                '—'
              )}
            </dd>
            <dt>MITRE Tactics</dt>
            <dd>{alert.mitre_tactics.length > 0 ? alert.mitre_tactics.join(', ') : '—'}</dd>
            <dt>MITRE Techniques</dt>
            <dd>
              {alert.mitre_techniques.length > 0 ? alert.mitre_techniques.join(', ') : '—'}
            </dd>
          </dl>
        </section>

        {/* Event Context */}
        <section className="card" aria-labelledby="event-context-heading">
          <div className="card-header">
            <h3 id="event-context-heading" className="card-title">
              Event Context (Host vs Agent)
            </h3>
          </div>
          <dl className="kv-list-left">
            <dt>Source Host (Sysmon)</dt>
            <dd className="mono">{alert.source_computer ?? '—'}</dd>
            <dt>Collecting Agent</dt>
            <dd className="mono">
              {alert.agent_name ?? '—'}
              {alert.agent_id ? ` (ID ${alert.agent_id})` : ''}
            </dd>
            <dt>Agent IP</dt>
            <dd className="mono">{alert.agent_ip ?? '—'}</dd>
            <dt>Event ID</dt>
            <dd className="mono">{alert.event_id ?? '—'}</dd>
            <dt>Event Record ID</dt>
            <dd className="mono">{alert.event_record_id ?? '—'}</dd>
            <dt>Channel</dt>
            <dd className="mono">{alert.channel ?? '—'}</dd>
            <dt>Provider</dt>
            <dd className="mono">{alert.provider_name ?? '—'}</dd>
            <dt>Decoder</dt>
            <dd className="mono">{alert.decoder_name ?? '—'}</dd>
            <dt>User Account</dt>
            <dd className="mono">{userAccount ?? '—'}</dd>
          </dl>
          <p className="note-callout">
            Source host is the original machine recorded in the Sysmon event; collecting agent is the machine that forwarded the event to Wazuh. User account reads <code>eventdata.user</code> only (ignores Sysmon&apos;s <code>S-1-5-18</code> service SID).
          </p>
        </section>

        {/* Timestamps */}
        <section className="card" aria-labelledby="timestamps-heading">
          <div className="card-header">
            <h3 id="timestamps-heading" className="card-title">
              Timestamps (Separated)
            </h3>
          </div>
          <dl className="kv-list-left">
            <dt>Original Event Time</dt>
            <dd className="mono" title={alert.event_timestamp ?? undefined}>
              {formatUtcTimestamp(alert.event_timestamp)}
            </dd>
            <dt>Original Raw String</dt>
            <dd className="mono">{alert.event_timestamp ?? '—'}</dd>
            <dt>Wazuh Indexed Time</dt>
            <dd className="mono" title={alert.indexed_timestamp ?? undefined}>
              {formatUtcTimestamp(alert.indexed_timestamp)}
            </dd>
            <dt>Wazuh Ingestion Time</dt>
            <dd className="mono" title={alert.ingestion_timestamp ?? undefined}>
              {formatUtcTimestamp(alert.ingestion_timestamp)}
            </dd>
            <dt>First Seen (SOAR)</dt>
            <dd className="mono">{formatUtcTimestamp(alert.first_seen_at)}</dd>
            <dt>Last Seen (SOAR)</dt>
            <dd className="mono">{formatUtcTimestamp(alert.last_seen_at)}</dd>
          </dl>
          <p className="note-callout">
            Historical Sysmon events replayed into Wazuh have an original event time that can differ by years from the Wazuh indexed time.
          </p>
        </section>

        {/* Process Details */}
        <section className="card" aria-labelledby="process-info-heading">
          <div className="card-header">
            <h3 id="process-info-heading" className="card-title">
              Process Information
            </h3>
          </div>
          <dl className="kv-list-left">
            <dt>Source Image</dt>
            <dd className="mono">{alert.source_image ?? '—'}</dd>
            <dt>Target Image / File</dt>
            <dd className="mono">{alert.target_image ?? '—'}</dd>
            <dt>Granted Access</dt>
            <dd className="mono">{alert.granted_access ?? '—'}</dd>
            <dt>Parent Image</dt>
            <dd className="mono">{parentImage ?? '—'}</dd>
            <dt>Command Line</dt>
            <dd className="mono">{commandLine ?? '—'}</dd>
            <dt>Call Trace</dt>
            <dd className="mono">{callTrace ?? '—'}</dd>
          </dl>
        </section>
      </div>

      {/* Analyst Workflow */}
      <section className="card" style={{ marginBottom: 16 }} aria-labelledby="workflow-heading">
        <div className="card-header">
          <h3 id="workflow-heading" className="card-title">
            Analyst Workflow &amp; Status Management
          </h3>
          <StatusBadge tone={alertStatusTone(alert.status)} label={alert.status} />
        </div>

        <AlertStatusForm
          alert={alert}
          apiKey={apiKey}
          onUpdated={(updated) => setAlert(updated)}
        />

        <div style={{ marginTop: 20 }}>
          <h4 className="card-title" style={{ marginBottom: 10 }}>
            Status History ({alert.status_history.length})
          </h4>
          {alert.status_history.length === 0 ? (
            <p className="helper-text">No analyst status transitions recorded for this alert yet.</p>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Changed At (UTC)</th>
                    <th>Previous</th>
                    <th>New Status</th>
                    <th>Analyst (Claimed)</th>
                    <th>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {alert.status_history.map((item) => (
                    <tr key={item.id}>
                      <td className="nowrap mono">{formatUtcTimestamp(item.changed_at)}</td>
                      <td className="mono">{item.previous_status ?? '—'}</td>
                      <td>
                        <StatusBadge
                          tone={alertStatusTone(item.new_status)}
                          label={item.new_status}
                        />
                      </td>
                      <td className="mono">{item.changed_by}</td>
                      <td>{item.reason ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      <RawEvidencePanel rawAlert={alert.raw_alert} />
    </div>
  );
}
