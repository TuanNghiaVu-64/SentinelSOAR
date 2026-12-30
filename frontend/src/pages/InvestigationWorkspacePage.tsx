import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ApiError } from '../api/client';
import { fetchIncidentDetail } from '../api/incidents';
import type { IncidentDetail } from '../api/types';
import {
  IncidentPriorityBadge,
  IncidentSeverityBadge,
  IncidentStatusBadge,
} from '../components/incidents/IncidentBadges';
import { AuditLogPanel } from '../components/investigation/AuditLogPanel';
import { EvidencePanel } from '../components/investigation/EvidencePanel';
import { FindingsPanel } from '../components/investigation/FindingsPanel';
import { NotesPanel } from '../components/investigation/NotesPanel';
import { TimelinePanel } from '../components/investigation/TimelinePanel';
import { useApiKey } from '../context/ApiKeyContext';

type WorkspaceTab = 'timeline' | 'evidence' | 'notes' | 'findings' | 'audit';

export function InvestigationWorkspacePage() {
  const { incidentId } = useParams<{ incidentId: string }>();
  const { apiKey, hasApiKey } = useApiKey();

  const [activeTab, setActiveTab] = useState<WorkspaceTab>('timeline');
  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadHeader = useCallback(
    async (signal?: AbortSignal) => {
      if (!incidentId || !hasApiKey) {
        setIncident(null);
        setLoading(false);
        return;
      }
      setLoading(true);
      setErrorMsg(null);
      try {
        const rec = await fetchIncidentDetail(apiKey, incidentId, signal);
        setIncident(rec);
      } catch (err) {
        if (signal?.aborted) return;
        setIncident(null);
        setErrorMsg(
          err instanceof ApiError ? err.detail ?? err.message : 'Unable to load incident.',
        );
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, hasApiKey, incidentId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadHeader(controller.signal);
    return () => controller.abort();
  }, [loadHeader]);

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>
          Configure your local <code>X-API-Key</code> on the Overview page before opening an
          investigation workspace.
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
          <div className="banner-title">Loading Investigation Workspace…</div>
        </div>
      </div>
    );
  }

  if (errorMsg || !incidentId) {
    return (
      <div>
        <div className="detail-topbar">
          <Link to="/incidents" className="btn">
            Back to Incidents
          </Link>
        </div>
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">Unable to Open Investigation Workspace</div>
            <div className="banner-text">{errorMsg ?? 'Missing incident ID.'}</div>
          </div>
        </div>
      </div>
    );
  }

  const incidentDetailPath = `/incidents/${encodeURIComponent(incidentId)}`;

  return (
    <div>
      <div className="detail-topbar">
        <div>
          <Link to={incidentDetailPath} className="btn" style={{ marginRight: 10 }}>
            Back to Incident
          </Link>
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {incidentId}
          </span>
        </div>
        {incident ? (
          <div className="toolbar">
            <IncidentSeverityBadge severity={incident.severity} />
            <IncidentPriorityBadge priority={incident.priority} />
            <IncidentStatusBadge status={incident.status} />
          </div>
        ) : null}
      </div>

      <div className="page-header" style={{ marginBottom: 14 }}>
        <div>
          <h2 className="page-title">
            Investigation Workspace{incident ? `: ${incident.title}` : ''}
          </h2>
          <p className="page-subtitle">
            Records and presents analyst investigation evidence, notes, structured findings, and audit history. Does not automatically classify incidents as malicious.
          </p>
        </div>
      </div>

      <div className="tab-bar" role="tablist" aria-label="Investigation workspace sections">
        {(
          [
            ['timeline', 'Timeline'],
            ['evidence', 'Evidence'],
            ['notes', 'Notes'],
            ['findings', 'Findings'],
            ['audit', 'Audit Log'],
          ] as [WorkspaceTab, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={activeTab === key}
            className={`tab-btn${activeTab === key ? ' active' : ''}`}
            onClick={() => setActiveTab(key)}
          >
            {label}
          </button>
        ))}
      </div>

      {!incident ? (
        <div className="banner neutral" role="status">
          <div>
            <div className="banner-title">Loading Investigation Workspace…</div>
          </div>
        </div>
      ) : (
        <>
          {activeTab === 'timeline' ? <TimelinePanel apiKey={apiKey} incidentId={incidentId} /> : null}
          {activeTab === 'evidence' ? <EvidencePanel apiKey={apiKey} incidentId={incidentId} /> : null}
          {activeTab === 'notes' ? <NotesPanel apiKey={apiKey} incidentId={incidentId} /> : null}
          {activeTab === 'findings' ? <FindingsPanel apiKey={apiKey} incidentId={incidentId} /> : null}
          {activeTab === 'audit' ? <AuditLogPanel apiKey={apiKey} incidentId={incidentId} /> : null}
        </>
      )}
    </div>
  );
}
