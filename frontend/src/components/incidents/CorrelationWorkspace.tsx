import { type FormEvent, useState } from 'react';
import { Link } from 'react-router-dom';
import { formatUtcTimestamp } from '../../api/alerts';
import { ApiError } from '../../api/client';
import {
  createIncident,
  formatClassificationLabel,
  formatCriterionLabel,
  getPeakPairScore,
  linkAlertsToIncident,
  suggestCorrelations,
} from '../../api/incidents';
import {
  INCIDENT_CLASSIFICATION_OPTIONS,
  INCIDENT_PRIORITY_OPTIONS,
  INCIDENT_SEVERITY_OPTIONS,
  type CorrelationSuggestion,
  type CorrelationSuggestResponse,
  type IncidentClassification,
  type IncidentPriority,
  type IncidentSeverity,
} from '../../api/types';
import { StatusBadge } from '../StatusBadge';

interface CorrelationWorkspaceProps {
  apiKey: string;
  onIncidentCreated?: () => void;
}

interface PromotionOutcome {
  incidentId: string;
  title: string;
  linkedIds: string[];
  failedLinks: { alertId: string; error: string }[];
}

export function CorrelationWorkspace({
  apiKey,
  onIncidentCreated,
}: CorrelationWorkspaceProps) {
  // Query parameters matching backend defaults (`time_window_seconds=300`, `min_score=3`, `include_low_severity=false`)
  const [timeWindow, setTimeWindow] = useState('300');
  const [minScore, setMinScore] = useState('3');
  const [includeLow, setIncludeLow] = useState(false);

  const [loading, setLoading] = useState(false);
  const [paramError, setParamError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [result, setResult] = useState<CorrelationSuggestResponse | null>(null);

  const [expandedEvidenceIds, setExpandedEvidenceIds] = useState<Record<string, boolean>>({});
  const [expandedRawIds, setExpandedRawIds] = useState<Record<string, boolean>>({});

  // Manual incident creation state (never triggered automatically)
  const [selected, setSelected] = useState<CorrelationSuggestion | null>(null);
  const [step, setStep] = useState<'form' | 'confirm'>('form');
  const [incTitle, setIncTitle] = useState('');
  const [incDesc, setIncDesc] = useState('');
  const [incSeverity, setIncSeverity] = useState<IncidentSeverity>('high');
  const [incPriority, setIncPriority] = useState<IncidentPriority>('p2');
  const [incClass, setIncClass] = useState<IncidentClassification>('unclassified');
  const [incCreatedBy, setIncCreatedBy] = useState('');
  const [incAssignedTo, setIncAssignedTo] = useState('');
  const [incReason, setIncReason] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [outcome, setOutcome] = useState<PromotionOutcome | null>(null);

  async function handleRunCorrelation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setParamError(null);
    setApiError(null);
    setSelected(null);
    setOutcome(null);

    const tw = Number(timeWindow);
    const ms = Number(minScore);
    if (!Number.isInteger(tw) || tw < 1 || tw > 86400) {
      setParamError('Time window must be an integer between 1 and 86,400 seconds.');
      return;
    }
    if (!Number.isInteger(ms) || ms < 1 || ms > 20) {
      setParamError('Minimum score must be an integer between 1 and 20.');
      return;
    }

    setLoading(true);
    try {
      const response = await suggestCorrelations(apiKey, {
        time_window_seconds: tw,
        min_score: ms,
        include_low_severity: includeLow,
      });
      setResult(response);
    } catch (err) {
      setResult(null);
      if (err instanceof ApiError) {
        setApiError(err.detail ?? err.message);
      } else {
        setApiError('Unexpected error while requesting correlation suggestions.');
      }
    } finally {
      setLoading(false);
    }
  }

  function handleSelectSuggestion(s: CorrelationSuggestion) {
    setOutcome(null);
    setFormError(null);
    setSelected(s);
    setStep('form');
    setIncTitle(s.suggested_title);
    setIncDesc(s.explanation);
    setIncSeverity('high');
    setIncPriority('p2');
    setIncClass('unclassified');
    setIncAssignedTo('');
    setIncReason(`Created from correlation suggestion ${s.suggestion_id} after analyst review.`);
  }

  function handleReviewPromotion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    if (!incTitle.trim()) {
      setFormError('Incident title is required.');
      return;
    }
    if (!incCreatedBy.trim()) {
      setFormError('Created By (claimed analyst attribution) is required.');
      return;
    }
    if (!incReason.trim()) {
      setFormError('Association reason is required.');
      return;
    }
    setStep('confirm');
  }

  async function handleConfirmCreateAndLink() {
    if (!selected || creating) return;
    setCreating(true);
    setFormError(null);

    let createdId: string;
    let createdTitle: string;
    try {
      // Create the incident record first (with alert_ids: []) so linking can preserve
      // `correlation_rule` and report transparent per-alert partial completion if any link fails.
      const created = await createIncident(apiKey, {
        title: incTitle.trim(),
        description: incDesc.trim() || null,
        severity: incSeverity,
        priority: incPriority,
        classification: incClass,
        created_by: incCreatedBy.trim(),
        assigned_to: incAssignedTo.trim() || null,
        alert_ids: [],
      });
      createdId = created.incident_id;
      createdTitle = created.title;
    } catch (err) {
      setCreating(false);
      setStep('form');
      if (err instanceof ApiError) {
        setFormError(`Incident creation failed (no incident created): ${err.detail ?? err.message}`);
      } else {
        setFormError('Incident creation failed unexpectedly (no incident created).');
      }
      return;
    }

    // Link each alert explicitly without silently retrying incident creation.
    const linkedIds: string[] = [];
    const failedLinks: { alertId: string; error: string }[] = [];
    for (const alertId of selected.alert_ids) {
      try {
        await linkAlertsToIncident(apiKey, createdId, {
          alert_ids: [alertId],
          added_by: incCreatedBy.trim(),
          reason: incReason.trim(),
          correlation_rule: selected.suggestion_id,
        });
        linkedIds.push(alertId);
      } catch (err) {
        const msg = err instanceof ApiError ? err.detail ?? err.message : 'Unexpected link error';
        failedLinks.push({ alertId, error: msg });
      }
    }

    setOutcome({
      incidentId: createdId,
      title: createdTitle,
      linkedIds,
      failedLinks,
    });
    setSelected(null);
    setCreating(false);
    onIncidentCreated?.();
  }

  return (
    <div>
      <section className="filters-card" aria-label="Correlation suggestion parameters">
        <form noValidate onSubmit={handleRunCorrelation}>
          <div className="filters-grid">
            <div className="filter-field">
              <label htmlFor="corr-window">Time Window (seconds, 1–86400)</label>
              <input
                id="corr-window"
                className="filter-input"
                type="number"
                min={1}
                max={86400}
                value={timeWindow}
                onChange={(e) => setTimeWindow(e.target.value)}
              />
            </div>

            <div className="filter-field">
              <label htmlFor="corr-min-score">Minimum Pair Score (1–20)</label>
              <input
                id="corr-min-score"
                className="filter-input"
                type="number"
                min={1}
                max={20}
                value={minScore}
                onChange={(e) => setMinScore(e.target.value)}
              />
            </div>

            <div className="filter-field" style={{ justifyContent: 'center' }}>
              <label className="auto-refresh-label" style={{ marginTop: 14 }}>
                <input
                  type="checkbox"
                  checked={includeLow}
                  onChange={(e) => setIncludeLow(e.target.checked)}
                />
                Include low-severity alerts (rule level &lt; 7)
              </label>
            </div>
          </div>

          {paramError ? <div className="inline-error">{paramError}</div> : null}

          <div className="filters-actions">
            <span className="helper-text" style={{ margin: 0 }}>
              Suggestions are read-only proposals based on deterministic telemetry rules. Scores are{' '}
              <strong>not</strong> probabilities of compromise, and no incident is ever created automatically.
            </span>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? 'Analyzing…' : 'Request Correlation Suggestions'}
            </button>
          </div>
        </form>
      </section>

      {apiError ? (
        <div className="banner error" role="alert">
          <div>
            <div className="banner-title">Correlation Request Failed</div>
            <div className="banner-text">{apiError}</div>
          </div>
        </div>
      ) : null}

      {outcome ? (
        <div
          className={`banner ${outcome.failedLinks.length > 0 ? 'warning' : 'ok'}`}
          role={outcome.failedLinks.length > 0 ? 'alert' : 'status'}
        >
          <div>
            <div className="banner-title">
              {outcome.failedLinks.length > 0
                ? 'Incident Created — Partial Alert Linking'
                : 'Incident Created and All Selected Alerts Linked'}
            </div>
            <div className="banner-text">
              Created <strong className="mono">{outcome.incidentId}</strong> ({outcome.title}). Linked{' '}
              <strong>{outcome.linkedIds.length}</strong> alert(s).
              {outcome.failedLinks.length > 0 ? (
                <>
                  {' '}
                  <strong>{outcome.failedLinks.length}</strong> alert(s) failed to link:
                  <ul className="alert-id-list" style={{ marginTop: 6 }}>
                    {outcome.failedLinks.map((f) => (
                      <li key={f.alertId}>
                        {f.alertId} — {f.error}
                      </li>
                    ))}
                  </ul>
                  Do not re-create the incident; open it below to retry linking the failed alert(s).
                </>
              ) : null}
            </div>
            <div style={{ marginTop: 8 }}>
              <Link
                to={`/incidents/${encodeURIComponent(outcome.incidentId)}`}
                className="btn btn-primary"
              >
                Open {outcome.incidentId}
              </Link>
            </div>
          </div>
        </div>
      ) : null}

      {selected ? (
        <section className="promotion-panel" aria-labelledby="promote-heading">
          <div className="card-header">
            <h3 id="promote-heading" className="card-title">
              Create Incident from Suggestion {selected.suggestion_id}
            </h3>
            <StatusBadge tone="warning" label="Analyst Confirmation Required" />
          </div>

          <p className="helper-text" style={{ marginTop: 0 }}>
            No incident has been created yet. Review the {selected.alert_ids.length} alert(s) that
            will be linked to this new incident:
          </p>
          <ul className="alert-id-list">
            {selected.alert_ids.map((id) => (
              <li key={id}>{id}</li>
            ))}
          </ul>

          {step === 'form' ? (
            <form onSubmit={handleReviewPromotion}>
              <div className="filter-field" style={{ marginBottom: 10 }}>
                <label htmlFor="promo-title">Incident Title *</label>
                <input
                  id="promo-title"
                  className="filter-input"
                  type="text"
                  maxLength={200}
                  value={incTitle}
                  onChange={(e) => setIncTitle(e.target.value)}
                />
              </div>

              <div className="incident-form-grid">
                <div className="filter-field">
                  <label htmlFor="promo-severity">Severity</label>
                  <select
                    id="promo-severity"
                    className="filter-select"
                    value={incSeverity}
                    onChange={(e) => setIncSeverity(e.target.value as IncidentSeverity)}
                  >
                    {INCIDENT_SEVERITY_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="filter-field">
                  <label htmlFor="promo-priority">Priority</label>
                  <select
                    id="promo-priority"
                    className="filter-select"
                    value={incPriority}
                    onChange={(e) => setIncPriority(e.target.value as IncidentPriority)}
                  >
                    {INCIDENT_PRIORITY_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt.toUpperCase()}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="filter-field">
                  <label htmlFor="promo-class">Classification</label>
                  <select
                    id="promo-class"
                    className="filter-select"
                    value={incClass}
                    onChange={(e) => setIncClass(e.target.value as IncidentClassification)}
                  >
                    {INCIDENT_CLASSIFICATION_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {formatClassificationLabel(opt)}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="filter-field">
                  <label htmlFor="promo-by">Created By (Claimed Analyst) *</label>
                  <input
                    id="promo-by"
                    className="filter-input"
                    type="text"
                    maxLength={100}
                    placeholder="e.g. analyst1"
                    value={incCreatedBy}
                    onChange={(e) => setIncCreatedBy(e.target.value)}
                  />
                </div>

                <div className="filter-field">
                  <label htmlFor="promo-assigned">Assigned Analyst (Optional)</label>
                  <input
                    id="promo-assigned"
                    className="filter-input"
                    type="text"
                    maxLength={100}
                    value={incAssignedTo}
                    onChange={(e) => setIncAssignedTo(e.target.value)}
                  />
                </div>
              </div>

              <div className="filter-field" style={{ marginBottom: 10 }}>
                <label htmlFor="promo-reason">Association Reason *</label>
                <input
                  id="promo-reason"
                  className="filter-input"
                  type="text"
                  maxLength={500}
                  value={incReason}
                  onChange={(e) => setIncReason(e.target.value)}
                />
              </div>

              <div className="filter-field" style={{ marginBottom: 12 }}>
                <label htmlFor="promo-desc">Description</label>
                <textarea
                  id="promo-desc"
                  className="filter-textarea"
                  maxLength={4000}
                  value={incDesc}
                  onChange={(e) => setIncDesc(e.target.value)}
                />
              </div>

              {formError ? <div className="inline-error" style={{ marginBottom: 10 }}>{formError}</div> : null}

              <div className="toolbar">
                <button type="submit" className="btn btn-primary">
                  Review &amp; Confirm
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setSelected(null)}
                >
                  Cancel
                </button>
              </div>
            </form>
          ) : (
            <div className="confirm-box" role="region" aria-label="Final incident creation confirmation">
              <div>
                <strong>Final Confirmation:</strong> Create incident{' '}
                <strong>&quot;{incTitle.trim()}&quot;</strong> ({incSeverity} /{' '}
                {incPriority.toUpperCase()} / {formatClassificationLabel(incClass)}) as{' '}
                <strong>{incCreatedBy.trim()}</strong> and link{' '}
                <strong>{selected.alert_ids.length}</strong> alert(s) under correlation rule{' '}
                <code className="mono">{selected.suggestion_id}</code>?
              </div>
              {formError ? <div className="inline-error">{formError}</div> : null}
              <div className="confirm-actions">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={creating}
                  onClick={() => void handleConfirmCreateAndLink()}
                >
                  {creating ? 'Creating & Linking…' : 'Confirm Create & Link Alerts'}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={creating}
                  onClick={() => setStep('form')}
                >
                  Back
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={creating}
                  onClick={() => setSelected(null)}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </section>
      ) : null}

      {result ? (
        <div style={{ marginTop: 16 }}>
          <div className="summary-strip" aria-label="Correlation query summary">
            <div className="summary-pill">
              <div className="summary-label">Alerts Evaluated</div>
              <div className="summary-value mono">{result.alerts_evaluated}</div>
            </div>
            <div className="summary-pill">
              <div className="summary-label">Suggestions Returned</div>
              <div className="summary-value mono">{result.suggestions_count}</div>
            </div>
            <div className="summary-pill">
              <div className="summary-label">Window / Min Score</div>
              <div className="summary-value mono">
                {result.time_window_seconds}s / {result.min_score}
              </div>
            </div>
          </div>

          {result.suggestions.length === 0 ? (
            <div className="card empty-state">
              No correlation groups met the configured window and minimum score thresholds.
            </div>
          ) : (
            result.suggestions.map((s) => {
              const peakScore = getPeakPairScore(s.pair_evidence);
              const showEv = Boolean(expandedEvidenceIds[s.suggestion_id]);
              const showRaw = Boolean(expandedRawIds[s.suggestion_id]);

              return (
                <article key={s.suggestion_id} className="correlation-card">
                  <div className="card-header">
                    <div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                        <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                          {s.suggestion_id}
                        </span>
                        <StatusBadge tone="neutral" label="Suggestion — Review Required" />
                      </div>
                      <h3 className="card-title" style={{ marginTop: 6, fontSize: 15 }}>
                        {s.suggested_title}
                      </h3>
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => handleSelectSuggestion(s)}
                    >
                      Create Incident from Suggestion
                    </button>
                  </div>

                  <div className="correlation-meta-grid">
                    <div>
                      <div className="meta-label">Source Host (Sysmon)</div>
                      <div className="meta-value mono">{s.source_computer ?? '—'}</div>
                    </div>
                    <div>
                      <div className="meta-label">Alerts in Group</div>
                      <div className="meta-value mono">{s.alert_ids.length}</div>
                    </div>
                    <div>
                      <div className="meta-label">Peak Pair Score</div>
                      <div className="meta-value mono">
                        {peakScore !== null ? peakScore : '—'}{' '}
                        <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                          (rule weight sum, not probability)
                        </span>
                      </div>
                    </div>
                    <div>
                      <div className="meta-label">MITRE Techniques</div>
                      <div className="meta-value">
                        {s.mitre_ids.length > 0 ? (
                          <div className="mitre-tags">
                            {s.mitre_ids.map((m) => (
                              <span key={m} className="mitre-tag">
                                {m}
                              </span>
                            ))}
                          </div>
                        ) : (
                          '—'
                        )}
                      </div>
                    </div>
                    <div>
                      <div className="meta-label">Original Event Start</div>
                      <div className="meta-value mono">{formatUtcTimestamp(s.event_time_start)}</div>
                    </div>
                    <div>
                      <div className="meta-label">Original Event End</div>
                      <div className="meta-value mono">{formatUtcTimestamp(s.event_time_end)}</div>
                    </div>
                  </div>

                  <p style={{ margin: '8px 0', fontSize: 13, color: 'var(--text-secondary)' }}>
                    {s.explanation}
                  </p>

                  <div className="criteria-list" aria-label="Matched correlation criteria">
                    {s.matched_criteria.map((c) => (
                      <span key={c} className="criterion-chip" title={c}>
                        {formatCriterionLabel(c)}
                      </span>
                    ))}
                  </div>

                  <div className="toolbar">
                    <button
                      type="button"
                      className="btn"
                      aria-expanded={showEv}
                      onClick={() =>
                        setExpandedEvidenceIds((prev) => ({
                          ...prev,
                          [s.suggestion_id]: !prev[s.suggestion_id],
                        }))
                      }
                    >
                      {showEv
                        ? 'Hide Pairwise Evidence'
                        : `Inspect Pairwise Evidence (${s.pair_evidence.length})`}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      aria-expanded={showRaw}
                      onClick={() =>
                        setExpandedRawIds((prev) => ({
                          ...prev,
                          [s.suggestion_id]: !prev[s.suggestion_id],
                        }))
                      }
                    >
                      {showRaw ? 'Hide Raw Suggestion JSON' : 'Show Raw Suggestion JSON'}
                    </button>
                  </div>

                  {showEv ? (
                    <div style={{ marginTop: 10 }}>
                      {s.pair_evidence.map((pair, idx) => (
                        <div key={`${pair.alert_a}-${pair.alert_b}-${idx}`} className="pair-card">
                          <div className="pair-header">
                            <span>
                              <Link
                                className="table-link mono"
                                to={`/alerts/${encodeURIComponent(pair.alert_a)}`}
                              >
                                {pair.alert_a}
                              </Link>{' '}
                              ↔{' '}
                              <Link
                                className="table-link mono"
                                to={`/alerts/${encodeURIComponent(pair.alert_b)}`}
                              >
                                {pair.alert_b}
                              </Link>
                            </span>
                            <span className="mono">
                              Score: {pair.score}
                              {pair.time_delta_seconds !== null
                                ? ` • Δt = ${pair.time_delta_seconds}s`
                                : ''}
                            </span>
                          </div>
                          <ul className="evidence-bullet-list">
                            {pair.evidence.map((ev, eIdx) => (
                              <li key={`${ev.criterion}-${eIdx}`}>
                                <strong>{formatCriterionLabel(ev.criterion)}</strong> (+{ev.weight}):{' '}
                                {ev.detail}
                              </li>
                            ))}
                          </ul>
                        </div>
                      ))}
                    </div>
                  ) : null}

                  {showRaw ? (
                    <pre className="evidence-pre">{JSON.stringify(s, null, 2)}</pre>
                  ) : null}
                </article>
              );
            })
          )}
        </div>
      ) : !loading && !apiError ? (
        <div className="card empty-state" style={{ marginTop: 12 }}>
          Click <strong>Request Correlation Suggestions</strong> to analyze stored alerts with the backend deterministic correlation engine.
        </div>
      ) : null}
    </div>
  );
}
