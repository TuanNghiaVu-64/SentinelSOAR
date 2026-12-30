import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { formatUtcTimestamp } from '../../api/alerts';
import { ApiError } from '../../api/client';
import {
  confidenceTone,
  createIncidentFinding,
  fetchIncidentFindings,
  findingTypeTone,
  formatFindingTypeLabel,
  updateIncidentFinding,
} from '../../api/investigation';
import {
  CONFIDENCE_LEVEL_OPTIONS,
  FINDING_TYPE_OPTIONS,
  type ConfidenceLevel,
  type FindingListResponse,
  type FindingRecord,
  type FindingType,
} from '../../api/types';
import { StatusBadge } from '../StatusBadge';

interface FindingsPanelProps {
  apiKey: string;
  incidentId: string;
}

export function FindingsPanel({ apiKey, incidentId }: FindingsPanelProps) {
  const [filterType, setFilterType] = useState<FindingType | ''>('');
  const [filterConf, setFilterConf] = useState<ConfidenceLevel | ''>('');
  const [data, setData] = useState<FindingListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Create form
  const [analyst, setAnalyst] = useState('');
  const [findingType, setFindingType] = useState<FindingType>('observation');
  const [confidence, setConfidence] = useState<ConfidenceLevel>('medium');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [creating, setCreating] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);
  const [formMsg, setFormMsg] = useState<string | null>(null);

  // Edit state
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editBy, setEditBy] = useState('');
  const [editType, setEditType] = useState<FindingType>('observation');
  const [editConf, setEditConf] = useState<ConfidenceLevel>('medium');
  const [editTitle, setEditTitle] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);

  const loadFindings = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchIncidentFindings(
          apiKey,
          incidentId,
          { limit: 50, offset: 0, findingType: filterType, confidence: filterConf },
          signal,
        );
        setData(res);
      } catch (err) {
        if (signal?.aborted) return;
        setData(null);
        setErrorMsg(err instanceof ApiError ? err.detail ?? err.message : 'Unable to load findings.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, incidentId, filterType, filterConf],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadFindings(controller.signal);
    return () => controller.abort();
  }, [loadFindings]);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (creating) return;
    setFormErr(null);
    setFormMsg(null);
    if (!analyst.trim() || !title.trim() || !description.trim()) {
      setFormErr('Analyst, Title, and Description are all required.');
      return;
    }
    setCreating(true);
    try {
      const created = await createIncidentFinding(apiKey, incidentId, {
        analyst: analyst.trim(),
        finding_type: findingType,
        title: title.trim(),
        description: description.trim(),
        confidence,
      });
      setTitle('');
      setDescription('');
      setFormMsg(`Recorded finding ${created.finding_id}.`);
      await loadFindings();
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.detail ?? err.message : 'Unable to create finding.');
    } finally {
      setCreating(false);
    }
  }

  function startEdit(f: FindingRecord) {
    setEditingId(f.finding_id);
    setEditType(f.finding_type);
    setEditConf(f.confidence);
    setEditTitle(f.title);
    setEditDesc(f.description);
    setFormErr(null);
    setFormMsg(null);
  }

  async function handleSaveEdit(findingId: string) {
    if (savingEdit) return;
    setFormErr(null);
    setFormMsg(null);
    if (!editBy.trim() || !editTitle.trim() || !editDesc.trim()) {
      setFormErr('Updated By, Title, and Description are required.');
      return;
    }
    setSavingEdit(true);
    try {
      await updateIncidentFinding(apiKey, incidentId, findingId, {
        updated_by: editBy.trim(),
        finding_type: editType,
        title: editTitle.trim(),
        description: editDesc.trim(),
        confidence: editConf,
      });
      setEditingId(null);
      setFormMsg(`Updated finding ${findingId}.`);
      await loadFindings();
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.detail ?? err.message : 'Unable to update finding.');
    } finally {
      setSavingEdit(false);
    }
  }

  const items = data?.items ?? [];

  return (
    <div>
      <section className="card" style={{ marginBottom: 16 }} aria-labelledby="create-finding-heading">
        <div className="card-header">
          <h3 id="create-finding-heading" className="card-title">
            Record Structured Finding
          </h3>
        </div>
        <p className="note-callout" style={{ marginTop: 0, marginBottom: 12 }}>
          <strong>Finding Type</strong> describes what kind of analyst assessment is being recorded (e.g., observation vs hypothesis vs conclusion).{' '}
          <strong>Confidence</strong> reflects how certain the analyst is about that assessment. Findings are never auto-generated or automatically treated as confirmed facts.
        </p>

        <form onSubmit={handleCreate}>
          <div className="incident-form-grid">
            <div className="filter-field">
              <label htmlFor="find-analyst">Analyst (Claimed Identity) *</label>
              <input
                id="find-analyst"
                className="filter-input"
                type="text"
                maxLength={100}
                placeholder="e.g. analyst1"
                value={analyst}
                onChange={(e) => setAnalyst(e.target.value)}
              />
            </div>
            <div className="filter-field">
              <label htmlFor="find-type">Finding Type</label>
              <select
                id="find-type"
                className="filter-select"
                value={findingType}
                onChange={(e) => setFindingType(e.target.value as FindingType)}
              >
                {FINDING_TYPE_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {formatFindingTypeLabel(opt)}
                  </option>
                ))}
              </select>
            </div>
            <div className="filter-field">
              <label htmlFor="find-conf">Confidence</label>
              <select
                id="find-conf"
                className="filter-select"
                value={confidence}
                onChange={(e) => setConfidence(e.target.value as ConfidenceLevel)}
              >
                {CONFIDENCE_LEVEL_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="filter-field" style={{ marginBottom: 10 }}>
            <label htmlFor="find-title">Title *</label>
            <input
              id="find-title"
              className="filter-input"
              type="text"
              maxLength={200}
              placeholder="e.g. dbgcore.DLL observed in TaskMgr call trace"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>
          <div className="filter-field" style={{ marginBottom: 10 }}>
            <label htmlFor="find-desc">Description *</label>
            <textarea
              id="find-desc"
              className="filter-textarea"
              maxLength={8000}
              placeholder="Explain supporting evidence or reasoning..."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={creating}>
            {creating ? 'Recording…' : 'Record Finding'}
          </button>
        </form>
      </section>

      {formErr ? <div className="inline-error" role="alert" style={{ marginBottom: 12 }}>{formErr}</div> : null}
      {formMsg ? <div className="inline-success" role="status" style={{ marginBottom: 12 }}>{formMsg}</div> : null}
      {errorMsg ? <div className="inline-error" role="alert" style={{ marginBottom: 12 }}>{errorMsg}</div> : null}

      <section className="filters-card" aria-label="Filter findings">
        <div className="toolbar">
          <div className="filter-field">
            <label htmlFor="find-filter-type">Filter Type</label>
            <select
              id="find-filter-type"
              className="filter-select"
              value={filterType}
              onChange={(e) => setFilterType(e.target.value as FindingType | '')}
            >
              <option value="">All types</option>
              {FINDING_TYPE_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {formatFindingTypeLabel(opt)}
                </option>
              ))}
            </select>
          </div>
          <div className="filter-field">
            <label htmlFor="find-filter-conf">Filter Confidence</label>
            <select
              id="find-filter-conf"
              className="filter-select"
              value={filterConf}
              onChange={(e) => setFilterConf(e.target.value as ConfidenceLevel | '')}
            >
              <option value="">All confidence levels</option>
              {CONFIDENCE_LEVEL_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>
        </div>
      </section>

      {loading && !data ? (
        <div className="card empty-state" role="status">Loading findings…</div>
      ) : items.length === 0 && !errorMsg ? (
        <div className="card empty-state">No structured findings recorded yet.</div>
      ) : (
        items.map((f) => {
          const isEditing = editingId === f.finding_id;
          return (
            <article key={f.finding_id} className="finding-card">
              <div className="card-header">
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                  <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    {f.finding_id}
                  </span>
                  <StatusBadge
                    tone={findingTypeTone(f.finding_type)}
                    label={formatFindingTypeLabel(f.finding_type)}
                  />
                  <StatusBadge
                    tone={confidenceTone(f.confidence)}
                    label={`Confidence: ${f.confidence}`}
                  />
                </div>
                {!isEditing ? (
                  <button type="button" className="btn" onClick={() => startEdit(f)}>
                    Edit Finding
                  </button>
                ) : null}
              </div>

              {!isEditing ? (
                <>
                  <h4 className="card-title" style={{ marginBottom: 6 }}>
                    {f.title}
                  </h4>
                  <p className="note-content">{f.description}</p>
                  <div className="timeline-meta">
                    <span>
                      <strong>Analyst (claimed):</strong> <span className="mono">{f.analyst}</span>
                    </span>
                    <span>
                      <strong>Created:</strong> {formatUtcTimestamp(f.created_at)}
                    </span>
                    <span>
                      <strong>Updated:</strong> {formatUtcTimestamp(f.updated_at)}
                    </span>
                  </div>
                </>
              ) : (
                <div>
                  <div className="incident-form-grid">
                    <div className="filter-field">
                      <label htmlFor="edit-find-by">Updated By (Claimed) *</label>
                      <input
                        id="edit-find-by"
                        className="filter-input"
                        type="text"
                        value={editBy}
                        onChange={(e) => setEditBy(e.target.value)}
                      />
                    </div>
                    <div className="filter-field">
                      <label htmlFor="edit-find-type">Finding Type</label>
                      <select
                        id="edit-find-type"
                        className="filter-select"
                        value={editType}
                        onChange={(e) => setEditType(e.target.value as FindingType)}
                      >
                        {FINDING_TYPE_OPTIONS.map((opt) => (
                          <option key={opt} value={opt}>
                            {formatFindingTypeLabel(opt)}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="filter-field">
                      <label htmlFor="edit-find-conf">Confidence</label>
                      <select
                        id="edit-find-conf"
                        className="filter-select"
                        value={editConf}
                        onChange={(e) => setEditConf(e.target.value as ConfidenceLevel)}
                      >
                        {CONFIDENCE_LEVEL_OPTIONS.map((opt) => (
                          <option key={opt} value={opt}>
                            {opt}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <div className="filter-field" style={{ marginBottom: 8 }}>
                    <label htmlFor="edit-find-title">Title *</label>
                    <input
                      id="edit-find-title"
                      className="filter-input"
                      type="text"
                      value={editTitle}
                      onChange={(e) => setEditTitle(e.target.value)}
                    />
                  </div>
                  <div className="filter-field" style={{ marginBottom: 10 }}>
                    <label htmlFor="edit-find-desc">Description *</label>
                    <textarea
                      id="edit-find-desc"
                      className="filter-textarea"
                      value={editDesc}
                      onChange={(e) => setEditDesc(e.target.value)}
                    />
                  </div>
                  <div className="toolbar">
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={savingEdit}
                      onClick={() => void handleSaveEdit(f.finding_id)}
                    >
                      {savingEdit ? 'Saving…' : 'Save Finding'}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={savingEdit}
                      onClick={() => setEditingId(null)}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}
            </article>
          );
        })
      )}
    </div>
  );
}
