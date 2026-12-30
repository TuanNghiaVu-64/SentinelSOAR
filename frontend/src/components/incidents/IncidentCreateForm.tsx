import { type FormEvent, useState } from 'react';
import { ApiError } from '../../api/client';
import { createIncident, formatClassificationLabel } from '../../api/incidents';
import {
  INCIDENT_CLASSIFICATION_OPTIONS,
  INCIDENT_PRIORITY_OPTIONS,
  INCIDENT_SEVERITY_OPTIONS,
  type IncidentClassification,
  type IncidentDetail,
  type IncidentPriority,
  type IncidentSeverity,
} from '../../api/types';

interface IncidentCreateFormProps {
  apiKey: string;
  onCreated: (incident: IncidentDetail) => void;
  onCancel?: () => void;
}

export function IncidentCreateForm({
  apiKey,
  onCreated,
  onCancel,
}: IncidentCreateFormProps) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState<IncidentSeverity>('medium');
  const [priority, setPriority] = useState<IncidentPriority>('p3');
  const [classification, setClassification] = useState<IncidentClassification>('unclassified');
  const [createdBy, setCreatedBy] = useState('');
  const [assignedTo, setAssignedTo] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setErrorMsg(null);

    if (!title.trim()) {
      setErrorMsg('Incident title is required.');
      return;
    }
    if (!createdBy.trim()) {
      setErrorMsg('Created By (claimed analyst attribution) is required.');
      return;
    }

    setSubmitting(true);
    try {
      const created = await createIncident(apiKey, {
        title: title.trim(),
        description: description.trim() || null,
        severity,
        priority,
        classification,
        created_by: createdBy.trim(),
        assigned_to: assignedTo.trim() || null,
        alert_ids: [],
      });
      onCreated(created);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMsg(err.detail ?? err.message);
      } else {
        setErrorMsg('Unexpected error while creating incident.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="card" aria-labelledby="create-incident-heading" style={{ marginBottom: 18 }}>
      <div className="card-header">
        <h3 id="create-incident-heading" className="card-title">
          Create Incident Manually
        </h3>
      </div>

      <form onSubmit={handleSubmit}>
        <div className="filter-field" style={{ marginBottom: 12 }}>
          <label htmlFor="inc-create-title">Title *</label>
          <input
            id="inc-create-title"
            className="filter-input"
            type="text"
            maxLength={200}
            placeholder="e.g. Suspected LSASS memory dump on win-dc-262"
            disabled={submitting}
            value={title}
            onChange={(e) => setTitle(e.target.value)}
          />
        </div>

        <div className="incident-form-grid">
          <div className="filter-field">
            <label htmlFor="inc-create-severity">Severity (Technical Impact)</label>
            <select
              id="inc-create-severity"
              className="filter-select"
              disabled={submitting}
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
            <label htmlFor="inc-create-priority">Priority (Operational Urgency)</label>
            <select
              id="inc-create-priority"
              className="filter-select"
              disabled={submitting}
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
            <label htmlFor="inc-create-classification">Classification</label>
            <select
              id="inc-create-classification"
              className="filter-select"
              disabled={submitting}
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
            <label htmlFor="inc-create-by">Created By (Claimed Analyst) *</label>
            <input
              id="inc-create-by"
              className="filter-input"
              type="text"
              maxLength={100}
              placeholder="e.g. analyst1"
              disabled={submitting}
              value={createdBy}
              onChange={(e) => setCreatedBy(e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="inc-create-assigned">Assigned Analyst (Optional)</label>
            <input
              id="inc-create-assigned"
              className="filter-input"
              type="text"
              maxLength={100}
              placeholder="e.g. lead1"
              disabled={submitting}
              value={assignedTo}
              onChange={(e) => setAssignedTo(e.target.value)}
            />
          </div>
        </div>

        <div className="filter-field" style={{ marginBottom: 12 }}>
          <label htmlFor="inc-create-desc">Description (Optional)</label>
          <textarea
            id="inc-create-desc"
            className="filter-textarea"
            maxLength={4000}
            placeholder="Summarize scope, hypothesis, or initial context..."
            disabled={submitting}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>

        {errorMsg ? (
          <div className="inline-error" role="alert" style={{ marginBottom: 10 }}>
            {errorMsg}
          </div>
        ) : null}

        <div className="toolbar">
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? 'Creating…' : 'Create Incident'}
          </button>
          {onCancel ? (
            <button type="button" className="btn" disabled={submitting} onClick={onCancel}>
              Cancel
            </button>
          ) : null}
        </div>
        <p className="note-callout">
          New incidents always start in workflow status <code>new</code>. Existing alerts can be linked on the incident detail page.
        </p>
      </form>
    </section>
  );
}
