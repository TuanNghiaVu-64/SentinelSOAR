import { type FormEvent, useEffect, useState } from 'react';
import { ALERT_STATUS_OPTIONS, type AlertFilters, type AlertStatus, type SourceMode } from '../../api/types';

interface AlertFiltersBarProps {
  appliedFilters: AlertFilters;
  disabled?: boolean;
  onApply: (next: AlertFilters) => void;
  onClear: () => void;
}

const FILTER_LABELS: Record<keyof AlertFilters, string> = {
  min_level: 'Min Level',
  max_level: 'Max Level',
  rule_id: 'Rule ID',
  rule_group: 'Rule Group',
  agent_name: 'Collecting Agent',
  source_computer: 'Source Host',
  status: 'Status',
  mitre_id: 'MITRE ID',
  event_from: 'Original Event From',
  event_to: 'Original Event To',
  indexed_from: 'Indexed From',
  indexed_to: 'Indexed To',
  run_id: 'Run ID',
  source_mode: 'Source Mode',
};

export function AlertFiltersBar({
  appliedFilters,
  disabled = false,
  onApply,
  onClear,
}: AlertFiltersBarProps) {
  const [draft, setDraft] = useState<AlertFilters>(appliedFilters);
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    setDraft(appliedFilters);
  }, [appliedFilters]);

  function updateField<K extends keyof AlertFilters>(key: K, value: AlertFilters[K]) {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setValidationError(null);
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const minRaw = draft.min_level?.trim();
    const maxRaw = draft.max_level?.trim();
    if (minRaw && maxRaw && Number(minRaw) > Number(maxRaw)) {
      setValidationError('Min Level cannot be greater than Max Level.');
      return;
    }
    setValidationError(null);
    onApply(draft);
  }

  function handleReset() {
    setDraft({});
    setValidationError(null);
    onClear();
  }

  const activeEntries = (Object.keys(appliedFilters) as (keyof AlertFilters)[]).filter((key) => {
    const val = appliedFilters[key];
    return typeof val === 'string' && val.trim().length > 0;
  });

  return (
    <section className="filters-card" aria-label="Server-side alert filters">
      <form onSubmit={handleSubmit}>
        <div className="filters-grid">
          <div className="filter-field">
            <label htmlFor="filter-min-level">Min Level (0–16)</label>
            <input
              id="filter-min-level"
              className="filter-input"
              type="number"
              min={0}
              max={16}
              placeholder="e.g. 7"
              value={draft.min_level ?? ''}
              onChange={(e) => updateField('min_level', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-max-level">Max Level (0–16)</label>
            <input
              id="filter-max-level"
              className="filter-input"
              type="number"
              min={0}
              max={16}
              placeholder="e.g. 15"
              value={draft.max_level ?? ''}
              onChange={(e) => updateField('max_level', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-rule-id">Rule ID</label>
            <input
              id="filter-rule-id"
              className="filter-input"
              type="text"
              placeholder="e.g. 100117"
              value={draft.rule_id ?? ''}
              onChange={(e) => updateField('rule_id', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-rule-group">Rule Group</label>
            <input
              id="filter-rule-group"
              className="filter-input"
              type="text"
              placeholder="e.g. sysmon_replay"
              value={draft.rule_group ?? ''}
              onChange={(e) => updateField('rule_group', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-source-computer">Source Host</label>
            <input
              id="filter-source-computer"
              className="filter-input"
              type="text"
              placeholder="Original Sysmon host"
              value={draft.source_computer ?? ''}
              onChange={(e) => updateField('source_computer', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-agent-name">Collecting Agent</label>
            <input
              id="filter-agent-name"
              className="filter-input"
              type="text"
              placeholder="e.g. GooningMachine"
              value={draft.agent_name ?? ''}
              onChange={(e) => updateField('agent_name', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-status">Alert Status</label>
            <select
              id="filter-status"
              className="filter-select"
              value={draft.status ?? ''}
              onChange={(e) => updateField('status', e.target.value as AlertStatus | '')}
            >
              <option value="">All statuses</option>
              {ALERT_STATUS_OPTIONS.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>
          </div>

          <div className="filter-field">
            <label htmlFor="filter-mitre-id">MITRE Technique</label>
            <input
              id="filter-mitre-id"
              className="filter-input"
              type="text"
              placeholder="e.g. T1003.001"
              value={draft.mitre_id ?? ''}
              onChange={(e) => updateField('mitre_id', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-event-from">Original Event From</label>
            <input
              id="filter-event-from"
              className="filter-input"
              type="datetime-local"
              value={draft.event_from ?? ''}
              onChange={(e) => updateField('event_from', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-event-to">Original Event To</label>
            <input
              id="filter-event-to"
              className="filter-input"
              type="datetime-local"
              value={draft.event_to ?? ''}
              onChange={(e) => updateField('event_to', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-indexed-from">Wazuh Indexed From</label>
            <input
              id="filter-indexed-from"
              className="filter-input"
              type="datetime-local"
              value={draft.indexed_from ?? ''}
              onChange={(e) => updateField('indexed_from', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-indexed-to">Wazuh Indexed To</label>
            <input
              id="filter-indexed-to"
              className="filter-input"
              type="datetime-local"
              value={draft.indexed_to ?? ''}
              onChange={(e) => updateField('indexed_to', e.target.value)}
            />
          </div>

          <div className="filter-field">
            <label htmlFor="filter-source-mode">Source Mode</label>
            <select
              id="filter-source-mode"
              className="filter-select"
              value={draft.source_mode ?? ''}
              onChange={(e) => updateField('source_mode', e.target.value as SourceMode | '')}
            >
              <option value="">All modes</option>
              <option value="historical_replay">historical_replay</option>
              <option value="synthetic_simulation">synthetic_simulation</option>
            </select>
          </div>

          <div className="filter-field">
            <label htmlFor="filter-run-id">Run ID</label>
            <input
              id="filter-run-id"
              className="filter-input mono"
              type="text"
              placeholder="RUN-YYYYMMDD-..."
              value={draft.run_id ?? ''}
              onChange={(e) => updateField('run_id', e.target.value)}
            />
          </div>
        </div>

        {validationError ? <div className="inline-error">{validationError}</div> : null}

        <div className="filters-actions">
          <span className="helper-text" style={{ margin: 0 }}>
            All filters run server-side on <code>GET /api/v1/alerts</code> and reset pagination to page 1.
          </span>
          <div className="toolbar">
            <button type="button" className="btn" onClick={handleReset} disabled={disabled}>
              Clear Filters
            </button>
            <button type="submit" className="btn btn-primary" disabled={disabled}>
              Apply Filters
            </button>
          </div>
        </div>

        {activeEntries.length > 0 ? (
          <div className="active-filters-row" aria-label="Active filters">
            {activeEntries.map((key) => (
              <span key={key} className="filter-chip">
                <strong>{FILTER_LABELS[key]}:</strong> {appliedFilters[key]}
              </span>
            ))}
          </div>
        ) : null}
      </form>
    </section>
  );
}
