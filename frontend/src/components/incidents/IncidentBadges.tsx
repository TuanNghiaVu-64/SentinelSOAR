import {
  incidentPriorityTone,
  incidentSeverityTone,
  incidentStatusTone,
} from '../../api/incidents';
import {
  INCIDENT_STATUS_OPTIONS,
  type IncidentPriority,
  type IncidentSeverity,
  type IncidentStatus,
} from '../../api/types';
import { StatusBadge } from '../StatusBadge';

export function IncidentSeverityBadge({ severity }: { severity: IncidentSeverity }) {
  return <StatusBadge tone={incidentSeverityTone(severity)} label={`Severity: ${severity}`} />;
}

export function IncidentPriorityBadge({ priority }: { priority: IncidentPriority }) {
  const tone = incidentPriorityTone(priority);
  const cls = tone === 'error' ? 'priority-pill error' : tone === 'warning' ? 'priority-pill warning' : 'priority-pill';
  return (
    <span className={cls} title="Operational urgency / triage order (distinct from technical severity)">
      Priority: {priority.toUpperCase()}
    </span>
  );
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return <StatusBadge tone={incidentStatusTone(status)} label={status} />;
}

export function IncidentLifecycleBar({ current }: { current: IncidentStatus }) {
  const currentIdx = INCIDENT_STATUS_OPTIONS.indexOf(current);
  return (
    <div aria-label="Incident workflow lifecycle">
      <div className="lifecycle-bar">
        {INCIDENT_STATUS_OPTIONS.map((step, idx) => {
          const stateCls = idx < currentIdx ? 'completed' : idx === currentIdx ? 'current' : '';
          return (
            <span
              key={step}
              className={`lifecycle-step ${stateCls}`.trim()}
              aria-current={idx === currentIdx ? 'step' : undefined}
            >
              {step}
            </span>
          );
        })}
      </div>
      <p className="note-callout" style={{ marginTop: -8, marginBottom: 14 }}>
        These are analyst incident workflow states — <strong>contained</strong> does not mean an endpoint has actually been isolated.
      </p>
    </div>
  );
}
