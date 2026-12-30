import { Link } from 'react-router-dom';
import { alertStatusTone, formatUtcTimestamp } from '../../api/alerts';
import type { AlertSummary } from '../../api/types';
import { StatusBadge } from '../StatusBadge';
import { SeverityBadge } from './SeverityBadge';
import { ProvenanceBadge } from '../ProvenanceBadge';

interface AlertTableProps {
  items: AlertSummary[];
}

export function AlertTable({ items }: AlertTableProps) {
  return (
    <div className="table-scroll">
      <table className="data-table">
        <thead>
          <tr>
            <th>Rule Level</th>
            <th>Rule ID</th>
            <th>Rule Description</th>
            <th>Source Host</th>
            <th>Collecting Agent</th>
            <th>Event ID</th>
            <th>Original Event Time</th>
            <th>Wazuh Indexed Time</th>
            <th>Status</th>
            <th>Provenance</th>
            <th>MITRE</th>
          </tr>
        </thead>
        <tbody>
          {items.map((alert) => {
            const detailPath = `/alerts/${encodeURIComponent(alert.alert_identity)}`;
            return (
              <tr key={alert.alert_identity}>
                <td className="nowrap">
                  <SeverityBadge level={alert.rule_level} />
                </td>
                <td className="nowrap mono">
                  <Link className="table-link" to={detailPath}>
                    {alert.rule_id ?? '—'}
                  </Link>
                </td>
                <td className="table-desc-cell">
                  <Link className="table-link" to={detailPath}>
                    {alert.rule_description ?? '—'}
                  </Link>
                </td>
                <td className="mono">{alert.source_computer ?? '—'}</td>
                <td className="mono">{alert.agent_name ?? '—'}</td>
                <td className="nowrap mono">{alert.event_id ?? '—'}</td>
                <td className="nowrap" title={alert.event_timestamp ?? undefined}>
                  {formatUtcTimestamp(alert.event_timestamp)}
                </td>
                <td className="nowrap" title={alert.indexed_timestamp ?? undefined}>
                  {formatUtcTimestamp(alert.indexed_timestamp)}
                </td>
                <td className="nowrap">
                  <StatusBadge tone={alertStatusTone(alert.status)} label={alert.status} />
                </td>
                <td className="nowrap">
                  <ProvenanceBadge
                    sourceMode={alert.source_mode}
                    runId={alert.run_id}
                    linkToRun={Boolean(alert.run_id)}
                  />
                </td>
                <td>
                  {alert.mitre_ids.length > 0 ? (
                    <div className="mitre-tags">
                      {alert.mitre_ids.map((id) => (
                        <span key={id} className="mitre-tag">
                          {id}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <span className="muted-cell">—</span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
