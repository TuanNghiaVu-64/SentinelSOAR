import { Link } from 'react-router-dom';
import type { SourceMode } from '../api/types';
import { StatusBadge, type StatusTone } from './StatusBadge';

interface ProvenanceBadgeProps {
  sourceMode?: SourceMode | string | null;
  runId?: string | null;
  linkToRun?: boolean;
}

export function ProvenanceBadge({ sourceMode, runId, linkToRun = false }: ProvenanceBadgeProps) {
  let tone: StatusTone = 'neutral';
  let label = 'Unattributed';

  if (sourceMode === 'synthetic_simulation') {
    tone = 'warning';
    label = 'Synthetic';
  } else if (sourceMode === 'historical_replay') {
    tone = 'neutral';
    label = runId ? 'Historical Replay' : 'Legacy Replay';
  }

  return (
    <span className="provenance-wrap">
      <StatusBadge tone={tone} label={label} />
      {linkToRun && runId ? (
        <Link to={`/lab/runs/${encodeURIComponent(runId)}`} className="table-link mono" style={{ fontSize: 11 }}>
          {runId}
        </Link>
      ) : null}
    </span>
  );
}

export function runStatusTone(status: string): StatusTone {
  switch (status) {
    case 'completed':
      return 'ok';
    case 'running':
    case 'queued':
    case 'paused':
    case 'partial_failure':
      return 'warning';
    case 'failed':
      return 'error';
    default:
      return 'neutral';
  }
}

export function assetStatusTone(status: string): StatusTone {
  switch (status) {
    case 'active':
      return 'neutral';
    case 'isolated':
    case 'disabled':
    case 'terminated':
    case 'quarantined':
    case 'blocked':
      return 'warning';
    case 'forensics_collected':
      return 'ok';
    default:
      return 'neutral';
  }
}

export function responseStatusTone(status: string): StatusTone {
  switch (status) {
    case 'completed':
      return 'ok';
    case 'pending_approval':
    case 'approved':
    case 'executing':
      return 'warning';
    case 'failed':
    case 'rejected':
      return 'error';
    default:
      return 'neutral';
  }
}
