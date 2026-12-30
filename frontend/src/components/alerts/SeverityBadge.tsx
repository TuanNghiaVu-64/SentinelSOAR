import { ruleLevelTone } from '../../api/alerts';
import { StatusBadge } from '../StatusBadge';

interface SeverityBadgeProps {
  level: number | null;
}

/**
 * Displays the Wazuh technical detection rule level (0–16).
 * Kept visually and semantically distinct from analyst workflow status.
 */
export function SeverityBadge({ level }: SeverityBadgeProps) {
  if (level === null || level === undefined) {
    return <StatusBadge tone="neutral" label="Level —" />;
  }
  return <StatusBadge tone={ruleLevelTone(level)} label={`Level ${level}`} />;
}
