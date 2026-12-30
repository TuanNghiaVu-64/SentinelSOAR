import { type FormEvent, useEffect, useState } from 'react';
import { updateAlertStatus } from '../../api/alerts';
import { ApiError } from '../../api/client';
import {
  ALERT_STATUS_OPTIONS,
  type AlertDetail,
  type AlertStatus,
} from '../../api/types';

interface AlertStatusFormProps {
  alert: AlertDetail;
  apiKey: string;
  onUpdated: (updated: AlertDetail) => void;
}

export function AlertStatusForm({
  alert,
  apiKey,
  onUpdated,
}: AlertStatusFormProps) {
  const [nextStatus, setNextStatus] = useState<AlertStatus>(alert.status);
  const [analyst, setAnalyst] = useState('');
  const [reason, setReason] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    setNextStatus(alert.status);
  }, [alert.alert_identity, alert.status]);

  function handlePrepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);

    if (!analyst.trim()) {
      setErrorMsg('Enter an analyst name (simulated attribution) before updating status.');
      return;
    }
    if (nextStatus === alert.status) {
      setErrorMsg(`Alert is already in status "${alert.status}". Select a different status.`);
      return;
    }
    setConfirming(true);
  }

  async function handleConfirmSubmit() {
    if (submitting) return;
    setSubmitting(true);
    setErrorMsg(null);
    setSuccessMsg(null);

    try {
      const updated = await updateAlertStatus(apiKey, alert.alert_identity, {
        status: nextStatus,
        analyst: analyst.trim(),
        reason: reason.trim() || null,
      });
      setConfirming(false);
      setReason('');
      setSuccessMsg(`Alert status updated to "${updated.status}" and recorded in status history.`);
      onUpdated(updated);
    } catch (err) {
      setConfirming(false);
      if (err instanceof ApiError) {
        if (err.status === 409) {
          setErrorMsg(err.detail ?? 'Status update conflicted with current backend state (HTTP 409).');
        } else if (err.status === 422) {
          setErrorMsg(err.detail ?? 'Invalid status update payload (HTTP 422).');
        } else {
          setErrorMsg(err.message);
        }
      } else {
        setErrorMsg('Unexpected error while updating alert status.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={handlePrepare}>
      <div className="status-form-grid">
        <div className="filter-field">
          <label htmlFor="status-select">New Status</label>
          <select
            id="status-select"
            className="filter-select"
            value={nextStatus}
            disabled={submitting || confirming}
            onChange={(e) => {
              setNextStatus(e.target.value as AlertStatus);
              setErrorMsg(null);
              setSuccessMsg(null);
            }}
          >
            {ALERT_STATUS_OPTIONS.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>
        </div>

        <div className="filter-field">
          <label htmlFor="status-analyst">Analyst (Claimed Attribution)</label>
          <input
            id="status-analyst"
            className="filter-input"
            type="text"
            placeholder="e.g. analyst1"
            maxLength={100}
            disabled={submitting || confirming}
            value={analyst}
            onChange={(e) => {
              setAnalyst(e.target.value);
              setErrorMsg(null);
            }}
          />
        </div>
      </div>

      <div className="filter-field" style={{ marginBottom: 12 }}>
        <label htmlFor="status-reason">Reason (Optional — recommended for audit trail)</label>
        <textarea
          id="status-reason"
          className="filter-textarea"
          maxLength={500}
          placeholder="Explain why this alert status is changing..."
          disabled={submitting || confirming}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
      </div>

      {!confirming ? (
        <button type="submit" className="btn btn-primary" disabled={submitting}>
          Review Status Change
        </button>
      ) : (
        <div className="confirm-box" role="region" aria-label="Confirm status change">
          <div>
            Confirm changing status from <strong>{alert.status}</strong> to{' '}
            <strong>{nextStatus}</strong> as <strong>{analyst.trim()}</strong>? Raw Wazuh evidence
            will remain untouched.
          </div>
          <div className="confirm-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={submitting}
              onClick={() => void handleConfirmSubmit()}
            >
              {submitting ? 'Updating…' : 'Confirm Update'}
            </button>
            <button
              type="button"
              className="btn"
              disabled={submitting}
              onClick={() => setConfirming(false)}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {errorMsg ? (
        <div className="inline-error" role="alert">
          {errorMsg}
        </div>
      ) : null}
      {successMsg ? (
        <div className="inline-success" role="status">
          {successMsg}
        </div>
      ) : null}

      <p className="note-callout">
        <code>X-API-Key</code> authenticates the API client only; the analyst field above is simulated attribution recorded in backend status history.
      </p>
    </form>
  );
}
