import { type FormEvent } from 'react';
import { useApiKey } from '../context/ApiKeyContext';
import { StatusBadge, type StatusTone } from './StatusBadge';

const STATE_BADGES: Record<string, { tone: StatusTone; label: string }> = {
  not_configured: { tone: 'neutral', label: 'Key Not Set' },
  unverified: { tone: 'warning', label: 'Unverified' },
  verifying: { tone: 'neutral', label: 'Verifying…' },
  verified: { tone: 'ok', label: 'Client Verified' },
  invalid_key: { tone: 'error', label: 'Rejected (401)' },
  backend_unconfigured: { tone: 'error', label: 'Backend Unconfigured (503)' },
  unreachable: { tone: 'error', label: 'Backend Unreachable' },
  error: { tone: 'error', label: 'Verification Error' },
};

export function ApiKeyPanel() {
  const {
    apiKey,
    hasApiKey,
    verificationState,
    verificationMessage,
    setApiKey,
    clearApiKey,
    verifyCurrentKey,
  } = useApiKey();

  const badge = STATE_BADGES[verificationState] ?? {
    tone: 'neutral' as StatusTone,
    label: verificationState,
  };

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void verifyCurrentKey();
  }

  return (
    <section className="card" aria-labelledby="api-auth-heading">
      <div className="card-header">
        <h2 id="api-auth-heading" className="card-title">
          API Client Authentication (<code className="mono">X-API-Key</code>)
        </h2>
        <StatusBadge tone={badge.tone} label={badge.label} />
      </div>

      <form onSubmit={handleSubmit}>
        <label htmlFor="soar-api-key-input" className="sr-only">
          Local SOAR API Key
        </label>
        <div className="auth-panel-row">
          <input
            id="soar-api-key-input"
            className="text-input"
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder="Enter local SOAR_API_KEY (held in memory only)"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={!hasApiKey || verificationState === 'verifying'}
          >
            {verificationState === 'verifying' ? 'Verifying…' : 'Verify Key'}
          </button>
          <button
            type="button"
            className="btn"
            onClick={clearApiKey}
            disabled={!hasApiKey}
          >
            Clear
          </button>
        </div>
      </form>

      {verificationMessage ? (
        <p
          className="helper-text"
          role="status"
          style={{
            color:
              verificationState === 'verified'
                ? 'var(--status-ok-fg)'
                : 'var(--status-err-fg)',
          }}
        >
          {verificationMessage}
        </p>
      ) : null}

      <p className="helper-text">
        Held strictly in application memory — never stored in <code>localStorage</code>,{' '}
        <code>sessionStorage</code>, logs, or error output. Note: <code>X-API-Key</code>{' '}
        authenticates the API client only, not an individual human analyst account.
      </p>
    </section>
  );
}
