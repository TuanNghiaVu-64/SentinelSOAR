import { useMemo, useState } from 'react';

interface RawEvidencePanelProps {
  rawAlert: Record<string, unknown>;
}

/**
 * Displays the exact untouched raw Wazuh alert JSON separately from normalized
 * display fields. Never rewrites, drops, or filters keys.
 */
export function RawEvidencePanel({ rawAlert }: RawEvidencePanelProps) {
  const [expanded, setExpanded] = useState(false);
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'error'>('idle');

  const formattedJson = useMemo(() => JSON.stringify(rawAlert, null, 2), [rawAlert]);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(formattedJson);
      setCopyState('copied');
      window.setTimeout(() => setCopyState('idle'), 2000);
    } catch {
      setCopyState('error');
    }
  }

  return (
    <section className="card" aria-labelledby="raw-evidence-heading">
      <div className="card-header">
        <div>
          <h2 id="raw-evidence-heading" className="card-title">
            Raw Wazuh Evidence (Original JSON)
          </h2>
          <p className="note-callout">
            Unmodified source document stored from Wazuh Indexer. Analyst status changes never alter this evidence.
          </p>
        </div>
        <div className="toolbar">
          <button
            type="button"
            className="btn"
            onClick={() => void handleCopy()}
          >
            {copyState === 'copied'
              ? 'Copied'
              : copyState === 'error'
                ? 'Copy Failed'
                : 'Copy JSON'}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            aria-expanded={expanded}
            onClick={() => setExpanded((prev) => !prev)}
          >
            {expanded ? 'Collapse Evidence' : 'Expand Evidence'}
          </button>
        </div>
      </div>

      {expanded ? (
        <pre className="evidence-pre" data-testid="raw-evidence-json">
          {formattedJson}
        </pre>
      ) : (
        <p className="helper-text">
          Evidence JSON is collapsed by default ({formattedJson.length.toLocaleString()} characters). Expand to inspect the complete unmodified document.
        </p>
      )}
    </section>
  );
}
