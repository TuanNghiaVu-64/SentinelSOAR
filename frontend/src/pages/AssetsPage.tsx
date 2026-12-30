import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { formatUtcTimestamp } from '../api/alerts';
import { createAsset, fetchAssetDetail, fetchAssets } from '../api/assets';
import { ApiError } from '../api/client';
import {
  ASSET_STATUS_OPTIONS,
  ASSET_TYPE_OPTIONS,
  type AssetDetail,
  type AssetSummary,
  type AssetType,
} from '../api/types';
import { assetStatusTone } from '../components/ProvenanceBadge';
import { StatusBadge } from '../components/StatusBadge';
import { useApiKey } from '../context/ApiKeyContext';

export function AssetsPage() {
  const { apiKey, hasApiKey } = useApiKey();
  const [searchParams] = useSearchParams();

  const [assets, setAssets] = useState<AssetSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [typeFilter, setTypeFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [runFilter, setRunFilter] = useState(searchParams.get('run_id') ?? '');
  const [searchText, setSearchText] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [selected, setSelected] = useState<AssetDetail | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [newType, setNewType] = useState<AssetType>('host');
  const [newKey, setNewKey] = useState('');
  const [newName, setNewName] = useState('');
  const [newCreator, setNewCreator] = useState('');
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!hasApiKey) return;
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchAssets(
          apiKey,
          {
            limit: 100,
            offset: 0,
            asset_type: typeFilter || undefined,
            status: statusFilter || undefined,
            run_id: runFilter.trim() || undefined,
            search: searchText.trim() || undefined,
          },
          signal,
        );
        setAssets(res.items);
        setTotal(res.total);
      } catch (err) {
        if (signal?.aborted) return;
        setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load simulated assets.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, hasApiKey, typeFilter, statusFilter, runFilter, searchText],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  async function handleInspect(assetId: string) {
    try {
      const det = await fetchAssetDetail(apiKey, assetId);
      setSelected(det);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load asset detail.');
    }
  }

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCreateErr(null);
    if (!newKey.trim() || !newName.trim()) {
      setCreateErr('Asset Key and Display Name are required.');
      return;
    }
    setCreating(true);
    try {
      const created = await createAsset(apiKey, {
        asset_type: newType,
        asset_key: newKey.trim(),
        display_name: newName.trim(),
        created_by: newCreator.trim() || 'analyst',
      });
      setNewKey('');
      setNewName('');
      setShowCreate(false);
      setSelected(created);
      await load();
    } catch (err) {
      setCreateErr(err instanceof ApiError ? err.message : 'Unable to create simulated asset.');
    } finally {
      setCreating(false);
    }
  }

  if (!hasApiKey) {
    return (
      <section className="placeholder-box">
        <h2>API Key Required</h2>
        <p>Configure your local <code>X-API-Key</code> on the Overview page to view simulated assets.</p>
        <Link to="/" className="btn btn-primary">Configure API Key on Overview</Link>
      </section>
    );
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Simulated Asset Inventory</h2>
          <p className="page-subtitle">
            Simulated hosts, users, processes, files, and IPs tracked in SQLite ({total}).
          </p>
        </div>
        <div className="toolbar">
          <button type="button" className="btn btn-primary" onClick={() => setShowCreate((v) => !v)}>
            {showCreate ? 'Close Fixture Form' : 'Create Manual Fixture'}
          </button>
          <button type="button" className="btn" onClick={() => void load()} disabled={loading}>Refresh</button>
        </div>
      </div>

      <div className="banner neutral">
        <div className="banner-text">
          <strong>Simulated Asset State Only (<code>is_simulated = 1</code>).</strong> Isolating, disabling, terminating, quarantining, or blocking an asset updates this database ledger only — no real endpoint or OS object is modified.
        </div>
      </div>

      {showCreate ? (
        <section className="card" style={{ marginBottom: 16 }}>
          <div className="card-header"><h3 className="card-title">Create Manual Simulated Asset Fixture</h3></div>
          <form onSubmit={handleCreate} noValidate>
            <div className="incident-form-grid">
              <div className="filter-field">
                <label htmlFor="asset-type">Asset Type</label>
                <select id="asset-type" className="filter-select" value={newType} onChange={(e) => setNewType(e.target.value as AssetType)}>
                  {ASSET_TYPE_OPTIONS.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
              </div>
              <div className="filter-field">
                <label htmlFor="asset-key">Asset Key *</label>
                <input id="asset-key" className="filter-input mono" value={newKey} onChange={(e) => setNewKey(e.target.value)} placeholder="e.g. fixture-win-01.lab.local" />
              </div>
              <div className="filter-field">
                <label htmlFor="asset-name">Display Name *</label>
                <input id="asset-name" className="filter-input" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="Human-readable label" />
              </div>
              <div className="filter-field">
                <label htmlFor="asset-creator">Created By (Claimed)</label>
                <input id="asset-creator" className="filter-input" value={newCreator} onChange={(e) => setNewCreator(e.target.value)} placeholder="analyst" />
              </div>
            </div>
            {createErr ? <div className="inline-error" role="alert" style={{ marginBottom: 8 }}>{createErr}</div> : null}
            <button type="submit" className="btn btn-primary" disabled={creating}>
              {creating ? 'Creating…' : 'Create Simulated Asset'}
            </button>
          </form>
        </section>
      ) : null}

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="toolbar">
          <select className="filter-select" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} aria-label="Filter by asset type">
            <option value="">All types</option>
            {ASSET_TYPE_OPTIONS.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <select className="filter-select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Filter by asset status">
            <option value="">All statuses</option>
            {ASSET_STATUS_OPTIONS.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <input className="filter-input mono" placeholder="Filter by Run ID" value={runFilter} onChange={(e) => setRunFilter(e.target.value)} aria-label="Filter by run ID" />
          <input className="filter-input" placeholder="Search name or key…" value={searchText} onChange={(e) => setSearchText(e.target.value)} aria-label="Search assets" />
        </div>
      </div>

      {errorMsg ? <div className="banner error" role="alert"><div className="banner-text">{errorMsg}</div></div> : null}

      <div className="table-card" style={{ marginBottom: 16 }}>
        {loading && assets.length === 0 ? (
          <div className="empty-state">Loading simulated assets…</div>
        ) : assets.length === 0 ? (
          <div className="empty-state">No simulated assets match the current filters. Run a synthetic simulation or create a manual fixture.</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Asset ID</th>
                  <th>Type</th>
                  <th>Display Name</th>
                  <th>Status</th>
                  <th>Source Run</th>
                  <th>Updated</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {assets.map((a) => (
                  <tr key={a.asset_id}>
                    <td className="mono nowrap">{a.asset_id}</td>
                    <td><span className="nav-tag">{a.asset_type}</span></td>
                    <td className="mono">{a.display_name}</td>
                    <td><StatusBadge tone={assetStatusTone(a.status)} label={a.status} /></td>
                    <td className="mono nowrap">
                      {a.run_id ? (
                        <Link className="table-link" to={`/lab/runs/${encodeURIComponent(a.run_id)}`}>{a.run_id}</Link>
                      ) : (
                        <span className="muted-cell">manual</span>
                      )}
                    </td>
                    <td className="nowrap">{formatUtcTimestamp(a.updated_at)}</td>
                    <td>
                      <button type="button" className="btn" onClick={() => void handleInspect(a.asset_id)}>
                        Event Ledger
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selected ? (
        <section className="card" aria-label="Asset event ledger">
          <div className="card-header">
            <h3 className="card-title">
              Asset Event Ledger — <span className="mono">{selected.display_name}</span>
            </h3>
            <button type="button" className="btn" onClick={() => setSelected(null)}>Close</button>
          </div>
          <p className="helper-text" style={{ marginBottom: 10 }}>
            Append-only SQLite ledger (protected by UPDATE/DELETE triggers). Current status:{' '}
            <StatusBadge tone={assetStatusTone(selected.status)} label={selected.status} />
          </p>
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Occurred At</th>
                  <th>Action</th>
                  <th>Transition</th>
                  <th>Actor (Claimed / Auth)</th>
                  <th>Response ID</th>
                </tr>
              </thead>
              <tbody>
                {selected.events.map((ev) => (
                  <tr key={ev.event_id}>
                    <td className="nowrap mono">{formatUtcTimestamp(ev.occurred_at)}</td>
                    <td className="mono">{ev.action_type}</td>
                    <td className="mono">{ev.previous_status ?? '—'} &rarr; {ev.new_status}</td>
                    <td className="mono">{ev.actor} / {ev.auth_principal}</td>
                    <td className="mono">{ev.response_id ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </div>
  );
}
