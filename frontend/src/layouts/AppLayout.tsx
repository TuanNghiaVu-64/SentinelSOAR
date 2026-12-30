import { useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { getApiBaseUrl } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import { useApiKey } from '../context/ApiKeyContext';

interface NavItem {
  to: string;
  label: string;
  phase?: string;
}

const SOC_NAV_ITEMS: NavItem[] = [
  { to: '/', label: 'Overview' },
  { to: '/alerts', label: 'Alerts' },
  { to: '/incidents', label: 'Incidents' },
  { to: '/investigations', label: 'Investigations' },
  { to: '/response', label: 'Response' },
  { to: '/assets', label: 'Simulated Assets' },
];

const LAB_NAV_ITEMS: NavItem[] = [
  { to: '/lab', label: 'Lab Overview' },
  { to: '/lab/replay', label: 'Historical Replay' },
  { to: '/lab/simulate', label: 'Synthetic Simulation' },
  { to: '/lab/runs', label: 'Runs & Provenance' },
];

export function AppLayout() {
  const [navOpen, setNavOpen] = useState(false);
  const { verificationState } = useApiKey();
  const baseUrl = getApiBaseUrl();

  const authBadgeTone =
    verificationState === 'verified'
      ? 'ok'
      : verificationState === 'invalid_key' ||
          verificationState === 'backend_unconfigured' ||
          verificationState === 'unreachable'
        ? 'error'
        : 'neutral';

  const authBadgeLabel =
    verificationState === 'verified'
      ? 'API Key Verified'
      : verificationState === 'unverified'
        ? 'API Key Unverified'
        : verificationState === 'invalid_key'
          ? 'API Key Invalid'
          : 'No API Key';

  return (
    <div className="app-shell">
      <aside className={`sidebar${navOpen ? ' open' : ''}`} aria-label="Primary navigation">
        <div className="sidebar-brand">
          <div className="brand-title">Wazuh SOAR</div>
          <div className="brand-subtitle">Attack Lab &amp; SOC Console</div>
        </div>

        <nav>
          <div className="nav-section-label">SOC Console</div>
          <ul className="nav-list">
            {SOC_NAV_ITEMS.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.to === '/'}
                  className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}
                  onClick={() => setNavOpen(false)}
                >
                  <span>{item.label}</span>
                  {item.phase ? <span className="nav-tag">{item.phase}</span> : null}
                </NavLink>
              </li>
            ))}
          </ul>

          <div className="nav-section-label">Attack Lab</div>
          <ul className="nav-list">
            {LAB_NAV_ITEMS.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.to === '/lab'}
                  className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}
                  onClick={() => setNavOpen(false)}
                >
                  <span>{item.label}</span>
                  {item.phase ? <span className="nav-tag">{item.phase}</span> : null}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>

        <div className="sidebar-footer">
          Frontend communicates exclusively via the FastAPI REST API. No direct database access.
        </div>
      </aside>

      <div className="app-main">
        <header className="top-header">
          <div className="header-left">
            <button
              type="button"
              className="menu-toggle"
              aria-expanded={navOpen}
              aria-label="Toggle navigation"
              onClick={() => setNavOpen((prev) => !prev)}
            >
              Menu
            </button>
            <h1 className="header-title">Security Operations Console</h1>
            <span className="header-meta mono" title="Configured backend API base URL">
              {baseUrl}
            </span>
          </div>
          <StatusBadge tone={authBadgeTone} label={authBadgeLabel} />
        </header>

        <main className="content-area">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
