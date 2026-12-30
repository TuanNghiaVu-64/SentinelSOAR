import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { HealthResponse } from '../api/types';
import { ApiKeyProvider } from '../context/ApiKeyContext';
import { AppRoutes } from '../routes/AppRoutes';

const HEALTHY_FIXTURE: HealthResponse = {
  status: 'ok',
  service: 'wazuh-soar-api',
  version: '0.4.0a',
  timestamp: '2026-12-30T01:00:00+00:00',
  database: {
    status: 'ok',
    path_name: 'soar.db',
    alerts_count: 17,
    schema_version: 4,
    error: null,
  },
  indexer: {
    status: 'ok',
    configured: true,
    cluster_name: 'wazuh-cluster',
    version: '7.10.2',
    alert_index: 'wazuh-alerts-4.x-*',
    tls_verified: true,
    error: null,
  },
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function renderApp(initialPath = '/') {
  return render(
    <ApiKeyProvider>
      <MemoryRouter initialEntries={[initialPath]}>
        <AppRoutes />
      </MemoryRouter>
    </ApiKeyProvider>,
  );
}

describe('Phase 5A application shell, routing, and Overview health view', () => {
  it('renders main layout, navigation, and healthy dependency status', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse(HEALTHY_FIXTURE));

    renderApp('/');

    expect(screen.getByRole('heading', { name: /security operations console/i })).toBeInTheDocument();
    expect(screen.getByRole('navigation')).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText(/backend and dependencies healthy/i)).toBeInTheDocument();
    });
    expect(screen.getByText('wazuh-soar-api')).toBeInTheDocument();
    expect(screen.getByText('soar.db')).toBeInTheDocument();
    expect(screen.getByText('v4')).toBeInTheDocument();
    expect(screen.getByText('17')).toBeInTheDocument();
    expect(screen.getByText('wazuh-cluster')).toBeInTheDocument();
    expect(screen.getByText('Verified')).toBeInTheDocument();
  });

  it('does NOT present unhealthy or unconfigured Indexer as healthy even if top-level status is ok', async () => {
    const partialFixture: HealthResponse = {
      ...HEALTHY_FIXTURE,
      status: 'ok',
      indexer: {
        status: 'unconfigured',
        configured: false,
        cluster_name: null,
        version: null,
        alert_index: null,
        tls_verified: null,
        error: 'WAZUH_INDEXER_USERNAME is not set.',
      },
    };
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse(partialFixture));

    renderApp('/');

    await waitFor(() => {
      expect(screen.getByText(/dependency attention required/i)).toBeInTheDocument();
    });
    expect(screen.queryByText(/backend and dependencies healthy/i)).not.toBeInTheDocument();
    expect(screen.getByText('unconfigured')).toBeInTheDocument();
    expect(screen.getByText(/WAZUH_INDEXER_USERNAME is not set/i)).toBeInTheDocument();
  });

  it('renders clear unreachable error banner when backend cannot be reached', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch'));

    renderApp('/');

    await waitFor(() => {
      expect(screen.getByText(/backend api unavailable/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/unable to reach the soar backend api/i)).toBeInTheDocument();
  });

  it('navigates between SOC Console and Attack Lab sections cleanly', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse(HEALTHY_FIXTURE));
    const user = userEvent.setup();

    renderApp('/');
    await waitFor(() => expect(screen.getByText('wazuh-soar-api')).toBeInTheDocument());

    await user.click(screen.getByRole('link', { name: /^response$/i }));
    expect(screen.getByText(/api key required/i)).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: /lab overview/i }));
    expect(screen.getByText(/api key required/i)).toBeInTheDocument();
  });

  it('verifies API key in memory only, never stores it in browser storage, and handles 401', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(HEALTHY_FIXTURE))
      .mockResolvedValueOnce(jsonResponse({ detail: 'Invalid or missing X-API-Key header.' }, 401))
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, simulation_only: true }, 200));

    const storageSetItemSpy = vi.spyOn(Storage.prototype, 'setItem');
    if (window.sessionStorage) {
      window.sessionStorage.clear();
    }

    const user = userEvent.setup();
    renderApp('/');
    await waitFor(() => expect(screen.getByText('wazuh-soar-api')).toBeInTheDocument());

    const input = screen.getByLabelText(/local soar api key/i);
    await user.type(input, 'wrong-key');
    await user.click(screen.getByRole('button', { name: /verify key/i }));

    await waitFor(() => {
      expect(screen.getByText(/rejected \(http 401\)/i)).toBeInTheDocument();
    });

    await user.clear(input);
    await user.type(input, 'valid-test-key');
    await user.click(screen.getByRole('button', { name: /verify key/i }));

    await waitFor(() => {
      expect(screen.getByText(/client verified/i)).toBeInTheDocument();
    });

    // Confirm no persistence in browser storage
    expect(storageSetItemSpy).not.toHaveBeenCalled();
    if (window.sessionStorage) {
      expect(window.sessionStorage.length).toBe(0);
    }

    // Confirm key sent via X-API-Key header on verification call
    const [, verifyInit] = fetchMock.mock.calls[2];
    expect((verifyInit?.headers as Record<string, string>)['X-API-Key']).toBe('valid-test-key');
  });
});
