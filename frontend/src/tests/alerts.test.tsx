import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { buildAlertsQueryString } from '../api/alerts';
import type { AlertDetail, AlertListResponse, AlertSummary } from '../api/types';
import { ApiKeyProvider, useApiKey } from '../context/ApiKeyContext';
import { AppRoutes } from '../routes/AppRoutes';

const SAMPLE_ALERT_1: AlertSummary = {
  alert_identity: 'wazuh-alerts-4.x-2026.12.29::doc1',
  index_name: 'wazuh-alerts-4.x-2026.12.29',
  doc_id: 'doc1',
  rule_id: '100117',
  rule_description: 'Suspicious LSASS memory dump call trace (dbgcore.DLL)',
  rule_level: 12,
  rule_groups: ['sysmon_replay', 'credential_access'],
  mitre_ids: ['T1003.001'],
  mitre_tactics: ['Credential Access'],
  mitre_techniques: ['OS Credential Dumping: LSASS Memory'],
  agent_id: '001',
  agent_name: 'GooningMachine',
  agent_ip: '127.0.0.1',
  event_timestamp: '2021-02-03T21:34:57.927792400Z',
  ingestion_timestamp: '2026-12-29T18:54:31.944+0000',
  indexed_timestamp: '2026-12-29T18:54:31.944Z',
  source_computer: 'win-dc-262.attackrange.local',
  event_id: '10',
  event_record_id: '205113',
  channel: 'Microsoft-Windows-Sysmon/Operational',
  provider_name: 'Microsoft-Windows-Sysmon',
  source_image: 'C:\\Windows\\System32\\Taskmgr.exe',
  target_image: 'C:\\Windows\\System32\\lsass.exe',
  granted_access: '0x1FFFFF',
  decoder_name: 'json',
  first_seen_at: '2026-12-29T19:00:00+00:00',
  last_seen_at: '2026-12-29T19:05:00+00:00',
  status: 'new',
};

const SAMPLE_DETAIL: AlertDetail = {
  ...SAMPLE_ALERT_1,
  raw_alert: {
    id: 'raw-1',
    rule: { id: '100117', level: 12 },
    data: {
      win: {
        system: {
          computer: 'win-dc-262.attackrange.local',
          systemTime: '2021-02-03T21:34:57.927792400Z',
          security: { userID: 'S-1-5-18' },
        },
        eventdata: {
          sourceImage: 'C:\\Windows\\System32\\Taskmgr.exe',
          targetImage: 'C:\\Windows\\System32\\lsass.exe',
          callTrace: 'dbgcore.DLL+1234',
        },
      },
    },
  },
  status_history: [],
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function SeedApiKey({ value }: { value: string }) {
  const { setApiKey } = useApiKey();
  useEffect(() => {
    setApiKey(value);
  }, [setApiKey, value]);
  return null;
}

function renderWithAuth(initialPath: string, apiKey = 'test-key-5b') {
  return render(
    <ApiKeyProvider>
      <SeedApiKey value={apiKey} />
      <MemoryRouter initialEntries={[initialPath]}>
        <AppRoutes />
      </MemoryRouter>
    </ApiKeyProvider>,
  );
}

describe('Phase 5B — Alert Dashboard, Filters & Pagination', () => {
  it('builds clean server-side query strings omitting empty params', () => {
    const qs = buildAlertsQueryString(
      {
        min_level: '7',
        max_level: '   ',
        rule_id: '100117',
        rule_group: 'sysmon_replay',
        agent_name: 'GooningMachine',
        source_computer: 'win-dc-262.attackrange.local',
        status: 'new',
        mitre_id: 'T1003.001',
        event_from: '2021-02-03T00:00:00Z',
        indexed_to: '2026-12-30T00:00:00Z',
      },
      25,
      50,
    );
    const params = new URLSearchParams(qs);
    expect(params.get('limit')).toBe('25');
    expect(params.get('offset')).toBe('50');
    expect(params.get('min_level')).toBe('7');
    expect(params.has('max_level')).toBe(false);
    expect(params.get('rule_id')).toBe('100117');
    expect(params.get('rule_group')).toBe('sysmon_replay');
    expect(params.get('agent_name')).toBe('GooningMachine');
    expect(params.get('source_computer')).toBe('win-dc-262.attackrange.local');
    expect(params.get('status')).toBe('new');
    expect(params.get('mitre_id')).toBe('T1003.001');
    expect(params.get('event_from')).toBe('2021-02-03T00:00:00Z');
    expect(params.get('indexed_to')).toBe('2026-12-30T00:00:00Z');
  });

  it('shows loading state and then renders alerts with distinct host/agent and timestamps', async () => {
    let resolveFetch!: (value: Response) => void;
    const pending = new Promise<Response>((resolve) => {
      resolveFetch = resolve;
    });
    vi.spyOn(globalThis, 'fetch').mockReturnValueOnce(pending);

    renderWithAuth('/alerts');
    expect(await screen.findByText(/loading alerts from backend/i)).toBeInTheDocument();

    const page: AlertListResponse = {
      items: [SAMPLE_ALERT_1],
      total: 1,
      limit: 25,
      offset: 0,
    };
    resolveFetch(jsonResponse(page));

    await waitFor(() => {
      expect(screen.getByText('100117')).toBeInTheDocument();
    });
    expect(screen.getByText('win-dc-262.attackrange.local')).toBeInTheDocument();
    expect(screen.getByText('GooningMachine')).toBeInTheDocument();
    expect(screen.getByText(/2021-02-03 21:34:57 UTC/)).toBeInTheDocument();
    expect(screen.getByText(/2026-12-29 18:54:31 UTC/)).toBeInTheDocument();
    expect(screen.getByText('T1003.001')).toBeInTheDocument();
    expect(screen.getByText('Level 12')).toBeInTheDocument();
  });

  it('renders empty state when backend returns zero alerts', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }),
    );
    renderWithAuth('/alerts');
    await waitFor(() => {
      expect(screen.getByText(/no alerts matched the current server-side filters/i)).toBeInTheDocument();
    });
  });

  it('displays API error banner cleanly when fetch fails', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({ detail: 'Invalid or missing X-API-Key header.' }, 401),
    );
    renderWithAuth('/alerts');
    await waitFor(() => {
      expect(screen.getByText(/unable to load alerts/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/http 401/i)).toBeInTheDocument();
  });

  it('performs server-side pagination and resets offset when applying filters', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonResponse({ items: [SAMPLE_ALERT_1], total: 40, limit: 25, offset: 0 }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ items: [SAMPLE_ALERT_1], total: 40, limit: 25, offset: 25 }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ items: [SAMPLE_ALERT_1], total: 1, limit: 25, offset: 0 }),
      );

    const user = userEvent.setup();
    renderWithAuth('/alerts');
    await waitFor(() => expect(screen.getByText('100117')).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(2));
    expect(String(fetchSpy.mock.calls[1][0])).toContain('offset=25');

    await user.type(screen.getByLabelText(/rule id/i), '100117');
    await user.click(screen.getByRole('button', { name: /apply filters/i }));
    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(3));
    const filteredUrl = String(fetchSpy.mock.calls[2][0]);
    expect(filteredUrl).toContain('offset=0');
    expect(filteredUrl).toContain('rule_id=100117');
  });
});

describe('Phase 5B — Alert Detail, Raw Evidence & Status Management', () => {
  it('displays separate timestamps, host vs agent, ignores S-1-5-18, and copies raw JSON', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse(SAMPLE_DETAIL));
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

    renderWithAuth(`/alerts/${encodeURIComponent(SAMPLE_DETAIL.alert_identity)}`);

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /rule 100117/i })).toBeInTheDocument();
    });

    // Separate timestamps (Original Event vs Wazuh Indexed vs Ingestion)
    const tsSection = screen.getByRole('region', { name: /timestamps/i });
    expect(within(tsSection).getByText('2021-02-03 21:34:57 UTC')).toBeInTheDocument();
    expect(within(tsSection).getAllByText('2026-12-29 18:54:31 UTC').length).toBeGreaterThanOrEqual(1);
    // Separate host vs agent
    const eventSection = screen.getByRole('region', { name: /event context/i });
    expect(within(eventSection).getByText('win-dc-262.attackrange.local')).toBeInTheDocument();
    expect(within(eventSection).getByText(/GooningMachine \(ID 001\)/)).toBeInTheDocument();
    // Sysmon S-1-5-18 must NOT populate User Account (must display placeholder "—")
    const userDt = within(eventSection).getByText('User Account');
    expect(userDt.nextElementSibling).toHaveTextContent('—');

    // Expand raw evidence & verify untouched fields (including security.userID in raw JSON)
    await user.click(screen.getByRole('button', { name: /expand evidence/i }));
    const rawPre = screen.getByTestId('raw-evidence-json');
    expect(rawPre.textContent).toContain('"userID": "S-1-5-18"');
    expect(rawPre.textContent).toContain('"callTrace": "dbgcore.DLL+1234"');

    await user.click(screen.getByRole('button', { name: /copy json/i }));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(writeText.mock.calls[0][0]).toBe(JSON.stringify(SAMPLE_DETAIL.raw_alert, null, 2));
  });

  it('validates analyst input, confirms, updates status, and refreshes history without double submit', async () => {
    const updatedDetail: AlertDetail = {
      ...SAMPLE_DETAIL,
      status: 'investigating',
      status_history: [
        {
          id: 1,
          alert_identity: SAMPLE_DETAIL.alert_identity,
          previous_status: 'new',
          new_status: 'investigating',
          changed_by: 'analyst1',
          reason: 'Inspecting dbgcore.DLL call trace',
          changed_at: '2026-12-30T02:00:00+00:00',
        },
      ],
    };

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(SAMPLE_DETAIL))
      .mockImplementationOnce(
        () =>
          new Promise<Response>((resolve) => {
            setTimeout(() => resolve(jsonResponse(updatedDetail)), 40);
          }),
      );

    const user = userEvent.setup();
    renderWithAuth(`/alerts/${encodeURIComponent(SAMPLE_DETAIL.alert_identity)}`);
    await waitFor(() => expect(screen.getByRole('heading', { name: /rule 100117/i })).toBeInTheDocument());

    // Missing analyst blocks submit
    await user.selectOptions(screen.getByLabelText(/new status/i), 'investigating');
    await user.click(screen.getByRole('button', { name: /review status change/i }));
    expect(screen.getByText(/enter an analyst name/i)).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // Fill analyst & reason -> review -> confirm
    await user.type(screen.getByLabelText(/analyst \(claimed attribution\)/i), 'analyst1');
    await user.type(screen.getByLabelText(/reason/i), 'Inspecting dbgcore.DLL call trace');
    await user.click(screen.getByRole('button', { name: /review status change/i }));
    expect(screen.getByRole('region', { name: /confirm status change/i })).toBeInTheDocument();

    const confirmBtn = screen.getByRole('button', { name: /confirm update/i });
    await user.click(confirmBtn);
    await waitFor(() => {
      expect(screen.getByText(/alert status updated to "investigating"/i)).toBeInTheDocument();
    });

    // Verify exact PATCH payload and refreshed history table
    const [, patchInit] = fetchSpy.mock.calls[1];
    expect(patchInit?.method).toBe('PATCH');
    expect(JSON.parse(String(patchInit?.body))).toEqual({
      status: 'investigating',
      analyst: 'analyst1',
      reason: 'Inspecting dbgcore.DLL call trace',
    });
    expect(screen.getByText('Inspecting dbgcore.DLL call trace')).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it('does NOT falsely update status when backend rejects PATCH (409/422)', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(SAMPLE_DETAIL))
      .mockResolvedValueOnce(jsonResponse({ detail: 'Conflict updating status.' }, 409));

    const user = userEvent.setup();
    renderWithAuth(`/alerts/${encodeURIComponent(SAMPLE_DETAIL.alert_identity)}`);
    await waitFor(() => expect(screen.getByRole('heading', { name: /rule 100117/i })).toBeInTheDocument());

    await user.selectOptions(screen.getByLabelText(/new status/i), 'closed');
    await user.type(screen.getByLabelText(/analyst \(claimed attribution\)/i), 'analyst1');
    await user.click(screen.getByRole('button', { name: /review status change/i }));
    await user.click(screen.getByRole('button', { name: /confirm update/i }));

    await waitFor(() => {
      expect(screen.getByText(/conflict updating status/i)).toBeInTheDocument();
    });
    expect(screen.getByText('Status: new')).toBeInTheDocument();
    expect(screen.queryByText('Status: closed')).not.toBeInTheDocument();
  });

  it('prevents duplicate PATCH submission while request is in flight', async () => {
    let resolvePatch!: (res: Response) => void;
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(SAMPLE_DETAIL))
      .mockReturnValueOnce(
        new Promise<Response>((resolve) => {
          resolvePatch = resolve;
        }),
      );

    const user = userEvent.setup();
    renderWithAuth(`/alerts/${encodeURIComponent(SAMPLE_DETAIL.alert_identity)}`);
    await waitFor(() => expect(screen.getByRole('heading', { name: /rule 100117/i })).toBeInTheDocument());

    await user.selectOptions(screen.getByLabelText(/new status/i), 'acknowledged');
    await user.type(screen.getByLabelText(/analyst \(claimed attribution\)/i), 'analyst1');
    await user.click(screen.getByRole('button', { name: /review status change/i }));

    const confirmBtn = screen.getByRole('button', { name: /confirm update/i });
    await user.click(confirmBtn);
    expect(confirmBtn).toBeDisabled();
    await user.click(confirmBtn);
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    resolvePatch(jsonResponse({ ...SAMPLE_DETAIL, status: 'acknowledged', status_history: [] }));
    await waitFor(() => expect(screen.getByText('Status: acknowledged')).toBeInTheDocument());
  });
});
