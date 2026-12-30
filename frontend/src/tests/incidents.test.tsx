import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { buildIncidentsQueryString } from '../api/incidents';
import type {
  CorrelationSuggestResponse,
  IncidentDetail,
  IncidentSummary,
} from '../api/types';
import { ApiKeyProvider, useApiKey } from '../context/ApiKeyContext';
import { AppRoutes } from '../routes/AppRoutes';

const INC_SUMMARY: IncidentSummary = {
  incident_id: 'INC-20261230-AAA11111',
  title: 'TaskMgr LSASS Dump Review',
  description: 'Reviewing dbgcore.DLL call trace and lsass.DMP creation.',
  severity: 'critical',
  priority: 'p2',
  status: 'investigating',
  classification: 'suspicious',
  created_at: '2026-12-30T01:00:00+00:00',
  updated_at: '2026-12-30T01:15:00+00:00',
  created_by: 'analyst1',
  assigned_to: 'lead1',
  resolved_at: null,
  alert_count: 1,
};

const INC_DETAIL: IncidentDetail = {
  ...INC_SUMMARY,
  alerts: [
    {
      alert_identity: 'wazuh-alerts-4.x-2026.12.29::a1',
      rule_id: '100117',
      rule_description: 'Suspicious LSASS memory dump call trace',
      rule_level: 12,
      mitre_ids: ['T1003.001'],
      agent_name: 'GooningMachine',
      source_computer: 'win-dc-262.attackrange.local',
      event_id: '10',
      event_record_id: '205113',
      event_timestamp: '2021-02-03T21:34:57.927792400Z',
      indexed_timestamp: '2026-12-29T18:54:31.944Z',
      alert_status: 'new',
      added_at: '2026-12-30T01:05:00+00:00',
      added_by: 'analyst1',
      reason: 'Shared process GUID',
      correlation_rule: 'CORR-0F7335EBC7',
    },
  ],
};

const CORR_RESPONSE: CorrelationSuggestResponse = {
  time_window_seconds: 60,
  min_score: 4,
  alerts_evaluated: 14,
  suggestions_count: 1,
  suggestions: [
    {
      suggestion_id: 'CORR-0F7335EBC7',
      suggested_title: 'Correlated T1003.001 activity on win-dc-262.attackrange.local (2 alerts)',
      source_computer: 'win-dc-262.attackrange.local',
      event_time_start: '2021-02-03T21:34:49.786484900Z',
      event_time_end: '2021-02-03T21:34:57.927792400Z',
      mitre_ids: ['T1003.001'],
      alert_ids: [
        'wazuh-alerts-4.x-2026.12.29::a1',
        'wazuh-alerts-4.x-2026.12.29::a2',
      ],
      matched_criteria: [
        'same_source_computer',
        'same_process_guid',
        'lsass_access_and_dump_file_chain',
      ],
      explanation: 'Grouped 2 alerts on win-dc-262.attackrange.local within 60s. Analyst review required.',
      pair_evidence: [
        {
          alert_a: 'wazuh-alerts-4.x-2026.12.29::a1',
          alert_b: 'wazuh-alerts-4.x-2026.12.29::a2',
          score: 10,
          time_delta_seconds: 8.141,
          evidence: [
            {
              criterion: 'same_source_computer',
              weight: 1,
              detail: 'Both alerts occurred on win-dc-262.attackrange.local.',
            },
            {
              criterion: 'same_process_guid',
              weight: 4,
              detail: 'Both alerts share sourceProcessGuid {GUID-1}.',
            },
            {
              criterion: 'lsass_access_and_dump_file_chain',
              weight: 4,
              detail: 'Pairs LSASS access with .dmp creation.',
            },
          ],
        },
      ],
      auto_created_incident: false,
      analyst_review_required: true,
    },
  ],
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

function renderWithAuth(path: string) {
  return render(
    <ApiKeyProvider>
      <SeedApiKey value="test-key-5c" />
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </ApiKeyProvider>,
  );
}

describe('Phase 5C — Incident Management', () => {
  it('constructs clean server-side query strings for incidents', () => {
    const qs = buildIncidentsQueryString(
      { status: 'investigating', severity: 'critical', priority: 'p2', assigned_to: '  ' },
      25,
      50,
    );
    const params = new URLSearchParams(qs);
    expect(params.get('limit')).toBe('25');
    expect(params.get('offset')).toBe('50');
    expect(params.get('status')).toBe('investigating');
    expect(params.get('severity')).toBe('critical');
    expect(params.get('priority')).toBe('p2');
    expect(params.has('assigned_to')).toBe(false);
  });

  it('renders incident list, filters, and paginates', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ items: [INC_SUMMARY], total: 30, limit: 25, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse({ items: [INC_SUMMARY], total: 30, limit: 25, offset: 25 }))
      .mockResolvedValueOnce(jsonResponse({ items: [INC_SUMMARY], total: 1, limit: 25, offset: 0 }));

    const user = userEvent.setup();
    renderWithAuth('/incidents');

    await waitFor(() => expect(screen.getByText('INC-20261230-AAA11111')).toBeInTheDocument());
    expect(screen.getByText('Severity: critical')).toBeInTheDocument();
    expect(screen.getByText('Priority: P2')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(2));
    expect(String(fetchSpy.mock.calls[1][0])).toContain('offset=25');

    await user.selectOptions(screen.getByLabelText(/^status$/i), 'investigating');
    await user.click(screen.getByRole('button', { name: /apply filters/i }));
    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(3));
    expect(String(fetchSpy.mock.calls[2][0])).toContain('status=investigating');
    expect(String(fetchSpy.mock.calls[2][0])).toContain('offset=0');
  });

  it('validates and creates an incident manually, then opens its detail page', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse(INC_DETAIL, 201))
      .mockResolvedValueOnce(jsonResponse(INC_DETAIL, 200));

    const user = userEvent.setup();
    renderWithAuth('/incidents');
    await waitFor(() => expect(screen.getByText(/no incidents found/i)).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: /create incident/i }));
    // Empty submit blocked
    await user.click(screen.getByRole('button', { name: /^create incident$/i }));
    expect(screen.getByText(/incident title is required/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/title \*/i), 'TaskMgr LSASS Dump Review');
    await user.type(screen.getByLabelText(/created by/i), 'analyst1');
    await user.click(screen.getByRole('button', { name: /^create incident$/i }));

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'TaskMgr LSASS Dump Review' })).toBeInTheDocument();
    });
    expect(fetchSpy.mock.calls[1][1]?.method).toBe('POST');
  });

  it('updates incident metadata, links alert, and unlinks alert with preservation notice', async () => {
    const linkedDetail: IncidentDetail = {
      ...INC_DETAIL,
      alert_count: 2,
      alerts: [
        ...INC_DETAIL.alerts,
        {
          ...INC_DETAIL.alerts[0],
          alert_identity: 'wazuh-alerts-4.x-2026.12.29::a2',
          event_record_id: '205112',
        },
      ],
    };

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(INC_DETAIL))
      .mockResolvedValueOnce(jsonResponse({ ...INC_DETAIL, status: 'contained' }))
      .mockResolvedValueOnce(
        jsonResponse({
          incident_id: INC_DETAIL.incident_id,
          added_count: 1,
          duplicate_count: 0,
          incident: linkedDetail,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          incident_id: INC_DETAIL.incident_id,
          alert_identity: 'wazuh-alerts-4.x-2026.12.29::a1',
          removed: true,
          alert_preserved: true,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ ...INC_DETAIL, alert_count: 1, alerts: [linkedDetail.alerts[1]] }),
      );

    const user = userEvent.setup();
    renderWithAuth(`/incidents/${encodeURIComponent(INC_DETAIL.incident_id)}`);
    await waitFor(() => expect(screen.getByText('TaskMgr LSASS Dump Review')).toBeInTheDocument());

    // Update status
    await user.selectOptions(screen.getByLabelText(/^status$/i), 'contained');
    await user.type(screen.getByLabelText(/updated by/i), 'lead1');
    await user.click(screen.getByRole('button', { name: /save changes/i }));
    await waitFor(() => expect(screen.getByText(/incident updated successfully/i)).toBeInTheDocument());

    // Link alert
    await user.type(screen.getByLabelText(/alert identity \*/i), 'wazuh-alerts-4.x-2026.12.29::a2');
    await user.type(screen.getByLabelText(/added by/i), 'analyst1');
    await user.type(screen.getByLabelText(/reason \*/i), 'Same GUID');
    await user.click(screen.getByRole('button', { name: /^link alert$/i }));
    await waitFor(() => expect(screen.getByText(/linked alert successfully/i)).toBeInTheDocument());

    // Unlink first alert
    const unlinkButtons = screen.getAllByRole('button', { name: /^unlink$/i });
    await user.click(unlinkButtons[0]);
    expect(screen.getByText(/original alert is preserved/i)).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText(/removed by/i), 'lead1');
    await user.click(screen.getByRole('button', { name: /confirm unlink/i }));
    await waitFor(() =>
      expect(screen.getByText(/original alert record in wazuh soar remains preserved/i)).toBeInTheDocument(),
    );
    expect(fetchSpy.mock.calls[3][1]?.method).toBe('DELETE');
  });
});

describe('Phase 5C — Explainable Correlation & Manual Promotion Workflow', () => {
  it('validates correlation params, renders pairwise evidence, and never auto-creates incidents', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse(CORR_RESPONSE));

    const user = userEvent.setup();
    renderWithAuth('/incidents');
    await waitFor(() => expect(screen.getByRole('tab', { name: /correlation suggestions/i })).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: /correlation suggestions/i }));

    // Invalid time window blocked client-side
    const windowInput = screen.getByLabelText(/time window/i);
    await user.clear(windowInput);
    await user.type(windowInput, '0');
    await user.click(screen.getByRole('button', { name: /request correlation suggestions/i }));
    expect(screen.getByText(/between 1 and 86,400/i)).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // Valid request
    await user.clear(windowInput);
    await user.type(windowInput, '60');
    const scoreInput = screen.getByLabelText(/minimum pair score/i);
    await user.clear(scoreInput);
    await user.type(scoreInput, '4');
    await user.click(screen.getByRole('button', { name: /request correlation suggestions/i }));

    await waitFor(() => expect(screen.getByText('CORR-0F7335EBC7')).toBeInTheDocument());
    expect(screen.getByText(/rule weight sum, not probability/i)).toBeInTheDocument();
    expect(screen.getByText(/LSASS access \+ \.dmp file chain/i)).toBeInTheDocument();

    // Expand pairwise evidence
    await user.click(screen.getByRole('button', { name: /inspect pairwise evidence/i }));
    expect(screen.getByText(/Score: 10 • Δt = 8.141s/)).toBeInTheDocument();
    expect(screen.getByText(/Both alerts share sourceProcessGuid/)).toBeInTheDocument();

    // Strictly NO POST /api/v1/incidents was called automatically!
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it('requires explicit confirmation, cancels safely, and reports partial linking failures accurately', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse(CORR_RESPONSE))
      // Create incident succeeds
      .mockResolvedValueOnce(jsonResponse({ ...INC_DETAIL, alerts: [], alert_count: 0 }, 201))
      // Alert a1 link succeeds
      .mockResolvedValueOnce(
        jsonResponse({
          incident_id: INC_DETAIL.incident_id,
          added_count: 1,
          duplicate_count: 0,
          incident: INC_DETAIL,
        }),
      )
      // Alert a2 link FAILS (404)
      .mockResolvedValueOnce(jsonResponse({ detail: 'Alert not found: a2' }, 404))
      // Background list refresh after outcome
      .mockResolvedValueOnce(jsonResponse({ items: [INC_SUMMARY], total: 1, limit: 25, offset: 0 }));

    const user = userEvent.setup();
    renderWithAuth('/incidents');
    await waitFor(() => expect(screen.getByRole('tab', { name: /correlation suggestions/i })).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: /correlation suggestions/i }));
    await user.click(screen.getByRole('button', { name: /request correlation suggestions/i }));
    await waitFor(() => expect(screen.getByText('CORR-0F7335EBC7')).toBeInTheDocument());

    // Selecting & cancelling creates NOTHING
    await user.click(screen.getByRole('button', { name: /create incident from suggestion/i }));
    const promoRegion = screen.getByRole('region', { name: /create incident from suggestion/i });
    await user.click(within(promoRegion).getByRole('button', { name: /^cancel$/i }));
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    // Selecting -> filling -> confirming executes create + per-alert links
    await user.click(screen.getByRole('button', { name: /create incident from suggestion/i }));
    await user.type(screen.getByLabelText(/created by/i), 'analyst1');
    await user.click(screen.getByRole('button', { name: /review & confirm/i }));
    expect(screen.getByRole('region', { name: /final incident creation confirmation/i })).toBeInTheDocument();

    // Still ZERO POST /incidents before final confirm
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    await user.click(screen.getByRole('button', { name: /confirm create & link alerts/i }));
    await waitFor(() => {
      expect(screen.getByText(/partial alert linking/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/wazuh-alerts-4\.x-2026\.12\.29::a2/i)).toBeInTheDocument();
    expect(screen.getByText(/Alert not found: a2/i)).toBeInTheDocument();
    expect(screen.getByText(/do not re-create the incident/i)).toBeInTheDocument();
  });

  it('shows empty state cleanly when no correlation suggestions match', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }))
      .mockResolvedValueOnce(
        jsonResponse({
          time_window_seconds: 10,
          min_score: 15,
          alerts_evaluated: 14,
          suggestions_count: 0,
          suggestions: [],
        }),
      );

    const user = userEvent.setup();
    renderWithAuth('/incidents');
    await waitFor(() => expect(screen.getByRole('tab', { name: /correlation suggestions/i })).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: /correlation suggestions/i }));
    await user.click(screen.getByRole('button', { name: /request correlation suggestions/i }));

    await waitFor(() => {
      expect(screen.getByText(/no correlation groups met/i)).toBeInTheDocument();
    });
  });
});
