import { useEffect } from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ApiKeyProvider, useApiKey } from '../context/ApiKeyContext';
import { AppRoutes } from '../routes/AppRoutes';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function PreAuth({ children }: { children: React.ReactNode }) {
  const { setApiKey } = useApiKey();
  useEffect(() => {
    setApiKey('test-key');
  }, [setApiKey]);
  return <>{children}</>;
}

function renderWithAuth(path: string) {
  return render(
    <ApiKeyProvider>
      <PreAuth>
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes />
        </MemoryRouter>
      </PreAuth>
    </ApiKeyProvider>,
  );
}

describe('Phase E5 — Attack Lab UI', () => {
  it('renders Historical Replay workspace, flags unsupported formats, and launches a replay', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/lab/datasets')) {
        return jsonResponse({
          total: 2,
          items: [
            {
              dataset_id: 't1003_001_windows_sysmon_creddump',
              filename: 'windows-sysmon_creddump.log',
              display_name: 'CredDump Sysmon',
              size_bytes: 65428,
              format: 'sysmon_xml',
              supported: true,
              unsupported_reason: null,
            },
            {
              dataset_id: 'unsupported_crowdstrike',
              filename: 'crowdstrike_falcon.log',
              display_name: 'crowdstrike_falcon.log',
              size_bytes: 12000,
              format: 'other',
              supported: false,
              unsupported_reason: 'Not a Sysmon XML event log',
            },
          ],
        });
      }
      if (url.includes('/api/v1/lab/datasets/t1003_001_windows_sysmon_creddump')) {
        return jsonResponse({
          dataset_id: 't1003_001_windows_sysmon_creddump',
          filename: 'windows-sysmon_creddump.log',
          display_name: 'CredDump Sysmon',
          size_bytes: 65428,
          format: 'sysmon_xml',
          supported: true,
          unsupported_reason: null,
          sha256: 'abc123',
          event_count: 32,
          malformed_count: 0,
          event_id_distribution: { '10': 32 },
          earliest_event_time: '2022-01-12T16:25:27Z',
          latest_event_time: '2022-01-12T16:25:55Z',
        });
      }
      if (url.endsWith('/api/v1/lab/replays')) {
        return jsonResponse(
          {
            run_id: 'RUN-20261230-REPLAY01',
            run_type: 'historical_replay',
            source_ref_id: 't1003_001_windows_sysmon_creddump',
            source_name: 'CredDump Sysmon',
            simulated_host: null,
            config: {},
            status: 'completed',
            created_by: 'alice',
            auth_principal: 'api_key_client',
            planned_events: 3,
            generated_events: 3,
            delivered_events: 3,
            skipped_duplicates: 0,
            failed_events: 0,
            linked_alerts_count: 0,
            error_summary: null,
            started_at: '2026-12-30T05:00:00Z',
            ended_at: '2026-12-30T05:00:01Z',
            updated_at: '2026-12-30T05:00:01Z',
          },
          202,
        );
      }
      if (url.includes('/runs/RUN-20261230-REPLAY01/telemetry')) {
        return jsonResponse({ run_id: 'RUN-20261230-REPLAY01', items: [], total: 0, limit: 50, offset: 0 });
      }
      if (url.includes('/runs/RUN-20261230-REPLAY01/alerts')) {
        return jsonResponse({ run_id: 'RUN-20261230-REPLAY01', items: [], total: 0, limit: 50, offset: 0 });
      }
      if (url.includes('/runs/RUN-20261230-REPLAY01')) {
        return jsonResponse({
          run_id: 'RUN-20261230-REPLAY01',
          run_type: 'historical_replay',
          source_ref_id: 't1003_001_windows_sysmon_creddump',
          source_name: 'CredDump Sysmon',
          simulated_host: null,
          config: {},
          status: 'completed',
          created_by: 'alice',
          auth_principal: 'api_key_client',
          planned_events: 3,
          generated_events: 3,
          delivered_events: 3,
          skipped_duplicates: 0,
          failed_events: 0,
          linked_alerts_count: 0,
          error_summary: null,
          started_at: '2026-12-30T05:00:00Z',
          ended_at: '2026-12-30T05:00:01Z',
          updated_at: '2026-12-30T05:00:01Z',
        });
      }
      return jsonResponse({ detail: `unexpected ${url}` }, 404);
    });

    const user = userEvent.setup();
    renderWithAuth('/lab/replay');

    await waitFor(() => expect(screen.getByText('CredDump Sysmon')).toBeInTheDocument());
    expect(screen.getByText('Unsupported')).toBeInTheDocument();
    expect(screen.getByText(/original timestamps preserved/i)).toBeInTheDocument();

    const operatorInput = await screen.findByLabelText(/operator/i);
    await user.type(operatorInput, 'alice');
    await user.click(screen.getByRole('button', { name: /start historical replay/i }));

    await waitFor(() => expect(screen.getByText('RUN-20261230-REPLAY01')).toBeInTheDocument());
  });

  it('renders Synthetic Simulation workspace with synthetic-only warning and rules', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/lab/scenarios')) {
        return jsonResponse({
          total: 1,
          items: [
            {
              scenario_id: 'syn_lsass_procdump',
              name: 'LSASS Access & Dump via ProcDump',
              description: 'Simulates ProcDump',
              mitre_techniques: ['T1003.001'],
              mitre_tactics: ['Credential Access'],
              event_count: 3,
              expected_detection_summary: 'Rules 100132, 100115, 100142',
              synthetic_only_notice: 'No real OS commands executed.',
            },
          ],
        });
      }
      if (url.includes('/api/v1/lab/scenarios/syn_lsass_procdump')) {
        return jsonResponse({
          scenario_id: 'syn_lsass_procdump',
          name: 'LSASS Access & Dump via ProcDump',
          description: 'Simulates ProcDump',
          objective: 'Test LSASS rules',
          mitre_techniques: ['T1003.001'],
          mitre_tactics: ['Credential Access'],
          default_user: 'LAB\\sim-operator',
          default_tool_image: 'C:\\Tools\\procdump64.exe',
          default_lsass_pid: 684,
          event_count: 1,
          expected_detection_summary: 'Rules 100132',
          synthetic_only_notice: 'No real OS commands executed.',
          event_sequence: [
            {
              step_seq: 1,
              event_id: '1',
              event_type: 'ProcessCreate',
              description: 'ProcDump create',
              expected_rule_id: '100132',
              expected_rule_level: 12,
              expected_mitre_ids: ['T1003.001'],
            },
          ],
        });
      }
      return jsonResponse({}, 404);
    });

    renderWithAuth('/lab/simulate');
    await waitFor(() => expect(screen.getByText(/synthetic telemetry only/i)).toBeInTheDocument());
    await waitFor(() => expect(screen.getByText(/Rule 100132/i)).toBeInTheDocument());
  });
});

describe('Phase E6 — Response Center & Simulated Assets UI', () => {
  it('shows simulated-only banner, enforces visible SoD warning, approves & executes', async () => {
    let status = 'pending_approval';
    const makeResp = () => ({
      response_id: 'RESP-20261230-001',
      incident_id: 'INC-1',
      alert_identity: null,
      target_asset_id: 'ASSET-HOST-1',
      run_id: 'RUN-SYN-1',
      action_id: 'isolate_host',
      action_name: 'Isolate Host',
      risk_level: 'high',
      parameters: { hostname: 'sim-win-01.lab.local' },
      status,
      requested_by: 'Alice',
      requested_auth_principal: 'api_key_client',
      requested_at: '2026-12-30T05:00:00Z',
      request_reason: 'Contain host',
      approved_by: status !== 'pending_approval' ? 'Bob' : null,
      approved_auth_principal: status !== 'pending_approval' ? 'api_key_client' : null,
      approved_at: null,
      rejected_by: null,
      rejected_auth_principal: null,
      rejected_at: null,
      rejection_reason: null,
      cancelled_by: null,
      cancelled_auth_principal: null,
      cancelled_at: null,
      cancellation_reason: null,
      executed_by: status === 'completed' ? 'soar-simulator' : null,
      executed_auth_principal: status === 'completed' ? 'api_key_client' : null,
      executed_at: null,
      completed_at: null,
      simulation_result: status === 'completed' ? { simulation: true, real_endpoint_modified: false } : null,
      error_message: null,
      created_at: '2026-12-30T05:00:00Z',
      updated_at: '2026-12-30T05:00:00Z',
      history: [],
      approvals: [],
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/response/actions')) {
        return jsonResponse({
          total: 1,
          simulation_only: true,
          items: [
            {
              action_id: 'isolate_host',
              display_name: 'Isolate Host',
              description: 'Simulate host isolation',
              risk_level: 'high',
              requires_approval: true,
              required_parameters: ['hostname'],
              optional_parameters: [],
              simulation_only: true,
              default_simulation_outcome: { simulation: true },
            },
          ],
        });
      }
      if (url.includes('/api/v1/response/requests?')) {
        return jsonResponse({ total: 1, limit: 50, offset: 0, items: [makeResp()] });
      }
      if (url.endsWith('/approve')) {
        status = 'approved';
        return jsonResponse(makeResp());
      }
      if (url.endsWith('/execute')) {
        status = 'completed';
        return jsonResponse(makeResp());
      }
      if (url.endsWith('/api/v1/response/requests/RESP-20261230-001')) {
        return jsonResponse(makeResp());
      }
      if (url.includes('/api/v1/assets')) {
        return jsonResponse({ total: 0, limit: 100, offset: 0, items: [] });
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    renderWithAuth('/response');

    await waitFor(() => expect(screen.getByText(/no real endpoint modified/i)).toBeInTheDocument());
    await waitFor(() => expect(screen.getByText('RESP-20261230-001')).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: /manage/i }));
    await waitFor(() => expect(screen.getByLabelText(/reviewer/i)).toBeInTheDocument());

    await user.type(screen.getByLabelText(/reviewer/i), 'Alice');
    expect(screen.getByText(/cannot approve a request submitted by/i)).toBeInTheDocument();

    await user.clear(screen.getByLabelText(/reviewer/i));
    await user.type(screen.getByLabelText(/reviewer/i), 'Bob');
    await user.type(screen.getByLabelText(/decision \/ cancellation reason/i), 'Reviewed');
    await user.click(screen.getByRole('button', { name: /^approve$/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: /execute simulation/i })).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: /execute simulation/i }));
    await waitFor(() => expect(screen.getByText(/"real_endpoint_modified": false/i)).toBeInTheDocument());
  });

  it('renders Simulated Asset Inventory with append-only event ledger', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/assets/ASSET-1')) {
        return jsonResponse({
          asset_id: 'ASSET-1',
          asset_type: 'host',
          asset_key: 'sim-win-01.lab.local',
          scope_key: 'RUN-1',
          display_name: 'sim-win-01.lab.local',
          run_id: 'RUN-1',
          host_asset_id: null,
          status: 'isolated',
          attributes: {},
          is_simulated: true,
          created_at: '2026-12-30T05:00:00Z',
          updated_at: '2026-12-30T05:01:00Z',
          events: [
            {
              event_id: 1,
              asset_id: 'ASSET-1',
              response_id: 'RESP-1',
              run_id: 'RUN-1',
              previous_status: 'active',
              new_status: 'isolated',
              action_type: 'isolate_host',
              actor: 'soar-sim',
              auth_principal: 'api_key_client',
              details: null,
              occurred_at: '2026-12-30T05:01:00Z',
            },
          ],
        });
      }
      return jsonResponse({
        total: 1,
        limit: 100,
        offset: 0,
        items: [
          {
            asset_id: 'ASSET-1',
            asset_type: 'host',
            asset_key: 'sim-win-01.lab.local',
            scope_key: 'RUN-1',
            display_name: 'sim-win-01.lab.local',
            run_id: 'RUN-1',
            host_asset_id: null,
            status: 'isolated',
            attributes: {},
            is_simulated: true,
            created_at: '2026-12-30T05:00:00Z',
            updated_at: '2026-12-30T05:01:00Z',
          },
        ],
      });
    });

    const user = userEvent.setup();
    renderWithAuth('/assets');

    await waitFor(() => expect(screen.getByText('sim-win-01.lab.local')).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: /event ledger/i }));
    await waitFor(() => expect(screen.getByText(/append-only sqlite ledger/i)).toBeInTheDocument());
    expect(screen.getByText(/isolate_host/i)).toBeInTheDocument();
  });
});
