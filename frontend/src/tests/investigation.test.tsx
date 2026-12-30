import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type {
  AuditLogResponse,
  EvidenceListResponse,
  FindingRecord,
  IncidentDetail,
  NoteDetail,
  TimelineResponse,
} from '../api/types';
import { ApiKeyProvider, useApiKey } from '../context/ApiKeyContext';
import { AppRoutes } from '../routes/AppRoutes';

const INC_ID = 'INC-20261230-INV00001';
const INC_DETAIL: IncidentDetail = {
  incident_id: INC_ID,
  title: 'TaskMgr LSASS Dump Investigation',
  description: 'Phase 5D workspace test incident.',
  severity: 'critical',
  priority: 'p2',
  status: 'investigating',
  classification: 'suspicious',
  created_at: '2026-12-30T01:00:00+00:00',
  updated_at: '2026-12-30T01:10:00+00:00',
  created_by: 'analyst1',
  assigned_to: 'lead1',
  resolved_at: null,
  alert_count: 1,
  alerts: [],
};

const TIMELINE_DATA: TimelineResponse = {
  incident_id: INC_ID,
  total: 3,
  limit: 100,
  offset: 0,
  items: [
    {
      event_id: 'ALERT-1',
      incident_id: INC_ID,
      event_type: 'source_security_event',
      source_category: 'security_event',
      description: 'Rule 100117 (lvl 12): Suspicious LSASS memory dump call trace',
      actor: 'win-dc-262.attackrange.local',
      event_timestamp: '2021-02-03T21:34:57.927792400Z',
      metadata: {
        alert_identity: 'wazuh-alerts-4.x-2026.12.29::doc1',
        source_computer: 'win-dc-262.attackrange.local',
        collecting_agent_name: 'GooningMachine',
        original_event_timestamp: '2021-02-03T21:34:57.927792400Z',
        wazuh_indexed_timestamp: '2026-12-29T18:54:31.944Z',
      },
    },
    {
      event_id: 'AUDIT-1',
      incident_id: INC_ID,
      event_type: 'incident_created',
      source_category: 'analyst_action',
      description: 'Created incident INC-20261230-INV00001.',
      actor: 'analyst1',
      event_timestamp: '2026-12-30T01:00:00+00:00',
      metadata: { entity_type: 'incident', entity_id: INC_ID },
    },
    {
      event_id: 'ALERT-STATUS-1',
      incident_id: INC_ID,
      event_type: 'alert_status_changed',
      source_category: 'analyst_action',
      description: 'Alert status changed from new to investigating.',
      actor: 'analyst2',
      event_timestamp: '',
      metadata: { alert_identity: 'wazuh-alerts-4.x-2026.12.29::doc1' },
    },
  ],
};

const EVIDENCE_DATA: EvidenceListResponse = {
  incident_id: INC_ID,
  total: 1,
  limit: 25,
  offset: 0,
  items: [
    {
      alert_identity: 'wazuh-alerts-4.x-2026.12.29::doc1',
      index_name: 'wazuh-alerts-4.x-2026.12.29',
      doc_id: 'doc1',
      rule_id: '100117',
      rule_description: 'Suspicious LSASS memory dump call trace',
      rule_level: 12,
      rule_groups: ['sysmon_replay'],
      mitre_ids: ['T1003.001'],
      mitre_tactics: ['Credential Access'],
      mitre_techniques: ['LSASS Memory'],
      source_computer: 'win-dc-262.attackrange.local',
      agent: { agent_id: '001', agent_name: 'GooningMachine', agent_ip: '127.0.0.1' },
      timestamps: {
        original_event_timestamp: '2021-02-03T21:34:57.927792400Z',
        wazuh_ingestion_timestamp: '2026-12-29T18:54:31.944+0000',
        wazuh_indexed_timestamp: '2026-12-29T18:54:31.944Z',
        first_seen_at: '2026-12-29T19:00:00+00:00',
        last_seen_at: '2026-12-29T19:05:00+00:00',
      },
      event: {
        event_id: '10',
        event_record_id: '205113',
        channel: 'Microsoft-Windows-Sysmon/Operational',
        provider_name: 'Microsoft-Windows-Sysmon',
        decoder_name: 'json',
      },
      process: {
        source_image: 'C:\\Windows\\System32\\Taskmgr.exe',
        target_image: 'C:\\Windows\\System32\\lsass.exe',
        granted_access: '0x1FFFFF',
        command_line: null,
        parent_image: null,
        parent_command_line: null,
        user_account: null,
        source_process_guid: '{GUID-1}',
        target_process_guid: '{GUID-2}',
        call_trace: 'dbgcore.DLL+1234',
      },
      alert_status: 'new',
      association: {
        added_at: '2026-12-30T01:00:00+00:00',
        added_by: 'analyst1',
        reason: 'Shared GUID',
        correlation_rule: 'CORR-0F7335EBC7',
      },
      raw_alert: {
        id: 'raw-1',
        data: { win: { system: { security: { userID: 'S-1-5-18' } } } },
      },
    },
  ],
};

const NOTE_CREATED: NoteDetail = {
  note_id: 'NOTE-1',
  incident_id: INC_ID,
  author: 'analyst1',
  content: 'Initial note checking TaskMgr.',
  is_deleted: false,
  deleted_at: null,
  deleted_by: null,
  created_at: '2026-12-30T01:05:00+00:00',
  updated_at: '2026-12-30T01:05:00+00:00',
  revision_count: 1,
  history: [
    {
      history_id: 1,
      note_id: 'NOTE-1',
      incident_id: INC_ID,
      version: 1,
      previous_content: null,
      new_content: 'Initial note checking TaskMgr.',
      edited_by: 'analyst1',
      change_type: 'created',
      changed_at: '2026-12-30T01:05:00+00:00',
    },
  ],
};

const NOTE_UPDATED: NoteDetail = {
  ...NOTE_CREATED,
  content: 'Edited note confirming dbgcore.DLL.',
  updated_at: '2026-12-30T01:06:00+00:00',
  revision_count: 2,
  history: [
    ...NOTE_CREATED.history,
    {
      history_id: 2,
      note_id: 'NOTE-1',
      incident_id: INC_ID,
      version: 2,
      previous_content: 'Initial note checking TaskMgr.',
      new_content: 'Edited note confirming dbgcore.DLL.',
      edited_by: 'analyst2',
      change_type: 'updated',
      changed_at: '2026-12-30T01:06:00+00:00',
    },
  ],
};

const FINDING_REC: FindingRecord = {
  finding_id: 'FIND-1',
  incident_id: INC_ID,
  analyst: 'analyst1',
  finding_type: 'hypothesis',
  title: 'Possible TaskMgr LSASS dump',
  description: 'Call trace references dbgcore.DLL.',
  confidence: 'medium',
  created_at: '2026-12-30T01:07:00+00:00',
  updated_at: '2026-12-30T01:07:00+00:00',
};

const AUDIT_DATA: AuditLogResponse = {
  incident_id: INC_ID,
  total: 1,
  limit: 100,
  offset: 0,
  items: [
    {
      audit_id: 1,
      incident_id: INC_ID,
      action: 'note_updated',
      actor: 'analyst2',
      entity_type: 'note',
      entity_id: 'NOTE-1',
      previous_value: { content: 'old' },
      new_value: { content: 'new' },
      description: 'Updated investigation note NOTE-1 (v2).',
      occurred_at: '2026-12-30T01:06:00+00:00',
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

function renderWorkspace() {
  return render(
    <ApiKeyProvider>
      <SeedApiKey value="test-key-5d" />
      <MemoryRouter initialEntries={[`/incidents/${INC_ID}/investigation`]}>
        <AppRoutes />
      </MemoryRouter>
    </ApiKeyProvider>,
  );
}

describe('Phase 5D — Investigation Workspace UI', () => {
  it('renders Timeline separating security telemetry, lifecycle, alert status, and missing timestamps', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(INC_DETAIL))
      .mockResolvedValueOnce(jsonResponse(TIMELINE_DATA));

    renderWorkspace();

    await waitFor(() => {
      expect(screen.getByText('Alert Status Change')).toBeInTheDocument();
    });
    expect(screen.getByText('Incident Lifecycle', { selector: '.status-badge' })).toBeInTheDocument();
    expect(screen.getByText('Security Telemetry', { selector: '.status-badge' })).toBeInTheDocument();
    expect(screen.getByText(/Original Event: 2021-02-03 21:34:57 UTC/)).toBeInTheDocument();
    expect(screen.getByText(/2026-12-29 18:54:31 UTC/)).toBeInTheDocument();
    expect(screen.getByText(/Action Time: —/)).toBeInTheDocument();
    expect(screen.getByText('GooningMachine')).toBeInTheDocument();
  });

  it('renders Evidence Explorer with host/agent separation, missing values, expanded raw JSON & copy', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(INC_DETAIL))
      .mockResolvedValueOnce(jsonResponse(TIMELINE_DATA))
      .mockResolvedValueOnce(jsonResponse(EVIDENCE_DATA));

    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

    renderWorkspace();
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Evidence' })).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: 'Evidence' }));

    await waitFor(() => expect(screen.getByText('Normalized Evidence Details')).toBeInTheDocument());
    const detailSection = screen.getByRole('region', { name: /normalized evidence details/i });
    expect(within(detailSection).getByText('win-dc-262.attackrange.local')).toBeInTheDocument();
    expect(within(detailSection).getByText(/GooningMachine \(ID 001\)/)).toBeInTheDocument();
    expect(within(detailSection).getByText('User Account').nextElementSibling).toHaveTextContent('—');

    await user.click(screen.getByRole('button', { name: /expand evidence/i }));
    expect(screen.getByTestId('raw-evidence-json').textContent).toContain('"userID": "S-1-5-18"');

    await user.click(screen.getByRole('button', { name: /copy json/i }));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
  });

  it('manages Notes: create, edit with revision history, and soft-delete with confirmation', async () => {
    const noteDeleted: NoteDetail = {
      ...NOTE_UPDATED,
      is_deleted: true,
      deleted_at: '2026-12-30T01:08:00+00:00',
      deleted_by: 'lead1',
      revision_count: 3,
      history: [
        ...NOTE_UPDATED.history,
        {
          history_id: 3,
          note_id: 'NOTE-1',
          incident_id: INC_ID,
          version: 3,
          previous_content: NOTE_UPDATED.content,
          new_content: NOTE_UPDATED.content,
          edited_by: 'lead1',
          change_type: 'soft_deleted',
          changed_at: '2026-12-30T01:08:00+00:00',
        },
      ],
    };

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(INC_DETAIL))
      .mockResolvedValueOnce(jsonResponse(TIMELINE_DATA))
      .mockResolvedValueOnce(jsonResponse({ incident_id: INC_ID, items: [], total: 0, limit: 50, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse(NOTE_CREATED, 201))
      .mockResolvedValueOnce(jsonResponse({ incident_id: INC_ID, items: [NOTE_CREATED], total: 1, limit: 50, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse(NOTE_UPDATED))
      .mockResolvedValueOnce(jsonResponse({ incident_id: INC_ID, items: [NOTE_UPDATED], total: 1, limit: 50, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse(noteDeleted))
      .mockResolvedValueOnce(jsonResponse({ incident_id: INC_ID, items: [], total: 0, limit: 50, offset: 0 }));

    const user = userEvent.setup();
    renderWorkspace();
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Notes' })).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: 'Notes' }));

    await waitFor(() => expect(screen.getByText(/no investigation notes/i)).toBeInTheDocument());

    // Create note
    await user.type(screen.getByLabelText(/author \(claimed/i), 'analyst1');
    await user.type(screen.getByLabelText(/note content \*/i), 'Initial note checking TaskMgr.');
    await user.click(screen.getByRole('button', { name: /create note/i }));
    await waitFor(() => expect(screen.getByText('Note NOTE-1 created.')).toBeInTheDocument());

    // Edit note -> v2 history preserved
    await user.type(screen.getByLabelText(/editor \(claimed/i), 'analyst2');
    const editBox = screen.getByLabelText(/edit content/i);
    await user.clear(editBox);
    await user.type(editBox, 'Edited note confirming dbgcore.DLL.');
    await user.click(screen.getByRole('button', { name: /save revision/i }));
    await waitFor(() => expect(screen.getByText(/previous revision preserved/i)).toBeInTheDocument());
    expect(screen.getByText('v2')).toBeInTheDocument();
    expect(screen.getByText(/Previous: Initial note checking TaskMgr\./)).toBeInTheDocument();

    // Soft-delete requires confirmation
    await user.click(screen.getByRole('button', { name: /soft-delete note/i }));
    expect(screen.getByText(/physically erase it/i)).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText(/deleted by/i), 'lead1');
    await user.click(screen.getByRole('button', { name: /confirm soft-delete/i }));
    await waitFor(() => expect(screen.getByText(/was soft-deleted/i)).toBeInTheDocument());
    expect(fetchSpy.mock.calls[7][1]?.method).toBe('DELETE');
  });

  it('creates and updates Findings with explicit type and confidence enums', async () => {
    const updatedFinding: FindingRecord = {
      ...FINDING_REC,
      finding_type: 'confirmed_evidence',
      confidence: 'high',
    };

    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(INC_DETAIL))
      .mockResolvedValueOnce(jsonResponse(TIMELINE_DATA))
      .mockResolvedValueOnce(jsonResponse({ incident_id: INC_ID, items: [], total: 0, limit: 50, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse(FINDING_REC, 201))
      .mockResolvedValueOnce(jsonResponse({ incident_id: INC_ID, items: [FINDING_REC], total: 1, limit: 50, offset: 0 }))
      .mockResolvedValueOnce(jsonResponse(updatedFinding))
      .mockResolvedValueOnce(jsonResponse({ incident_id: INC_ID, items: [updatedFinding], total: 1, limit: 50, offset: 0 }));

    const user = userEvent.setup();
    renderWorkspace();
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Findings' })).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: 'Findings' }));

    await waitFor(() => expect(screen.getByText(/no structured findings/i)).toBeInTheDocument());
    await user.type(screen.getByLabelText(/analyst \(claimed identity\)/i), 'analyst1');
    await user.selectOptions(screen.getByLabelText(/finding type/i), 'hypothesis');
    await user.selectOptions(screen.getByLabelText(/^confidence$/i), 'medium');
    await user.type(screen.getByLabelText(/title \*/i), 'Possible TaskMgr LSASS dump');
    await user.type(screen.getByLabelText(/description \*/i), 'Call trace references dbgcore.DLL.');
    await user.click(screen.getByRole('button', { name: /record finding/i }));

    await waitFor(() => expect(screen.getByText('FIND-1')).toBeInTheDocument());
    expect(screen.getByText('Confidence: medium')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /edit finding/i }));
    await user.type(screen.getByLabelText(/updated by/i), 'lead1');
    await user.selectOptions(document.getElementById('edit-find-type')!, 'confirmed_evidence');
    await user.selectOptions(document.getElementById('edit-find-conf')!, 'high');
    await user.click(screen.getByRole('button', { name: /save finding/i }));

    await waitFor(() => expect(screen.getByText('Confidence: high')).toBeInTheDocument());
    expect(screen.getByText('confirmed evidence', { selector: '.status-badge' })).toBeInTheDocument();
  });

  it('renders read-only append-only Audit Log with zero edit/delete controls', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(INC_DETAIL))
      .mockResolvedValueOnce(jsonResponse(TIMELINE_DATA))
      .mockResolvedValueOnce(jsonResponse(AUDIT_DATA));

    const user = userEvent.setup();
    renderWorkspace();
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Audit Log' })).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: 'Audit Log' }));

    await waitFor(() => expect(screen.getByText('note_updated')).toBeInTheDocument());
    expect(screen.getByText('#1')).toBeInTheDocument();
    expect(screen.getByText(/append-only — application actions/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /edit|delete/i })).not.toBeInTheDocument();
  });
});
