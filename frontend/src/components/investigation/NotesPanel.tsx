import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { formatUtcTimestamp } from '../../api/alerts';
import { ApiError } from '../../api/client';
import {
  createIncidentNote,
  fetchIncidentNotes,
  fetchNoteDetail,
  softDeleteIncidentNote,
  updateIncidentNote,
} from '../../api/investigation';
import type { NoteDetail, NoteListResponse } from '../../api/types';
import { StatusBadge } from '../StatusBadge';

interface NotesPanelProps {
  apiKey: string;
  incidentId: string;
}

export function NotesPanel({ apiKey, incidentId }: NotesPanelProps) {
  const [includeDeleted, setIncludeDeleted] = useState(false);
  const [data, setData] = useState<NoteListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Create form
  const [author, setAuthor] = useState('');
  const [content, setContent] = useState('');
  const [creating, setCreating] = useState(false);
  const [formMsg, setFormMsg] = useState<string | null>(null);
  const [formErr, setFormErr] = useState<string | null>(null);

  // Active detail / history / edit / soft-delete
  const [activeNote, setActiveNote] = useState<NoteDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [editor, setEditor] = useState('');
  const [editContent, setEditContent] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deletedBy, setDeletedBy] = useState('');
  const [deleting, setDeleting] = useState(false);

  const loadNotes = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await fetchIncidentNotes(
          apiKey,
          incidentId,
          { limit: 50, offset: 0, includeDeleted },
          signal,
        );
        setData(res);
      } catch (err) {
        if (signal?.aborted) return;
        setData(null);
        setErrorMsg(err instanceof ApiError ? err.detail ?? err.message : 'Unable to load notes.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [apiKey, incidentId, includeDeleted],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadNotes(controller.signal);
    return () => controller.abort();
  }, [loadNotes]);

  async function openNote(noteId: string) {
    setDetailLoading(true);
    setFormErr(null);
    setFormMsg(null);
    setConfirmDelete(false);
    try {
      const detail = await fetchNoteDetail(apiKey, incidentId, noteId);
      setActiveNote(detail);
      setEditContent(detail.content);
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.detail ?? err.message : 'Unable to load note detail.');
    } finally {
      setDetailLoading(false);
    }
  }

  async function handleCreateNote(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (creating) return;
    setFormErr(null);
    setFormMsg(null);
    if (!author.trim()) {
      setFormErr('Author (claimed analyst identity) is required.');
      return;
    }
    if (!content.trim()) {
      setFormErr('Note content cannot be empty.');
      return;
    }
    setCreating(true);
    try {
      const created = await createIncidentNote(apiKey, incidentId, {
        author: author.trim(),
        content: content.trim(),
      });
      setContent('');
      setActiveNote(created);
      setEditContent(created.content);
      setFormMsg(`Note ${created.note_id} created.`);
      await loadNotes();
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.detail ?? err.message : 'Unable to create note.');
    } finally {
      setCreating(false);
    }
  }

  async function handleSaveEdit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!activeNote || savingEdit) return;
    setFormErr(null);
    setFormMsg(null);
    if (!editor.trim()) {
      setFormErr('Editor (claimed analyst identity) is required.');
      return;
    }
    if (!editContent.trim()) {
      setFormErr('Note content cannot be empty.');
      return;
    }
    setSavingEdit(true);
    try {
      const updated = await updateIncidentNote(apiKey, incidentId, activeNote.note_id, {
        editor: editor.trim(),
        content: editContent.trim(),
      });
      setActiveNote(updated);
      setEditContent(updated.content);
      setFormMsg(`Updated ${updated.note_id} — previous revision preserved in history.`);
      await loadNotes();
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.detail ?? err.message : 'Unable to update note.');
    } finally {
      setSavingEdit(false);
    }
  }

  async function handleConfirmSoftDelete() {
    if (!activeNote || deleting) return;
    setFormErr(null);
    setFormMsg(null);
    if (!deletedBy.trim()) {
      setFormErr('Deleted By (claimed analyst identity) is required.');
      return;
    }
    setDeleting(true);
    try {
      const deleted = await softDeleteIncidentNote(
        apiKey,
        incidentId,
        activeNote.note_id,
        deletedBy.trim(),
      );
      setActiveNote(deleted);
      setConfirmDelete(false);
      setFormMsg(`Note ${deleted.note_id} was soft-deleted. Its content and revision history remain preserved.`);
      await loadNotes();
    } catch (err) {
      setFormErr(err instanceof ApiError ? err.detail ?? err.message : 'Unable to soft-delete note.');
    } finally {
      setDeleting(false);
    }
  }

  const items = data?.items ?? [];

  return (
    <div>
      {/* Create Note */}
      <section className="card" style={{ marginBottom: 16 }} aria-labelledby="create-note-heading">
        <div className="card-header">
          <h3 id="create-note-heading" className="card-title">
            Add Investigation Note
          </h3>
        </div>
        <form onSubmit={handleCreateNote}>
          <div className="filter-field" style={{ maxWidth: 280, marginBottom: 10 }}>
            <label htmlFor="note-author">Author (Claimed Analyst Identity) *</label>
            <input
              id="note-author"
              className="filter-input"
              type="text"
              maxLength={100}
              placeholder="e.g. analyst1"
              disabled={creating}
              value={author}
              onChange={(e) => setAuthor(e.target.value)}
            />
          </div>
          <div className="filter-field" style={{ marginBottom: 10 }}>
            <label htmlFor="note-content">Note Content *</label>
            <textarea
              id="note-content"
              className="filter-textarea"
              maxLength={8000}
              placeholder="Document observations, checks performed, or analyst reasoning..."
              disabled={creating}
              value={content}
              onChange={(e) => setContent(e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={creating}>
            {creating ? 'Saving…' : 'Create Note'}
          </button>
          <p className="note-callout">
            Author attribution is claimed (not independently verified by <code>X-API-Key</code>). Once created, the original author cannot be overwritten.
          </p>
        </form>
      </section>

      {formErr ? <div className="inline-error" role="alert" style={{ marginBottom: 12 }}>{formErr}</div> : null}
      {formMsg ? <div className="inline-success" role="status" style={{ marginBottom: 12 }}>{formMsg}</div> : null}
      {errorMsg ? <div className="inline-error" role="alert" style={{ marginBottom: 12 }}>{errorMsg}</div> : null}

      <div className="detail-grid">
        {/* Notes List */}
        <section aria-labelledby="notes-list-heading">
          <div className="card-header">
            <h3 id="notes-list-heading" className="card-title">
              Notes ({data?.total ?? 0})
            </h3>
            <label className="auto-refresh-label">
              <input
                type="checkbox"
                checked={includeDeleted}
                onChange={(e) => setIncludeDeleted(e.target.checked)}
              />
              Show soft-deleted
            </label>
          </div>

          {loading && !data ? (
            <div className="card empty-state" role="status">Loading notes…</div>
          ) : items.length === 0 ? (
            <div className="card empty-state">No investigation notes recorded yet.</div>
          ) : (
            items.map((n) => (
              <article key={n.note_id} className={`note-card${n.is_deleted ? ' deleted' : ''}`}>
                <div className="card-header" style={{ marginBottom: 4 }}>
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    {n.note_id} • rev {n.revision_count}
                  </span>
                  {n.is_deleted ? <StatusBadge tone="neutral" label="Soft-Deleted" /> : null}
                </div>
                <p className="note-content">
                  {n.content.length > 180 ? `${n.content.slice(0, 180)}…` : n.content}
                </p>
                <div className="timeline-meta" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
                  <span>
                    Author (claimed): <strong className="mono">{n.author}</strong> •{' '}
                    {formatUtcTimestamp(n.updated_at)}
                  </span>
                  <button type="button" className="btn" onClick={() => void openNote(n.note_id)}>
                    {activeNote?.note_id === n.note_id ? 'Viewing' : 'Open & History'}
                  </button>
                </div>
              </article>
            ))
          )}
        </section>

        {/* Active Note Detail & Revision History */}
        <section aria-labelledby="note-detail-heading">
          <div className="card">
            <div className="card-header">
              <h3 id="note-detail-heading" className="card-title">
                Note Detail &amp; Revision History
              </h3>
              {activeNote?.is_deleted ? <StatusBadge tone="neutral" label="Soft-Deleted" /> : null}
            </div>

            {detailLoading ? (
              <p className="helper-text">Loading note revision history…</p>
            ) : !activeNote ? (
              <p className="helper-text">Select a note to inspect its full content, edit it, or review previous revisions.</p>
            ) : (
              <div>
                <dl className="kv-list-left" style={{ marginBottom: 12 }}>
                  <dt>Note ID</dt>
                  <dd className="mono">{activeNote.note_id}</dd>
                  <dt>Original Author</dt>
                  <dd className="mono">{activeNote.author} (claimed, immutable)</dd>
                  <dt>Created At</dt>
                  <dd className="mono">{formatUtcTimestamp(activeNote.created_at)}</dd>
                  <dt>Updated At</dt>
                  <dd className="mono">{formatUtcTimestamp(activeNote.updated_at)}</dd>
                  {activeNote.is_deleted ? (
                    <>
                      <dt>Soft-Deleted</dt>
                      <dd className="mono">
                        {formatUtcTimestamp(activeNote.deleted_at)} by {activeNote.deleted_by ?? '—'}
                      </dd>
                    </>
                  ) : null}
                </dl>

                {!activeNote.is_deleted ? (
                  <form onSubmit={handleSaveEdit} style={{ marginBottom: 16 }}>
                    <div className="filter-field" style={{ marginBottom: 8 }}>
                      <label htmlFor="note-editor">Editor (Claimed Analyst Identity) *</label>
                      <input
                        id="note-editor"
                        className="filter-input"
                        type="text"
                        maxLength={100}
                        placeholder="e.g. analyst2"
                        disabled={savingEdit}
                        value={editor}
                        onChange={(e) => setEditor(e.target.value)}
                      />
                    </div>
                    <div className="filter-field" style={{ marginBottom: 8 }}>
                      <label htmlFor="note-edit-content">Edit Content (preserves previous revision)</label>
                      <textarea
                        id="note-edit-content"
                        className="filter-textarea"
                        maxLength={8000}
                        disabled={savingEdit}
                        value={editContent}
                        onChange={(e) => setEditContent(e.target.value)}
                      />
                    </div>
                    <div className="toolbar">
                      <button type="submit" className="btn btn-primary" disabled={savingEdit}>
                        {savingEdit ? 'Saving…' : 'Save Revision'}
                      </button>
                      {!confirmDelete ? (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => setConfirmDelete(true)}
                        >
                          Soft-Delete Note
                        </button>
                      ) : null}
                    </div>

                    {confirmDelete ? (
                      <div className="confirm-box" role="region" aria-label="Confirm soft delete">
                        <div>
                          Soft-delete hides this note from the default list, but does{' '}
                          <strong>not</strong> physically erase it — its content and revision history remain preserved.
                        </div>
                        <input
                          className="filter-input"
                          style={{ marginTop: 8, width: '100%' }}
                          type="text"
                          placeholder="Deleted by (claimed analyst identity)"
                          value={deletedBy}
                          onChange={(e) => setDeletedBy(e.target.value)}
                        />
                        <div className="confirm-actions">
                          <button
                            type="button"
                            className="btn btn-primary"
                            disabled={deleting}
                            onClick={() => void handleConfirmSoftDelete()}
                          >
                            {deleting ? 'Deleting…' : 'Confirm Soft-Delete'}
                          </button>
                          <button
                            type="button"
                            className="btn"
                            disabled={deleting}
                            onClick={() => setConfirmDelete(false)}
                          >
                            Cancel
                          </button>
                        </div>
                      </div>
                    ) : null}
                  </form>
                ) : (
                  <p className="note-callout" style={{ marginBottom: 14 }}>
                    This note is soft-deleted and read-only. Backend does not support undeleting notes.
                  </p>
                )}

                <h4 className="card-title" style={{ marginBottom: 6 }}>
                  Revision History ({activeNote.history.length})
                </h4>
                <p className="note-callout" style={{ marginTop: 0 }}>
                  Note: backend revision history stores version, change type, editor, timestamp, and content (no separate change-reason field).
                </p>
                {activeNote.history.map((h) => {
                  const isLatest = h.version === activeNote.history[activeNote.history.length - 1]?.version;
                  return (
                    <div
                      key={h.history_id}
                      className={`revision-item${isLatest ? ' current' : ''}`}
                    >
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                        <strong className="mono">v{h.version}</strong>
                        <StatusBadge
                          tone={isLatest ? 'ok' : 'neutral'}
                          label={isLatest ? `${h.change_type} (current)` : h.change_type}
                        />
                        <span className="muted-cell">
                          by <span className="mono">{h.edited_by}</span> • {formatUtcTimestamp(h.changed_at)}
                        </span>
                      </div>
                      {h.previous_content !== null && h.previous_content !== h.new_content ? (
                        <div className="muted-cell" style={{ marginTop: 4 }}>
                          Previous: {h.previous_content}
                        </div>
                      ) : null}
                      <div style={{ marginTop: 4, whiteSpace: 'pre-wrap' }}>{h.new_content}</div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
