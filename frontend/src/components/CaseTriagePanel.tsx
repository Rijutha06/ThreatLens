import React, { useState } from "react";
import type { CaseItem } from "../api";

interface Props {
  cases: CaseItem[];
  selectedAlertIds: string[];
  onCreateCase: (title: string, severity: string, assignee?: string) => Promise<void>;
  onUpdateCase: (caseId: string, patch: { status?: string; assignee?: string; note?: string }) => Promise<void>;
}

export const CaseTriagePanel: React.FC<Props> = ({
  cases,
  selectedAlertIds,
  onCreateCase,
  onUpdateCase,
}) => {
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("high");
  const [assignee, setAssignee] = useState("soc-analyst-1");
  const [notesDraft, setNotesDraft] = useState<Record<string, string>>({});

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!title.trim()) return;
    await onCreateCase(title.trim(), severity, assignee.trim() || undefined);
    setTitle("");
  }

  return (
    <section style={{ border: "1px solid #d1d5db", borderRadius: 8, padding: 16 }}>
      <h2 style={{ marginTop: 0 }}>Case Triage ({cases.length})</h2>

      <form onSubmit={handleCreate} style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 14 }}>
        <input
          type="text"
          placeholder="New case title..."
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          style={{ flex: 1, minWidth: 200 }}
        />
        <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <input
          type="text"
          placeholder="Assignee"
          value={assignee}
          onChange={(e) => setAssignee(e.target.value)}
          style={{ width: 140 }}
        />
        <button type="submit">Create Case ({selectedAlertIds.length} alerts)</button>
      </form>

      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {cases.map((c) => {
          const noteVal = notesDraft[c.id] || "";
          return (
            <div key={c.id} style={{ border: "1px solid #e5e7eb", borderRadius: 6, padding: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div>
                  <strong>{c.id}</strong> · {c.title} <span style={{ color: "#6b7280" }}>({c.severity})</span>
                </div>
                <select
                  value={c.status}
                  onChange={(e) => onUpdateCase(c.id, { status: e.target.value })}
                >
                  <option value="open">open</option>
                  <option value="investigating">investigating</option>
                  <option value="resolved">resolved</option>
                  <option value="closed">closed</option>
                </select>
              </div>
              <div style={{ fontSize: 12, color: "#4b5563", marginTop: 4 }}>
                Assignee: {c.assignee || "unassigned"} · Linked alerts: {c.alert_ids.join(", ") || "none"}
              </div>
              {c.notes.length > 0 && (
                <ul style={{ margin: "6px 0", paddingLeft: 18, fontSize: 13 }}>
                  {c.notes.map((n, i) => (
                    <li key={i}>{n}</li>
                  ))}
                </ul>
              )}
              <div style={{ display: "flex", gap: 6, marginTop: 8 }}>
                <input
                  type="text"
                  placeholder="Add triage note..."
                  value={noteVal}
                  onChange={(e) => setNotesDraft((prev) => ({ ...prev, [c.id]: e.target.value }))}
                  style={{ flex: 1 }}
                />
                <button
                  type="button"
                  onClick={async () => {
                    if (!noteVal.trim()) return;
                    await onUpdateCase(c.id, { note: noteVal.trim() });
                    setNotesDraft((prev) => ({ ...prev, [c.id]: "" }));
                  }}
                >
                  Add Note
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
};