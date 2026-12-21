import React from "react";
import type { AlertItem } from "../api";

interface Props {
  alerts: AlertItem[];
  selectedAlertIds: string[];
  onToggleSelect: (id: string) => void;
  severityFilter: string;
  onSeverityChange: (value: string) => void;
  hostFilter: string;
  onHostChange: (value: string) => void;
}

const badgeColor: Record<string, string> = {
  critical: "#991b1b",
  high: "#c2410c",
  medium: "#a16207",
  low: "#1d4ed8",
};

export const AlertsTable: React.FC<Props> = ({
  alerts,
  selectedAlertIds,
  onToggleSelect,
  severityFilter,
  onSeverityChange,
  hostFilter,
  onHostChange,
}) => {
  return (
    <section style={{ border: "1px solid #d1d5db", borderRadius: 8, padding: 16 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
        <h2 style={{ margin: 0 }}>Alerts & MITRE ATT&CK Enrichment ({alerts.length})</h2>
        <div style={{ display: "flex", gap: 8 }}>
          <select value={severityFilter} onChange={(e) => onSeverityChange(e.target.value)}>
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <input
            type="text"
            placeholder="Filter by host (e.g. WKSTN-04)"
            value={hostFilter}
            onChange={(e) => onHostChange(e.target.value)}
          />
        </div>
      </div>

      <div style={{ overflowX: "auto", marginTop: 12 }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
          <thead>
            <tr style={{ textAlign: "left", borderBottom: "2px solid #e5e7eb" }}>
              <th style={{ padding: 8 }}>Case</th>
              <th style={{ padding: 8 }}>Alert</th>
              <th style={{ padding: 8 }}>Severity</th>
              <th style={{ padding: 8 }}>Host / Corr Key</th>
              <th style={{ padding: 8 }}>Sigma Rules</th>
              <th style={{ padding: 8 }}>MITRE ATT&CK</th>
              <th style={{ padding: 8 }}>Burst / Score</th>
            </tr>
          </thead>
          <tbody>
            {alerts.map((alert) => (
              <tr key={alert.id} style={{ borderBottom: "1px solid #f3f4f6" }}>
                <td style={{ padding: 8 }}>
                  <input
                    type="checkbox"
                    checked={selectedAlertIds.includes(alert.id)}
                    onChange={() => onToggleSelect(alert.id)}
                  />
                </td>
                <td style={{ padding: 8 }}>
                  <strong>{alert.id}</strong>
                  <div style={{ fontSize: 12, color: "#6b7280" }}>{alert.source_type}</div>
                </td>
                <td style={{ padding: 8 }}>
                  <span
                    style={{
                      background: badgeColor[alert.severity] || "#374151",
                      color: "#fff",
                      padding: "2px 8px",
                      borderRadius: 999,
                      fontSize: 12,
                      textTransform: "uppercase",
                    }}
                  >
                    {alert.severity}
                  </span>
                </td>
                <td style={{ padding: 8 }}>
                  <div>{alert.host}</div>
                  <div style={{ fontSize: 12, color: "#6b7280" }}>{alert.correlation_key}</div>
                </td>
                <td style={{ padding: 8 }}>
                  {alert.sigma_hits.length === 0
                    ? "IOC-only"
                    : alert.sigma_hits.map((h) => h.title).join(", ")}
                </td>
                <td style={{ padding: 8 }}>
                  {alert.mitre_attack.map((m) => (
                    <div key={m.technique_id} style={{ fontSize: 12 }}>
                      <strong>{m.technique_id}</strong> · {m.tactic}
                    </div>
                  ))}
                </td>
                <td style={{ padding: 8 }}>
                  x{alert.burst_count} · {alert.confidence_score}
                </td>
              </tr>
            ))}
            {alerts.length === 0 && (
              <tr>
                <td colSpan={7} style={{ padding: 16, textAlign: "center", color: "#6b7280" }}>
                  No alerts match the current filter. Replay BOTS v2 events or sync CTI indicators.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};