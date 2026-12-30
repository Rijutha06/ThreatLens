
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
  onViewDetails: (alert: AlertItem) => void;
}

const badgeColor: Record<string, string> = {
  critical: "#991b1b",
  high: "#c2410c",
  medium: "#a16207",
  low: "#1d4ed8",
};

function getRiskLevel(score: number) {
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 40) return "medium";
  return "low";
}

export const AlertsTable: React.FC<Props> = ({
  alerts,
  selectedAlertIds,
  onToggleSelect,
  severityFilter,
  onSeverityChange,
  hostFilter,
  onHostChange,
  onViewDetails,
}) => {
  return (
    <section
      style={{
        border: "1px solid #374151",
        borderRadius: 8,
        padding: 16,
        background: "#111827",
        color: "#f9fafb",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <h2 style={{ margin: 0 }}>
          Alerts & MITRE ATT&CK Enrichment ({alerts.length})
        </h2>

        <div style={{ display: "flex", gap: 8 }}>
          <select
            value={severityFilter}
            onChange={(e) => onSeverityChange(e.target.value)}
          >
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

      <div style={{ overflowX: "auto", marginTop: 16 }}>
        <table
          style={{
            width: "100%",
            borderCollapse: "collapse",
            fontSize: 13,
            minWidth: 1000,
          }}
        >
          <thead>
            <tr
              style={{
                textAlign: "left",
                borderBottom: "2px solid #374151",
                color: "#9ca3af",
              }}
            >
              <th style={{ padding: 10 }}>Case</th>
              <th style={{ padding: 10 }}>Alert</th>
              <th style={{ padding: 10 }}>Severity</th>
              <th style={{ padding: 10 }}>Host / Corr Key</th>
              <th style={{ padding: 10 }}>Sigma Rules</th>
              <th style={{ padding: 10 }}>MITRE ATT&CK</th>
              <th style={{ padding: 10 }}>Risk Assessment</th>
              <th style={{ padding: 10 }}>Investigation</th>
            </tr>
          </thead>

          <tbody>
            {alerts.map((alert) => {
              const breakdown = alert.risk_breakdown;

              const score = Math.max(
                0,
                Math.min(
                  100,
                  Math.round(
                    breakdown?.final_score ?? alert.confidence_score
                  )
                )
              );

              const riskLevel =
                breakdown?.risk_level ?? getRiskLevel(score);

              return (
                <tr
                  key={alert.id}
                  style={{ borderBottom: "1px solid #374151" }}
                >
                  <td style={{ padding: 10 }}>
                    <input
                      type="checkbox"
                      checked={selectedAlertIds.includes(alert.id)}
                      onChange={() => onToggleSelect(alert.id)}
                    />
                  </td>

                  <td style={{ padding: 10 }}>
                    <strong>{alert.id}</strong>
                    <div style={{ fontSize: 11, color: "#9ca3af" }}>
                      {alert.source_type}
                    </div>
                  </td>

                  <td style={{ padding: 10 }}>
                    <span
                      style={{
                        background:
                          badgeColor[alert.severity] || "#374151",
                        color: "#fff",
                        padding: "3px 9px",
                        borderRadius: 999,
                        fontSize: 11,
                        textTransform: "uppercase",
                      }}
                    >
                      {alert.severity}
                    </span>
                  </td>

                  <td style={{ padding: 10 }}>
                    <div>{alert.host}</div>
                    <div style={{ fontSize: 11, color: "#9ca3af" }}>
                      {alert.correlation_key}
                    </div>
                  </td>

                  <td style={{ padding: 10 }}>
                    {alert.sigma_hits.length === 0
                      ? "IOC-only"
                      : alert.sigma_hits
                          .map((hit) => hit.title)
                          .join(", ")}
                  </td>

                  <td style={{ padding: 10 }}>
                    {alert.mitre_attack.map((mitre) => (
                      <div
                        key={mitre.technique_id}
                        style={{ fontSize: 12, marginBottom: 4 }}
                      >
                        <strong>{mitre.technique_id}</strong>
                        {" · "}
                        {mitre.tactic}
                      </div>
                    ))}
                  </td>

                  <td style={{ padding: 10, minWidth: 210 }}>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 8,
                        marginBottom: 8,
                        flexWrap: "wrap",
                      }}
                    >
                      <strong style={{ fontSize: 20 }}>
                        {score}
                      </strong>

                      <span style={{ color: "#9ca3af", fontSize: 11 }}>
                        / 100
                      </span>

                      <span
                        style={{
                          background:
                            badgeColor[riskLevel] || "#374151",
                          color: "#fff",
                          padding: "3px 8px",
                          borderRadius: 999,
                          fontSize: 10,
                          textTransform: "uppercase",
                        }}
                      >
                        {riskLevel}
                      </span>
                    </div>

                    <div
                      style={{
                        height: 6,
                        background: "#374151",
                        borderRadius: 999,
                        overflow: "hidden",
                        marginBottom: 10,
                      }}
                    >
                      <div
                        style={{
                          width: `${score}%`,
                          height: "100%",
                          background:
                            badgeColor[riskLevel] || "#374151",
                          borderRadius: 999,
                        }}
                      />
                    </div>

                    {breakdown ? (
                      <div
                        style={{
                          background: "#1f2937",
                          border: "1px solid #374151",
                          borderRadius: 6,
                          padding: 9,
                          fontSize: 11,
                        }}
                      >
                        <div
                          style={{
                            color: "#9ca3af",
                            marginBottom: 7,
                            fontWeight: 600,
                          }}
                        >
                          BACKEND RISK BREAKDOWN
                        </div>

                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            marginBottom: 5,
                          }}
                        >
                          <span>Base score</span>
                          <strong>{breakdown.base_score}</strong>
                        </div>

                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            marginBottom: 5,
                          }}
                        >
                          <span>IoC bonus</span>
                          <strong style={{ color: "#34d399" }}>
                            +{breakdown.ioc_bonus}
                          </strong>
                        </div>

                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            marginBottom: 7,
                          }}
                        >
                          <span>Burst bonus</span>
                          <strong style={{ color: "#34d399" }}>
                            +{breakdown.burst_bonus}
                          </strong>
                        </div>

                        <div
                          style={{
                            borderTop: "1px solid #4b5563",
                            paddingTop: 7,
                            display: "flex",
                            justifyContent: "space-between",
                          }}
                        >
                          <strong>Final score</strong>
                          <strong>{breakdown.final_score}/100</strong>
                        </div>
                      </div>
                    ) : (
                      <div
                        style={{ fontSize: 11, color: "#fbbf24" }}
                      >
                        Detailed backend breakdown unavailable.
                      </div>
                    )}
                  </td>

                  <td style={{ padding: 10 }}>
                    <button
                      type="button"
                      onClick={() => onViewDetails(alert)}
                      style={{
                        background: "#4338ca",
                        color: "#fff",
                        border: "none",
                        padding: "8px 11px",
                        borderRadius: 6,
                        cursor: "pointer",
                        whiteSpace: "nowrap",
                      }}
                    >
                      View Details
                    </button>
                  </td>
                </tr>
              );
            })}

            {alerts.length === 0 && (
              <tr>
                <td
                  colSpan={8}
                  style={{
                    padding: 20,
                    textAlign: "center",
                    color: "#9ca3af",
                  }}
                >
                  No alerts match the current filter. Replay BOTS v2
                  events or sync CTI indicators.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
