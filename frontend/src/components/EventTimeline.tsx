
import React from "react";
import type { AlertItem, CaseItem } from "../api";

interface Props {
  alerts: AlertItem[];
  cases: CaseItem[];
}

const severityColor: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
};

export const EventTimeline: React.FC<Props> = ({
  alerts,
  cases,
}) => {
  const sortedAlerts = [...alerts].sort(
    (a, b) =>
      new Date(a.timestamp).getTime() -
      new Date(b.timestamp).getTime()
  );

  return (
    <section
      style={{
        background: "#111827",
        border: "1px solid #374151",
        borderRadius: 8,
        padding: 18,
        color: "#f9fafb",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 10,
        }}
      >
        <div>
          <h2 style={{ margin: 0 }}>Security Event Timeline</h2>
          <p style={{ color: "#9ca3af", fontSize: 12, marginTop: 5 }}>
            Chronological view of detected security alerts and evidence
          </p>
        </div>

        <span
          style={{
            background: "#1e3a8a",
            color: "#bfdbfe",
            borderRadius: 20,
            padding: "5px 12px",
            fontSize: 12,
          }}
        >
          {sortedAlerts.length} Events
        </span>
      </div>

      {sortedAlerts.length === 0 ? (
        <div
          style={{
            textAlign: "center",
            padding: 30,
            color: "#9ca3af",
          }}
        >
          No security events available.
          <div style={{ fontSize: 12, marginTop: 8 }}>
            Ingest security logs to populate the timeline.
          </div>
        </div>
      ) : (
        <div style={{ marginTop: 22, paddingLeft: 8 }}>
          {sortedAlerts.map((alert, index) => {
            const linkedCases = cases.filter((item) =>
              item.alert_ids.includes(alert.id)
            );

            const color =
              severityColor[alert.severity] || "#6b7280";

            return (
              <div
                key={alert.id}
                style={{
                  display: "grid",
                  gridTemplateColumns: "22px minmax(0, 1fr)",
                  gap: 12,
                  minHeight: 125,
                }}
              >
                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    alignItems: "center",
                  }}
                >
                  <div
                    style={{
                      width: 13,
                      height: 13,
                      borderRadius: "50%",
                      background: color,
                      border: `3px solid ${color}44`,
                      boxSizing: "content-box",
                    }}
                  />

                  {index !== sortedAlerts.length - 1 && (
                    <div
                      style={{
                        width: 2,
                        flex: 1,
                        minHeight: 90,
                        background: "#374151",
                      }}
                    />
                  )}
                </div>

                <div
                  style={{
                    background: "#1f2937",
                    border: "1px solid #374151",
                    borderLeft: `3px solid ${color}`,
                    borderRadius: 7,
                    padding: 13,
                    marginBottom: 14,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 10,
                      flexWrap: "wrap",
                    }}
                  >
                    <strong style={{ fontSize: 14 }}>
                      {alert.id}
                    </strong>

                    <span
                      style={{
                        color,
                        fontSize: 10,
                        fontWeight: 700,
                        textTransform: "uppercase",
                      }}
                    >
                      {alert.severity}
                    </span>
                  </div>

                  <div
                    style={{
                      color: "#9ca3af",
                      fontSize: 11,
                      marginTop: 5,
                    }}
                  >
                    {new Date(alert.timestamp).toLocaleString()}
                  </div>

                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns:
                        "repeat(auto-fit, minmax(150px, 1fr))",
                      gap: 12,
                      marginTop: 13,
                    }}
                  >
                    <div>
                      <div style={{ color: "#9ca3af", fontSize: 10 }}>
                        HOST
                      </div>
                      <div style={{ fontSize: 12 }}>
                        {alert.host}
                      </div>
                    </div>

                    <div>
                      <div style={{ color: "#9ca3af", fontSize: 10 }}>
                        SOURCE
                      </div>
                      <div style={{ fontSize: 12 }}>
                        {alert.source_type}
                      </div>
                    </div>

                    <div>
                      <div style={{ color: "#9ca3af", fontSize: 10 }}>
                        RISK SCORE
                      </div>
                      <div style={{ fontSize: 12 }}>
                        {alert.risk_breakdown?.final_score ??
                          alert.confidence_score}
                        /100
                      </div>
                    </div>
                  </div>

                  {alert.sigma_hits.length > 0 && (
                    <div style={{ marginTop: 12 }}>
                      <div
                        style={{
                          color: "#9ca3af",
                          fontSize: 10,
                          marginBottom: 5,
                        }}
                      >
                        DETECTION RULES
                      </div>

                      {alert.sigma_hits.map((hit) => (
                        <div
                          key={hit.rule_id}
                          style={{ fontSize: 12, marginBottom: 4 }}
                        >
                          <span style={{ color: "#c4b5fd" }}>
                            {hit.rule_id}
                          </span>
                          {" — "}
                          {hit.title}
                        </div>
                      ))}
                    </div>
                  )}

                  {alert.ioc_hits.length > 0 && (
                    <div style={{ marginTop: 12 }}>
                      <div
                        style={{
                          color: "#9ca3af",
                          fontSize: 10,
                          marginBottom: 5,
                        }}
                      >
                        THREAT INTELLIGENCE MATCHES
                      </div>

                      {alert.ioc_hits.map((ioc) => (
                        <div
                          key={ioc.id}
                          style={{
                            fontSize: 12,
                            color: "#fca5a5",
                            marginBottom: 4,
                          }}
                        >
                          {ioc.type}: {ioc.value}
                        </div>
                      ))}
                    </div>
                  )}

                  {alert.mitre_attack.length > 0 && (
                    <div style={{ marginTop: 12 }}>
                      <div
                        style={{
                          color: "#9ca3af",
                          fontSize: 10,
                          marginBottom: 5,
                        }}
                      >
                        MITRE ATT&CK
                      </div>

                      {alert.mitre_attack.map((technique) => (
                        <span
                          key={technique.technique_id}
                          style={{
                            display: "inline-block",
                            background: "#312e81",
                            color: "#c7d2fe",
                            padding: "4px 7px",
                            borderRadius: 4,
                            fontSize: 11,
                            marginRight: 5,
                            marginBottom: 5,
                          }}
                        >
                          {technique.technique_id}
                        </span>
                      ))}
                    </div>
                  )}

                  {linkedCases.length > 0 && (
                    <div
                      style={{
                        marginTop: 12,
                        borderTop: "1px solid #374151",
                        paddingTop: 10,
                      }}
                    >
                      <div
                        style={{
                          color: "#9ca3af",
                          fontSize: 10,
                          marginBottom: 5,
                        }}
                      >
                        LINKED INCIDENT CASES
                      </div>

                      {linkedCases.map((item) => (
                        <div
                          key={item.id}
                          style={{ fontSize: 12, marginBottom: 4 }}
                        >
                          <strong>{item.id}</strong>
                          {" — "}
                          {item.title}
                          <span style={{ color: "#a5b4fc" }}>
                            {" "}({item.status})
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
