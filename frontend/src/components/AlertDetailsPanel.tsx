
import React from "react";
import type { AlertItem, CaseItem } from "../api";

interface Props {
  alert: AlertItem;
  cases: CaseItem[];
  onClose: () => void;
}

const badgeColor: Record<string, string> = {
  critical: "#991b1b",
  high: "#c2410c",
  medium: "#a16207",
  low: "#1d4ed8",
};

const sectionStyle: React.CSSProperties = {
  background: "#1f2937",
  border: "1px solid #374151",
  borderRadius: 8,
  padding: 14,
  marginBottom: 12,
};

const labelStyle: React.CSSProperties = {
  color: "#9ca3af",
  fontSize: 11,
  marginBottom: 4,
};

const valueStyle: React.CSSProperties = {
  color: "#f9fafb",
  fontSize: 13,
  overflowWrap: "anywhere",
};

export const AlertDetailsPanel: React.FC<Props> = ({
  alert,
  cases,
  onClose,
}) => {
  const linkedCases = cases.filter((item) =>
    item.alert_ids.includes(alert.id)
  );

  const breakdown = alert.risk_breakdown;

  return (
    <section
      style={{
        background: "#111827",
        color: "#f9fafb",
        border: "1px solid #4b5563",
        borderRadius: 10,
        padding: 18,
        marginTop: 16,
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 12,
          flexWrap: "wrap",
          marginBottom: 16,
        }}
      >
        <div>
          <h2 style={{ margin: 0 }}>Alert Investigation</h2>
          <div style={{ color: "#9ca3af", fontSize: 12, marginTop: 5 }}>
            Detailed evidence and incident context
          </div>
        </div>

        <button type="button" onClick={onClose}>
          Close Details
        </button>
      </div>

      <div style={sectionStyle}>
        <h3 style={{ marginTop: 0 }}>Alert Overview</h3>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
            gap: 14,
          }}
        >
          <div>
            <div style={labelStyle}>Alert ID</div>
            <div style={valueStyle}>{alert.id}</div>
          </div>

          <div>
            <div style={labelStyle}>Severity</div>
            <span
              style={{
                background: badgeColor[alert.severity] || "#374151",
                padding: "3px 9px",
                borderRadius: 999,
                fontSize: 11,
                textTransform: "uppercase",
              }}
            >
              {alert.severity}
            </span>
          </div>

          <div>
            <div style={labelStyle}>Timestamp</div>
            <div style={valueStyle}>
              {new Date(alert.timestamp).toLocaleString()}
            </div>
          </div>

          <div>
            <div style={labelStyle}>Host</div>
            <div style={valueStyle}>{alert.host}</div>
          </div>

          <div>
            <div style={labelStyle}>Source Type</div>
            <div style={valueStyle}>{alert.source_type}</div>
          </div>

          <div>
            <div style={labelStyle}>Confidence Score</div>
            <div style={valueStyle}>{alert.confidence_score}/100</div>
          </div>

          <div>
            <div style={labelStyle}>Source IP</div>
            <div style={valueStyle}>{alert.src_ip || "Not available"}</div>
          </div>

          <div>
            <div style={labelStyle}>Destination IP</div>
            <div style={valueStyle}>{alert.dst_ip || "Not available"}</div>
          </div>

          <div>
            <div style={labelStyle}>Domain</div>
            <div style={valueStyle}>{alert.domain || "Not available"}</div>
          </div>

          <div>
            <div style={labelStyle}>Correlation Key</div>
            <div style={valueStyle}>{alert.correlation_key}</div>
          </div>

          <div>
            <div style={labelStyle}>Burst Count</div>
            <div style={valueStyle}>{alert.burst_count}</div>
          </div>
        </div>
      </div>

      <div style={sectionStyle}>
        <h3 style={{ marginTop: 0 }}>Risk Assessment</h3>

        <div style={{ fontSize: 28, fontWeight: 700 }}>
          {breakdown?.final_score ?? alert.confidence_score}
          <span style={{ fontSize: 13, color: "#9ca3af" }}>/100</span>
        </div>

        <div style={{ color: "#9ca3af", fontSize: 12, marginTop: 6 }}>
          Risk level:{" "}
          {(breakdown?.risk_level ?? alert.severity).toUpperCase()}
        </div>

        {breakdown ? (
          <div style={{ marginTop: 12, fontSize: 13 }}>
            <div>Base score: {breakdown.base_score}</div>
            <div>IoC bonus: +{breakdown.ioc_bonus}</div>
            <div>Burst bonus: +{breakdown.burst_bonus}</div>
            <div style={{ marginTop: 6, fontWeight: 700 }}>
              Final score: {breakdown.final_score}/100
            </div>
          </div>
        ) : (
          <div style={{ color: "#fbbf24", fontSize: 12 }}>
            Detailed risk breakdown unavailable.
          </div>
        )}
      </div>

      <div style={sectionStyle}>
        <h3 style={{ marginTop: 0 }}>Sigma Detection Evidence</h3>

        {alert.sigma_hits.length === 0 ? (
          <p style={{ color: "#9ca3af", fontSize: 13 }}>
            No Sigma rules matched this alert. It may have been generated
            through IoC detection.
          </p>
        ) : (
          alert.sigma_hits.map((hit) => (
            <div
              key={hit.rule_id}
              style={{
                borderBottom: "1px solid #374151",
                padding: "10px 0",
              }}
            >
              <strong>{hit.title}</strong>
              <div style={labelStyle}>Rule ID: {hit.rule_id}</div>
              <div style={valueStyle}>Level: {hit.level}</div>
              {hit.mitre_tags && (
                <div style={valueStyle}>
                  MITRE tags: {hit.mitre_tags.join(", ")}
                </div>
              )}
            </div>
          ))
        )}
      </div>

      <div style={sectionStyle}>
        <h3 style={{ marginTop: 0 }}>Threat Intelligence Matches</h3>

        {alert.ioc_hits.length === 0 ? (
          <p style={{ color: "#9ca3af", fontSize: 13 }}>
            No threat intelligence indicators matched this alert.
          </p>
        ) : (
          alert.ioc_hits.map((ioc) => (
            <div
              key={ioc.id}
              style={{
                borderBottom: "1px solid #374151",
                padding: "10px 0",
              }}
            >
              <strong>{ioc.value}</strong>
              <div style={labelStyle}>Indicator ID: {ioc.id}</div>
              <div style={valueStyle}>Type: {ioc.type}</div>
              <div style={valueStyle}>Confidence: {ioc.confidence}</div>
              <div style={valueStyle}>Source: {ioc.source}</div>
              {ioc.stix_id && (
                <div style={valueStyle}>STIX ID: {ioc.stix_id}</div>
              )}
            </div>
          ))
        )}
      </div>

      <div style={sectionStyle}>
        <h3 style={{ marginTop: 0 }}>MITRE ATT&CK Techniques</h3>

        {alert.mitre_attack.length === 0 ? (
          <p style={{ color: "#9ca3af", fontSize: 13 }}>
            No MITRE ATT&CK techniques mapped.
          </p>
        ) : (
          alert.mitre_attack.map((technique) => (
            <div
              key={technique.technique_id}
              style={{ padding: "8px 0" }}
            >
              <strong>{technique.technique_id}</strong>
              <div style={valueStyle}>Tactic: {technique.tactic}</div>
              {technique.actor_hint && (
                <div style={valueStyle}>
                  Actor hint: {technique.actor_hint}
                </div>
              )}
            </div>
          ))
        )}
      </div>

      <div style={sectionStyle}>
        <h3 style={{ marginTop: 0 }}>
          Related Incident Cases ({linkedCases.length})
        </h3>

        {linkedCases.length === 0 ? (
          <p style={{ color: "#9ca3af", fontSize: 13 }}>
            This alert is not linked to an incident case yet.
          </p>
        ) : (
          linkedCases.map((item) => (
            <div
              key={item.id}
              style={{
                borderBottom: "1px solid #374151",
                padding: "10px 0",
              }}
            >
              <strong>{item.title}</strong>
              <div style={labelStyle}>Case ID: {item.id}</div>
              <div style={valueStyle}>Severity: {item.severity}</div>
              <div style={valueStyle}>Status: {item.status}</div>
              <div style={valueStyle}>
                Assignee: {item.assignee || "Unassigned"}
              </div>

              <div style={{ marginTop: 10 }}>
                <strong style={{ fontSize: 12 }}>Investigation Notes</strong>

                {item.notes.length === 0 ? (
                  <div style={labelStyle}>No notes added yet.</div>
                ) : (
                  item.notes.map((note, index) => (
                    <div
                      key={`${item.id}-${index}`}
                      style={{
                        background: "#111827",
                        padding: 9,
                        borderRadius: 5,
                        marginTop: 6,
                        fontSize: 12,
                        overflowWrap: "anywhere",
                      }}
                    >
                      {note}
                    </div>
                  ))
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </section>
  );
};
