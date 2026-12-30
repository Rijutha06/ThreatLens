
import React, { useEffect, useState } from "react";
import {
  threatLensApi,
  type AttackChain,
  type AlertItem,
} from "../api";

interface Props {
  refreshKey?: number;
}

const COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
};

function severityColor(severity: string) {
  return COLORS[severity.toLowerCase()] || "#9ca3af";
}

function formatTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleString();
}

function getEventTitle(alert: AlertItem) {
  return alert.sigma_hits.length > 0
    ? alert.sigma_hits.map((hit) => hit.title).join(", ")
    : alert.source_type;
}

function AttackProgression({ chain }: { chain: AttackChain }) {
  const events = [...chain.alerts].sort(
    (a, b) =>
      new Date(a.timestamp).getTime() -
      new Date(b.timestamp).getTime()
  );

  return (
    <div style={{ marginTop: 18 }}>
      <div style={{ fontSize: 13, fontWeight: 700, marginBottom: 12 }}>
        ATTACK PROGRESSION
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "stretch",
          gap: 10,
          overflowX: "auto",
          paddingBottom: 8,
        }}
      >
        {events.map((alert, index) => (
          <React.Fragment key={alert.id}>
            <div
              style={{
                flex: "1 0 190px",
                maxWidth: 270,
                background: "#111827",
                border: "1px solid #374151",
                borderTop: `3px solid ${severityColor(alert.severity)}`,
                borderRadius: 9,
                padding: 13,
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  gap: 8,
                }}
              >
                <span style={{ color: "#a5b4fc", fontSize: 11 }}>
                  STAGE {index + 1}
                </span>

                <span
                  style={{
                    color: severityColor(alert.severity),
                    fontSize: 10,
                    fontWeight: 700,
                    textTransform: "uppercase",
                  }}
                >
                  {alert.severity}
                </span>
              </div>

              <h4 style={{ fontSize: 13, lineHeight: 1.5, margin: "10px 0" }}>
                {getEventTitle(alert)}
              </h4>

              <div style={{ color: "#9ca3af", fontSize: 11 }}>
                {alert.source_type}
              </div>

              <div
                style={{
                  color: "#9ca3af",
                  fontSize: 10,
                  marginTop: 9,
                  lineHeight: 1.5,
                }}
              >
                {formatTime(alert.timestamp)}
              </div>

              <div
                style={{
                  color: "#818cf8",
                  fontSize: 10,
                  marginTop: 7,
                  overflowWrap: "anywhere",
                }}
              >
                {alert.id}
              </div>
            </div>

            {index < events.length - 1 && (
              <div
                style={{
                  alignSelf: "center",
                  color: "#818cf8",
                  fontSize: 24,
                  flexShrink: 0,
                }}
              >
                →
              </div>
            )}
          </React.Fragment>
        ))}
      </div>

      {events.length === 0 && (
        <p style={{ color: "#9ca3af", fontSize: 12 }}>
          No event details available.
        </p>
      )}

      <div style={{ color: "#9ca3af", fontSize: 11, marginTop: 5 }}>
        Events are displayed chronologically. Their connection is based on
        the backend correlation result.
      </div>
    </div>
  );
}

function AttackChainCard({ chain }: { chain: AttackChain }) {
  const color = severityColor(chain.severity);

  return (
    <article
      style={{
        background: "#1f2937",
        border: "1px solid #374151",
        borderLeft: `4px solid ${color}`,
        borderRadius: 10,
        padding: 17,
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <div>
          <h3 style={{ margin: "0 0 6px", fontSize: 16 }}>
            {chain.title}
          </h3>

          <div style={{ color: "#9ca3af", fontSize: 12 }}>
            {chain.id} · Host: {chain.host}
          </div>
        </div>

        <span
          style={{
            background: `${color}22`,
            color,
            border: `1px solid ${color}`,
            padding: "5px 10px",
            borderRadius: 20,
            fontSize: 11,
            fontWeight: 700,
            textTransform: "uppercase",
          }}
        >
          {chain.severity}
        </span>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))",
          gap: 12,
          margin: "18px 0",
        }}
      >
        <div>
          <div style={{ color: "#9ca3af", fontSize: 11 }}>
            RISK SCORE
          </div>

          <strong style={{ color, fontSize: 24 }}>
            {chain.risk_score}/100
          </strong>

          <div
            style={{
              height: 5,
              background: "#374151",
              borderRadius: 5,
              marginTop: 7,
              overflow: "hidden",
            }}
          >
            <div
              style={{
                width: `${Math.max(0, Math.min(100, chain.risk_score))}%`,
                height: "100%",
                background: color,
                borderRadius: 5,
              }}
            />
          </div>
        </div>

        <div>
          <div style={{ color: "#9ca3af", fontSize: 11 }}>
            CORRELATED ALERTS
          </div>
          <strong style={{ fontSize: 24 }}>{chain.alert_count}</strong>
        </div>

        <div>
          <div style={{ color: "#9ca3af", fontSize: 11 }}>
            MITRE TECHNIQUES
          </div>
          <strong style={{ fontSize: 24 }}>
            {chain.techniques.length}
          </strong>
        </div>
      </div>

      <AttackProgression chain={chain} />

      <div
        style={{
          borderTop: "1px solid #374151",
          marginTop: 17,
          paddingTop: 14,
        }}
      >
        <strong style={{ fontSize: 13 }}>
          MITRE ATT&CK Mapping
        </strong>

        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 8,
            marginTop: 10,
          }}
        >
          {chain.techniques.map((technique) => (
            <span
              key={technique.technique_id}
              title={technique.actor_hint || technique.tactic}
              style={{
                background: "#312e81",
                color: "#c4b5fd",
                padding: "7px 10px",
                borderRadius: 6,
                fontSize: 11,
              }}
            >
              {technique.technique_id} · {technique.tactic}
            </span>
          ))}
        </div>
      </div>

      <div
        style={{
          borderTop: "1px solid #374151",
          marginTop: 14,
          paddingTop: 12,
          color: "#9ca3af",
          fontSize: 11,
          display: "flex",
          flexWrap: "wrap",
          gap: 16,
        }}
      >
        <span>First seen: {formatTime(chain.first_seen)}</span>
        <span>Last seen: {formatTime(chain.last_seen)}</span>
      </div>
    </article>
  );
}

export function AttackChainPanel({ refreshKey = 0 }: Props) {
  const [chains, setChains] = useState<AttackChain[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");

  useEffect(() => {
    let active = true;

    async function loadChains() {
      try {
        setError(null);
        const response = await threatLensApi.listAttackChains();

        if (active) {
          setChains(response.chains);
        }
      } catch (err) {
        if (active) {
          setError(
            err instanceof Error
              ? err.message
              : "Failed to load attack chains"
          );
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    void loadChains();

    return () => {
      active = false;
    };
  }, [refreshKey]);

  const filteredChains = chains.filter((chain) => {
    const search = searchTerm.trim().toLowerCase();

    const matchesSearch =
      !search ||
      chain.host.toLowerCase().includes(search) ||
      chain.id.toLowerCase().includes(search) ||
      chain.title.toLowerCase().includes(search);

    const matchesSeverity =
      severityFilter === "all" ||
      chain.severity.toLowerCase() === severityFilter;

    return matchesSearch && matchesSeverity;
  });

  function clearFilters() {
    setSearchTerm("");
    setSeverityFilter("all");
  }

  const hasActiveFilters =
    searchTerm.trim() !== "" || severityFilter !== "all";

  return (
    <section
      style={{
        background: "#111827",
        border: "1px solid #374151",
        borderRadius: 12,
        padding: 20,
        color: "#e5e7eb",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 12,
          flexWrap: "wrap",
          marginBottom: 18,
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: 20 }}>
            Attack Chain Intelligence
          </h2>

          <p style={{ color: "#9ca3af", fontSize: 13, marginBottom: 0 }}>
            Visual attack progression and MITRE ATT&CK correlation
          </p>
        </div>

        <span
          style={{
            background: "#312e81",
            color: "#c4b5fd",
            borderRadius: 20,
            padding: "6px 12px",
            fontSize: 12,
            fontWeight: 600,
          }}
        >
          {filteredChains.length} / {chains.length} Chains
        </span>
      </div>

      {/* Search and filters */}
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: 10,
          alignItems: "center",
          marginBottom: 18,
        }}
      >
        <input
          type="text"
          value={searchTerm}
          onChange={(event) => setSearchTerm(event.target.value)}
          placeholder="Search hostname, chain ID or title..."
          aria-label="Search attack chains"
          style={{
            flex: "1 1 230px",
            minWidth: 0,
            background: "#1f2937",
            color: "#e5e7eb",
            border: "1px solid #4b5563",
            borderRadius: 7,
            padding: "10px 12px",
            outline: "none",
            fontSize: 13,
          }}
        />

        <select
          value={severityFilter}
          onChange={(event) => setSeverityFilter(event.target.value)}
          aria-label="Filter attack chains by severity"
          style={{
            flex: "0 1 150px",
            background: "#1f2937",
            color: "#e5e7eb",
            border: "1px solid #4b5563",
            borderRadius: 7,
            padding: "10px 12px",
            fontSize: 13,
            cursor: "pointer",
          }}
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <button
          type="button"
          onClick={clearFilters}
          disabled={!hasActiveFilters}
          style={{
            background: hasActiveFilters ? "#374151" : "#1f2937",
            color: hasActiveFilters ? "#e5e7eb" : "#6b7280",
            border: "1px solid #4b5563",
            borderRadius: 7,
            padding: "10px 14px",
            fontSize: 12,
            cursor: hasActiveFilters ? "pointer" : "not-allowed",
          }}
        >
          Clear Filters
        </button>
      </div>

      {loading && (
        <p style={{ color: "#9ca3af" }}>
          Loading attack chains...
        </p>
      )}

      {error && (
        <div
          style={{
            background: "#450a0a",
            color: "#fecaca",
            padding: 12,
            borderRadius: 8,
            fontSize: 13,
          }}
        >
          {error}
        </div>
      )}

      {!loading && !error && chains.length === 0 && (
        <div
          style={{
            textAlign: "center",
            padding: 30,
            border: "1px dashed #374151",
            borderRadius: 8,
            color: "#9ca3af",
          }}
        >
          <div style={{ fontSize: 28, marginBottom: 8 }}>⌕</div>
          <strong>No attack chains detected</strong>
          <p style={{ fontSize: 13, marginBottom: 0 }}>
            Ingest related security events to identify attack chains.
          </p>
        </div>
      )}

      {!loading && !error && chains.length > 0 && filteredChains.length === 0 && (
        <div
          style={{
            textAlign: "center",
            padding: 25,
            border: "1px dashed #374151",
            borderRadius: 8,
            color: "#9ca3af",
          }}
        >
          <strong>No matching attack chains</strong>
          <p style={{ fontSize: 13 }}>
            Try another search term or severity filter.
          </p>

          <button
            type="button"
            onClick={clearFilters}
            style={{
              background: "#312e81",
              color: "#c4b5fd",
              border: "1px solid #6366f1",
              borderRadius: 7,
              padding: "8px 14px",
              cursor: "pointer",
            }}
          >
            Reset Filters
          </button>
        </div>
      )}

      {!loading && !error && filteredChains.length > 0 && (
        <div style={{ display: "grid", gap: 14 }}>
          {filteredChains.map((chain) => (
            <AttackChainCard key={chain.id} chain={chain} />
          ))}
        </div>
      )}
    </section>
  );
}
