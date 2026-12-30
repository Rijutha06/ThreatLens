
import React, { useEffect, useState } from "react";
import {
  threatLensApi,
  type SigmaRule,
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

function severityColor(level: string) {
  return COLORS[level.toLowerCase()] || "#9ca3af";
}

function RuleCard({ rule }: { rule: SigmaRule }) {
  const [expanded, setExpanded] = useState(false);
  const color = severityColor(rule.level);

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
          flexWrap: "wrap",
          gap: 12,
        }}
      >
        <div style={{ flex: "1 1 220px" }}>
          <h3 style={{ margin: "0 0 7px", fontSize: 16 }}>
            {rule.title}
          </h3>

          <div style={{ color: "#9ca3af", fontSize: 11 }}>
            {rule.rule_id}
          </div>
        </div>

        <span
          style={{
            color,
            background: `${color}22`,
            border: `1px solid ${color}`,
            borderRadius: 20,
            padding: "5px 11px",
            fontSize: 11,
            fontWeight: 700,
            textTransform: "uppercase",
          }}
        >
          {rule.level}
        </span>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))",
          gap: 12,
          margin: "17px 0",
        }}
      >
        <div>
          <div style={{ color: "#9ca3af", fontSize: 10 }}>
            LOG SOURCE
          </div>
          <strong style={{ fontSize: 12 }}>
            {rule.logsource?.product || "N/A"}
          </strong>
        </div>

        <div>
          <div style={{ color: "#9ca3af", fontSize: 10 }}>
            CATEGORY
          </div>
          <strong style={{ fontSize: 12 }}>
            {rule.logsource?.category || "N/A"}
          </strong>
        </div>

        <div>
          <div style={{ color: "#9ca3af", fontSize: 10 }}>
            RULE FILE
          </div>
          <strong
            style={{
              fontSize: 11,
              overflowWrap: "anywhere",
            }}
          >
            {rule.source_file}
          </strong>
        </div>
      </div>

      <div
        style={{
          borderTop: "1px solid #374151",
          paddingTop: 13,
        }}
      >
        <strong style={{ fontSize: 12 }}>
          MITRE ATT&CK Mapping
        </strong>

        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 7,
            marginTop: 9,
          }}
        >
          {rule.mitre_tags.length > 0 ? (
            rule.mitre_tags.map((tag) => (
              <span
                key={tag}
                style={{
                  background: "#312e81",
                  color: "#c4b5fd",
                  borderRadius: 6,
                  padding: "6px 9px",
                  fontSize: 10,
                }}
              >
                {tag}
              </span>
            ))
          ) : (
            <span style={{ color: "#9ca3af", fontSize: 11 }}>
              No MITRE tags available
            </span>
          )}
        </div>
      </div>

      <button
        type="button"
        onClick={() => setExpanded((value) => !value)}
        aria-expanded={expanded}
        style={{
          width: "100%",
          marginTop: 15,
          background: "#111827",
          color: "#c4b5fd",
          border: "1px solid #4b5563",
          borderRadius: 7,
          padding: "10px 12px",
          textAlign: "left",
          cursor: "pointer",
          fontSize: 12,
        }}
      >
        {expanded ? "Hide Detection Logic ▲" : "View Detection Logic ▼"}
      </button>

      {expanded && (
        <pre
          style={{
            background: "#030712",
            border: "1px solid #374151",
            borderRadius: 7,
            padding: 13,
            marginTop: 10,
            color: "#a7f3d0",
            fontSize: 11,
            lineHeight: 1.6,
            whiteSpace: "pre-wrap",
            overflowWrap: "anywhere",
            overflowX: "auto",
          }}
        >
          {JSON.stringify(rule.detection, null, 2)}
        </pre>
      )}
    </article>
  );
}

export function SigmaRulesPanel({ refreshKey = 0 }: Props) {
  const [rules, setRules] = useState<SigmaRule[]>([]);
  const [totalLoaded, setTotalLoaded] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");

  useEffect(() => {
    let active = true;

    async function loadRules() {
      try {
        setLoading(true);
        setError(null);

        const response = await threatLensApi.listSigmaRules();

        if (active) {
          setRules(response.rules);
          setTotalLoaded(response.total_loaded);
        }
      } catch (err) {
        if (active) {
          setError(
            err instanceof Error
              ? err.message
              : "Failed to load Sigma rules"
          );
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    void loadRules();

    return () => {
      active = false;
    };
  }, [refreshKey]);

  const filteredRules = rules.filter((rule) => {
    const search = searchTerm.trim().toLowerCase();

    const matchesSearch =
      !search ||
      rule.title.toLowerCase().includes(search) ||
      rule.rule_id.toLowerCase().includes(search) ||
      rule.mitre_tags.some((tag) =>
        tag.toLowerCase().includes(search)
      ) ||
      rule.source_file.toLowerCase().includes(search);

    const matchesSeverity =
      severityFilter === "all" ||
      rule.level.toLowerCase() === severityFilter;

    return matchesSearch && matchesSeverity;
  });

  const countBySeverity = (level: string) =>
    rules.filter(
      (rule) => rule.level.toLowerCase() === level
    ).length;

  const hasActiveFilters =
    searchTerm.trim() !== "" || severityFilter !== "all";

  function clearFilters() {
    setSearchTerm("");
    setSeverityFilter("all");
  }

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
          flexWrap: "wrap",
          gap: 12,
          marginBottom: 18,
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: 20 }}>
            Sigma Detection Rules Explorer
          </h2>

          <p style={{ color: "#9ca3af", fontSize: 13, marginBottom: 0 }}>
            Detection rule library, severity analysis and MITRE ATT&CK mapping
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
          {filteredRules.length} / {totalLoaded} Rules
        </span>
      </div>

      {/* Severity statistics */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(100px, 1fr))",
          gap: 10,
          marginBottom: 18,
        }}
      >
        {["critical", "high", "medium", "low"].map((level) => (
          <div
            key={level}
            style={{
              background: "#1f2937",
              border: "1px solid #374151",
              borderRadius: 8,
              padding: 12,
            }}
          >
            <div
              style={{
                color: severityColor(level),
                fontSize: 11,
                textTransform: "uppercase",
                fontWeight: 700,
              }}
            >
              {level}
            </div>

            <strong style={{ fontSize: 23 }}>
              {countBySeverity(level)}
            </strong>
          </div>
        ))}
      </div>

      {/* Search and filters */}
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: 10,
          marginBottom: 18,
        }}
      >
        <input
          type="text"
          value={searchTerm}
          onChange={(event) => setSearchTerm(event.target.value)}
          placeholder="Search rule, ID, MITRE tag or file..."
          aria-label="Search Sigma rules"
          style={{
            flex: "1 1 230px",
            minWidth: 0,
            background: "#1f2937",
            color: "#e5e7eb",
            border: "1px solid #4b5563",
            borderRadius: 7,
            padding: "10px 12px",
            fontSize: 13,
          }}
        />

        <select
          value={severityFilter}
          onChange={(event) => setSeverityFilter(event.target.value)}
          aria-label="Filter Sigma rules by severity"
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
          Loading Sigma detection rules...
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

      {!loading && !error && rules.length === 0 && (
        <div
          style={{
            textAlign: "center",
            padding: 30,
            border: "1px dashed #374151",
            borderRadius: 8,
            color: "#9ca3af",
          }}
        >
          <strong>No Sigma rules loaded</strong>
          <p style={{ fontSize: 13 }}>
            Check the backend rules directory.
          </p>
        </div>
      )}

      {!loading && !error && rules.length > 0 && filteredRules.length === 0 && (
        <div
          style={{
            textAlign: "center",
            padding: 25,
            border: "1px dashed #374151",
            borderRadius: 8,
            color: "#9ca3af",
          }}
        >
          <strong>No matching Sigma rules</strong>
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

      {!loading && !error && filteredRules.length > 0 && (
        <div style={{ display: "grid", gap: 14 }}>
          {filteredRules.map((rule) => (
            <RuleCard key={rule.rule_id} rule={rule} />
          ))}
        </div>
      )}

      <div
        style={{
          borderTop: "1px solid #374151",
          marginTop: 18,
          paddingTop: 12,
          color: "#9ca3af",
          fontSize: 11,
        }}
      >
        Rules are loaded from the backend YAML rule library.
        Detection logic is displayed directly from each loaded rule.
      </div>
    </section>
  );
}
