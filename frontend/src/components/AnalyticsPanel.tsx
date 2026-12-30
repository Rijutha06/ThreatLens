
import React, { useMemo } from "react";
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
} from "recharts";

import type { AlertItem, CaseItem } from "../api";

interface AnalyticsPanelProps {
  alerts: AlertItem[];
  cases: CaseItem[];
}

const COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
};

export function AnalyticsPanel({ alerts, cases }: AnalyticsPanelProps) {
  const severityData = useMemo(() => {
    const levels = ["critical", "high", "medium", "low"];

    return levels.map((level) => ({
      name: level.toUpperCase(),
      value: alerts.filter(
        (alert) => alert.severity.toLowerCase() === level
      ).length,
      color: COLORS[level],
    }));
  }, [alerts]);

  const activityData = useMemo(() => {
    const grouped: Record<string, number> = {};

    alerts.forEach((alert) => {
      const date = new Date(alert.timestamp);

      if (!Number.isNaN(date.getTime())) {
        const label = date.toLocaleDateString("en-IN", {
          day: "2-digit",
          month: "short",
        });

        grouped[label] = (grouped[label] || 0) + 1;
      }
    });

    return Object.entries(grouped).map(([date, count]) => ({
      date,
      alerts: count,
    }));
  }, [alerts]);

  const caseStats = useMemo(() => {
    return {
      open: cases.filter((item) => item.status === "open").length,
      investigating: cases.filter(
        (item) => item.status === "investigating"
      ).length,
      resolved: cases.filter(
        (item) => item.status === "resolved"
      ).length,
      closed: cases.filter(
        (item) => item.status === "closed"
      ).length,
    };
  }, [cases]);

  const criticalCount = severityData.find(
    (item) => item.name === "CRITICAL"
  )?.value ?? 0;

  const highCount = severityData.find(
    (item) => item.name === "HIGH"
  )?.value ?? 0;

  const cardStyle: React.CSSProperties = {
    background: "#111827",
    border: "1px solid #263247",
    borderRadius: 12,
    padding: 18,
  };

  const mutedStyle: React.CSSProperties = {
    color: "#94a3b8",
    fontSize: 13,
  };

  return (
    <section style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ marginBottom: 5 }}>Security Analytics</h2>
        <p style={mutedStyle}>
          Real-time overview of detected security activity and incidents.
        </p>
      </div>

      {/* Summary cards */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
          gap: 14,
        }}
      >
        <div style={cardStyle}>
          <p style={mutedStyle}>Total Alerts</p>
          <h2 style={{ fontSize: 30, margin: "8px 0" }}>
            {alerts.length}
          </h2>
          <span style={mutedStyle}>Detected events</span>
        </div>

        <div style={cardStyle}>
          <p style={mutedStyle}>Critical Alerts</p>
          <h2 style={{ color: "#ef4444", fontSize: 30, margin: "8px 0" }}>
            {criticalCount}
          </h2>
          <span style={mutedStyle}>Critical severity</span>
        </div>

        <div style={cardStyle}>
          <p style={mutedStyle}>High Alerts</p>
          <h2 style={{ color: "#f97316", fontSize: 30, margin: "8px 0" }}>
            {highCount}
          </h2>
          <span style={mutedStyle}>High severity</span>
        </div>

        <div style={cardStyle}>
          <p style={mutedStyle}>Total Incidents</p>
          <h2 style={{ color: "#a78bfa", fontSize: 30, margin: "8px 0" }}>
            {cases.length}
          </h2>
          <span style={mutedStyle}>Tracked cases</span>
        </div>
      </div>

      {/* Charts */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
          gap: 16,
        }}
      >
        <div style={cardStyle}>
          <h3>Alert Severity Distribution</h3>

          {alerts.length === 0 ? (
            <p style={mutedStyle}>No alert data available yet.</p>
          ) : (
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie
                  data={severityData.filter((item) => item.value > 0)}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={85}
                  label
                >
                  {severityData
                    .filter((item) => item.value > 0)
                    .map((item) => (
                      <Cell key={item.name} fill={item.color} />
                    ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: "#172033",
                    border: "1px solid #334155",
                    borderRadius: 8,
                    color: "#fff",
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        <div style={cardStyle}>
          <h3>Alert Activity by Date</h3>

          {activityData.length === 0 ? (
            <p style={mutedStyle}>No activity data available yet.</p>
          ) : (
            <ResponsiveContainer width="100%" height={250}>
              <BarChart data={activityData}>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#263247"
                />
                <XAxis dataKey="date" stroke="#94a3b8" />
                <YAxis allowDecimals={false} stroke="#94a3b8" />
                <Tooltip
                  contentStyle={{
                    background: "#172033",
                    border: "1px solid #334155",
                    borderRadius: 8,
                    color: "#fff",
                  }}
                />
                <Bar
                  dataKey="alerts"
                  fill="#8b5cf6"
                  radius={[5, 5, 0, 0]}
                />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Incident statistics */}
      <div style={cardStyle}>
        <h3>Incident Statistics</h3>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))",
            gap: 14,
          }}
        >
          {Object.entries(caseStats).map(([status, count]) => (
            <div key={status}>
              <p style={mutedStyle}>
                {status.charAt(0).toUpperCase() + status.slice(1)}
              </p>
              <h2 style={{ margin: "5px 0" }}>{count}</h2>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
