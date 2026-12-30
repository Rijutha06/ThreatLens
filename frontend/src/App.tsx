
import React, { useCallback, useEffect, useState } from "react";
import {
  threatLensApi,
  type AlertItem,
  type BlocklistResponse,
  type CaseItem,
  type HealthResponse,
} from "./api";

import { AlertsTable } from "./components/AlertsTable";
import { CaseTriagePanel } from "./components/CaseTriagePanel";
import { IocPanel } from "./components/IocPanel";
import { AnalyticsPanel } from "./components/AnalyticsPanel";
import { AlertDetailsPanel } from "./components/AlertDetailsPanel";
import { EventTimeline } from "./components/EventTimeline";
import { AttackChainPanel } from "./components/AttackChainPanel";
import { SigmaRulesPanel } from "./components/SigmaRulesPanel";

const SAMPLE_EVENTS = [
  {
    timestamp: "2026-12-21T10:00:00Z",
    sourcetype: "WinEventLog:Microsoft-Windows-Sysmon/Operational",
    Computer: "WKSTN-04",
    EventID: 1,
    Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    CommandLine: "powershell.exe -EncodedCommand SQBFAFgA",
    SourceIp: "10.0.2.101",
  },
  {
    timestamp: "2026-12-21T10:01:15Z",
    sourcetype: "stream:http",
    Computer: "WKSTN-04",
    src_ip: "10.0.2.101",
    dest_ip: "45.77.65.211",
    site: "brewertalk-drop.example",
  },
];

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [blocklist, setBlocklist] = useState<BlocklistResponse>({
    ips: [],
    domains: [],
  });
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [selectedAlertIds, setSelectedAlertIds] = useState<string[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);
  const [severityFilter, setSeverityFilter] = useState("");
  const [hostFilter, setHostFilter] = useState("");
  const [error, setError] = useState<string | null>(null);

  const [attackChainRefreshKey, setAttackChainRefreshKey] = useState(0);

  const refreshAll = useCallback(async () => {
    try {
      setError(null);

      const [h, a, b, c] = await Promise.all([
        threatLensApi.health(),
        threatLensApi.listAlerts(
          severityFilter || undefined,
          hostFilter || undefined
        ),
        threatLensApi.blocklist(),
        threatLensApi.listCases(),
      ]);

      setHealth(h);
      setAlerts(a.alerts);
      setBlocklist(b);
      setCases(c.cases);

      setSelectedAlert((current) => {
        if (!current) return null;
        return a.alerts.find((item) => item.id === current.id) ?? null;
      });

      setAttackChainRefreshKey((current) => current + 1);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Failed to load ThreatLens state"
      );
    }
  }, [severityFilter, hostFilter]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  function toggleAlertSelect(id: string) {
    setSelectedAlertIds((prev) =>
      prev.includes(id)
        ? prev.filter((item) => item !== id)
        : [...prev, id]
    );
  }

  async function handleSyncIndicator(
    type: string,
    value: string,
    confidence: number,
    source: string
  ) {
    await threatLensApi.syncCti([
      { type, value, confidence, source },
    ]);
    await refreshAll();
  }

  async function handleReplaySample() {
    await threatLensApi.ingestBatch(SAMPLE_EVENTS);
    await refreshAll();
  }

  async function handleCreateCase(
    title: string,
    severity: string,
    assignee?: string
  ) {
    const created = await threatLensApi.createCase({
      title,
      severity,
      alert_ids: selectedAlertIds,
      assignee,
    });

    setCases((prev) => [created, ...prev]);
    setSelectedAlertIds([]);
    await refreshAll();
  }

  async function handleUpdateCase(
    caseId: string,
    patch: {
      status?: string;
      assignee?: string;
      note?: string;
    }
  ) {
    const updated = await threatLensApi.updateCase(caseId, patch);

    setCases((prev) =>
      prev.map((c) => (c.id === caseId ? updated : c))
    );

    await refreshAll();
  }

  return (
    <main
      style={{
        maxWidth: 1200,
        margin: "24px auto",
        padding: "0 16px",
        fontFamily: "system-ui, sans-serif",
      }}
    >
      <header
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
          <h1 style={{ margin: 0 }}>ThreatLens SOC Console</h1>

          <div style={{ fontSize: 13, color: "#9ca3af" }}>
            OpenSearch:{" "}
            {health?.opensearch_enabled
              ? "Connected"
              : "Fallback/Offline"}
            {" · "}Rules: {health?.rules_loaded ?? 0}
            {" · "}IoCs: {health?.iocs ?? 0}
          </div>
        </div>

        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            onClick={() => void handleReplaySample()}
          >
            Replay BOTS v2 Sample
          </button>

          <button
            type="button"
            onClick={() => void refreshAll()}
          >
            Refresh
          </button>
        </div>
      </header>

      {error && (
        <div
          style={{
            background: "#450a0a",
            color: "#fecaca",
            border: "1px solid #7f1d1d",
            borderRadius: 6,
            padding: 10,
            marginBottom: 16,
          }}
        >
          {error}
        </div>
      )}

      <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <AnalyticsPanel alerts={alerts} cases={cases} />

        <AttackChainPanel refreshKey={attackChainRefreshKey} />

        <SigmaRulesPanel refreshKey={attackChainRefreshKey} />

        <EventTimeline alerts={alerts} cases={cases} />

        <AlertsTable
          alerts={alerts}
          selectedAlertIds={selectedAlertIds}
          onToggleSelect={toggleAlertSelect}
          severityFilter={severityFilter}
          onSeverityChange={setSeverityFilter}
          hostFilter={hostFilter}
          onHostChange={setHostFilter}
          onViewDetails={setSelectedAlert}
        />

        {selectedAlert && (
          <AlertDetailsPanel
            alert={selectedAlert}
            cases={cases}
            onClose={() => setSelectedAlert(null)}
          />
        )}

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))",
            gap: 16,
          }}
        >
          <IocPanel
            blocklist={blocklist}
            onSyncIndicator={handleSyncIndicator}
          />

          <CaseTriagePanel
            cases={cases}
            selectedAlertIds={selectedAlertIds}
            onCreateCase={handleCreateCase}
            onUpdateCase={handleUpdateCase}
          />
        </div>
      </div>
    </main>
  );
}
