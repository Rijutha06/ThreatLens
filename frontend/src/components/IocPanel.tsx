import React, { useState } from "react";
import type { BlocklistResponse } from "../api";

interface Props {
  blocklist: BlocklistResponse;
  onSyncIndicator: (type: string, value: string, confidence: number, source: string) => Promise<void>;
}

export const IocPanel: React.FC<Props> = ({ blocklist, onSyncIndicator }) => {
  const [type, setType] = useState("ip");
  const [value, setValue] = useState("");
  const [confidence, setConfidence] = useState(85);
  const [source, setSource] = useState("otx");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!value.trim()) return;
    setBusy(true);
    try {
      await onSyncIndicator(type, value.trim(), confidence, source.trim() || "otx");
      setValue("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section style={{ border: "1px solid #d1d5db", borderRadius: 8, padding: 16 }}>
      <h2 style={{ marginTop: 0 }}>Threat Intel IoCs & Blocklist</h2>

      <form onSubmit={handleSubmit} style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
        <select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="ip">IPv4</option>
          <option value="domain">Domain</option>
          <option value="sha256">SHA-256</option>
        </select>
        <input
          type="text"
          placeholder="e.g. 45.77.65.211"
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <input
          type="number"
          min={0}
          max={100}
          value={confidence}
          onChange={(e) => setConfidence(Number(e.target.value))}
          style={{ width: 72 }}
        />
        <input
          type="text"
          placeholder="source"
          value={source}
          onChange={(e) => setSource(e.target.value)}
          style={{ width: 90 }}
        />
        <button type="submit" disabled={busy}>
          {busy ? "Syncing..." : "Sync IoC"}
        </button>
      </form>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
        <div>
          <strong>Blocked IPs ({blocklist.ips.length})</strong>
          <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
            {blocklist.ips.map((ip) => (
              <li key={ip} style={{ fontFamily: "monospace", fontSize: 13 }}>{ip}</li>
            ))}
          </ul>
        </div>
        <div>
          <strong>Blocked Domains ({blocklist.domains.length})</strong>
          <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
            {blocklist.domains.map((dom) => (
              <li key={dom} style={{ fontFamily: "monospace", fontSize: 13 }}>{dom}</li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
};