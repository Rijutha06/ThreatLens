export interface MitreTechnique {
  technique_id: string;
  tactic: string;
  actor_hint?: string;
}

export interface SigmaHit {
  rule_id: string;
  title: string;
  level: string;
  mitre_tags?: string[];
}

export interface IocHit {
  id: string;
  type: "ip" | "domain" | "sha256" | string;
  value: string;
  confidence: number;
  source: string;
  stix_id?: string;
}

export interface AlertItem {
  id: string;
  timestamp: string;
  host: string;
  source_type: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  domain?: string | null;
  correlation_key: string;
  burst_count: number;
  severity: "low" | "medium" | "high" | "critical" | string;
  confidence_score: number;
  sigma_hits: SigmaHit[];
  ioc_hits: IocHit[];
  mitre_attack: MitreTechnique[];
}

export interface CaseItem {
  id: string;
  title: string;
  severity: string;
  status: "open" | "investigating" | "resolved" | "closed" | string;
  assignee?: string | null;
  alert_ids: string[];
  notes: string[];
}

export interface BlocklistResponse {
  ips: string[];
  domains: string[];
}

export interface HealthResponse {
  status: string;
  rules_loaded: number;
  iocs: number;
  alerts: number;
  cases: number;
  opensearch_enabled: boolean;
}

const API_BASE = (import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_URL || "http://localhost:8000";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`${res.status} ${res.statusText}: ${text}`);
  }
  return res.json() as Promise<T>;
}

export const threatLensApi = {
  health: () => request<HealthResponse>("/health"),
  listAlerts: (severity?: string, host?: string) => {
    const params = new URLSearchParams();
    if (severity) params.set("severity", severity);
    if (host) params.set("host", host);
    const qs = params.toString();
    return request<{ count: number; alerts: AlertItem[] }>(`/api/alerts${qs ? `?${qs}` : ""}`);
  },
  blocklist: () => request<BlocklistResponse>("/api/blocklist"),
  listCases: (status?: string) => request<{ count: number; cases: CaseItem[] }>(`/api/cases${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  syncCti: (indicators: Array<{ type: string; value: string; confidence: number; source: string }>) =>
    request("/api/cti/sync", { method: "POST", body: JSON.stringify({ indicators }) }),
  ingestBatch: (events: Array<Record<string, unknown>>) =>
    request("/api/ingest/batch", { method: "POST", body: JSON.stringify({ events }) }),
  createCase: (payload: { title: string; severity: string; alert_ids: string[]; assignee?: string }) =>
    request<CaseItem>("/api/cases", { method: "POST", body: JSON.stringify(payload) }),
  updateCase: (caseId: string, payload: { status?: string; assignee?: string; note?: string }) =>
    request<CaseItem>(`/api/cases/${caseId}`, { method: "PATCH", body: JSON.stringify(payload) }),
};