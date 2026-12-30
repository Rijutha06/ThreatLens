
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

export interface SigmaRule {
  rule_id: string;
  title: string;
  level: string;
  logsource: {
    category?: string;
    product?: string;
    service?: string;
  };
  mitre_tags: string[];
  detection: Record<string, unknown>;
  source_file: string;
}

export interface SigmaRulesResponse {
  count: number;
  total_loaded: number;
  rules_directory: string;
  rules: SigmaRule[];
}

export interface IocHit {
  id: string;
  type: "ip" | "domain" | "sha256" | string;
  value: string;
  confidence: number;
  source: string;
  stix_id?: string;
}

export interface RiskBreakdown {
  base_score: number;
  ioc_bonus: number;
  burst_bonus: number;
  final_score: number;
  risk_level: string;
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
  risk_breakdown?: RiskBreakdown;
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

export interface AttackChain {
  id: string;
  host: string;
  alert_count: number;
  alert_ids: string[];
  severity: string;
  risk_score: number;
  first_seen: string;
  last_seen: string;
  techniques: MitreTechnique[];
  alerts: AlertItem[];
  title: string;
}

export interface AttackChainsResponse {
  count: number;
  chains: AttackChain[];
}

const API_BASE =
  (import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_URL ||
  "http://127.0.0.1:8000";

async function request<T>(
  path: string,
  init?: RequestInit
): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });

  if (!res.ok) {
    const errorText = await res.text();
    throw new Error(
      `${res.status} ${res.statusText}: ${errorText}`
    );
  }

  return res.json() as Promise<T>;
}

export const threatLensApi = {
  // Backend health
  health: () => request<HealthResponse>("/health"),

  // Fetch alerts
  listAlerts: (severity?: string, host?: string) => {
    const params = new URLSearchParams();

    if (severity) params.set("severity", severity);
    if (host) params.set("host", host);

    const qs = params.toString();

    return request<{ count: number; alerts: AlertItem[] }>(
      `/api/alerts${qs ? `?${qs}` : ""}`
    );
  },

  // Fetch Sigma detection rules
  listSigmaRules: (severity?: string, search?: string) => {
    const params = new URLSearchParams();

    if (severity) params.set("severity", severity);
    if (search) params.set("search", search);

    const qs = params.toString();

    return request<SigmaRulesResponse>(
      `/api/rules${qs ? `?${qs}` : ""}`
    );
  },

  // Fetch blocklist
  blocklist: () =>
    request<BlocklistResponse>("/api/blocklist"),

  // Fetch cases
  listCases: (status?: string) =>
    request<{ count: number; cases: CaseItem[] }>(
      `/api/cases${status ? `?status=${encodeURIComponent(status)}` : ""}`
    ),

  // Synchronize threat intelligence
  syncCti: (
    indicators: Array<{
      type: string;
      value: string;
      confidence: number;
      source: string;
    }>
  ) =>
    request("/api/cti/sync", {
      method: "POST",
      body: JSON.stringify({ indicators }),
    }),

  // Ingest security logs
  ingestBatch: (events: Array<Record<string, unknown>>) =>
    request("/api/ingest/batch", {
      method: "POST",
      body: JSON.stringify({ events }),
    }),

  // Create incident case
  createCase: (payload: {
    title: string;
    severity: string;
    alert_ids: string[];
    assignee?: string;
  }) =>
    request<CaseItem>("/api/cases", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Update incident case
  updateCase: (
    caseId: string,
    payload: {
      status?: string;
      assignee?: string;
      note?: string;
    }
  ) =>
    request<CaseItem>(`/api/cases/${caseId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  // Fetch correlated attack chains
  listAttackChains: () =>
    request<AttackChainsResponse>("/api/correlation/chains"),
};
