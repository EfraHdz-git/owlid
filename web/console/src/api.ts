// Console API client. The hub serves the console and the API from the same
// origin; the passkey session cookie authenticates every call.

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

export async function api<T>(path: string, opts: RequestInit = {}): Promise<T> {
  const res = await fetch(path, { ...opts, headers: { "Content-Type": "application/json" } });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401) {
    location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search));
  }
  if (!res.ok) throw new ApiError(body.error || res.statusText, res.status);
  return body as T;
}

export const post = <T>(path: string, data: unknown) => api<T>(path, { method: "POST", body: JSON.stringify(data) });

export type Tier = "low" | "medium" | "high" | "critical";

export interface Overview {
  me: { name: string; display: string; role: string; groups?: string[]; away?: boolean };
  open_by_tier: Partial<Record<Tier, number>>;
  by_status: Record<string, number>;
  by_via: Record<string, number>;
  top_rules: { rule: string; count: number }[];
  decided_today: number;
  median_seconds: number;
  median_seconds_by_via: Record<string, number>;
  devices: number;
  silent_devices: number;
  roster: { version: number; signer?: string; issued?: string; pending: boolean };
  window_days: number;
}

export interface Req {
  id: string;
  status: string;
  tier: Tier;
  rule: string;
  message: string;
  action: string;
  intent?: string; // what the agent says it is doing (its claim)
  sees?: string; // what Owlid sees the action do
  explain?: string; // Owlid's assistant (the lead agent), in plain words
  tool: string;
  agent: string;
  project: string;
  owner: string;
  device: string;
  approvers: string[] | null;
  decided_by?: string;
  via?: string;
  created: string;
  decided_at: string;
  lead?: { decision: string; confidence: number; reason: string; model: string; error?: string };
  can_decide: boolean;
  why?: string;
}

export interface DeviceRow {
  id: string;
  name: string;
  owner: string;
  created: string;
  last_seen: string;
  audit: { seq: number; hash: string; reported: string; key?: string };
  stopped?: { reason: string; by: string; at: string };
  posture?: { at: string; agents: { name: string; installed: boolean; hooked: boolean; detail?: string }[]; managed: boolean; gateway: boolean; profile: string; version: string };
}

export interface Person {
  name: string;
  display: string;
  role: string;
  groups: string[] | null;
  phone: string;
  passkeys: number;
  created: string;
}

export interface PolicyRule {
  id: string;
  decision: string;
  tier: Tier;
  message: string;
  approvers?: string[];
}

export interface Notifications {
  whatsapp: boolean;
  claude: boolean;
  events: boolean;
  webhook: { enabled: boolean; url: string; min_risk: string };
  reminders: { enabled: boolean; every_minutes: number; max: number };
  fallback: { enabled: boolean; after_minutes: number };
  has_secret: boolean;
  available: Record<string, boolean>;
  people: { name: string; display: string; role: string; whatsapp: boolean; claude: boolean; events: number }[];
}

export interface CatalogTool { name: string; description: string; hash: string; suspicious?: string; input?: unknown }

export interface CatalogExample { prompt: string; result?: string }

export interface CatalogServer {
  name: string; title: string; description: string; url?: string; command?: string; args?: string[];
  auth: "none" | "shared" | "personal"; access: Record<string, string[]>; tools: CatalogTool[]; discovered?: CatalogTool[];
  status: string; submitted_by: string; reason?: string; decided_by?: string; note?: string; examples?: CatalogExample[]; created: string; updated: string;
  has_secret: boolean; my_tools: string[]; has_credential: boolean;
}

export interface Catalog { servers: CatalogServer[]; can_manage: boolean; version: number }

export interface Bundle {
  name: string; title: string; description: string; kind: "rules" | "skill"; content: string; min_role: string;
  classification: string; agents?: string[]; status: string; revision: number; submitted_by: string; reason?: string;
  decided_by?: string; note?: string; created: string; updated: string; mine: boolean;
}

export interface Bundles { bundles: Bundle[]; can_manage: boolean; agents: string[] }

export interface LeadSettings { enabled: boolean; model: string; threshold: number; task_context: boolean; explain_critical?: boolean; max_per_hour?: number; canaries?: string }
export interface Canary { at: string; command: string; rule: string; tier: string; decision: string; confidence: number; reason: string; model: string; failed: boolean }
export interface LeadWeek { triaged: number; allowed: number; denied: number; deferred: number; errors: number; decided: number; overruled: number; reviewed: number; disputed: number; models: string[] | null }
export interface LeadStatus { settings: LeadSettings; prompt: string; week: LeadWeek; canaries: Canary[]; killed: { at: string; command: string; model: string; confidence: number; reason: string } | null }

export const viaLabel: Record<string, string> = {
  passkey: "Passkey",
  whatsapp: "WhatsApp",
  mcp: "Assistant + code",
  "mcp-app": "Chat card",
  lead: "Lead agent",
};

export function ago(t: string): string {
  const d = new Date(t).getTime();
  if (!d || d < 86400000) return "never";
  const s = Math.max(0, (Date.now() - d) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min ago`;
  return `${Math.round(s / 86400)} d ago`;
}

export function duration(secs: number): string {
  if (!secs) return "none yet";
  if (secs < 60) return `${Math.round(secs)} s`;
  if (secs < 3600) return `${Math.round(secs / 60)} min`;
  return `${(secs / 3600).toFixed(1)} h`;
}

export interface FindingEvidence { tool: string; action: string; rule_id?: string; outcome?: string; time?: string }
export interface Finding {
  id: string; kind: string; severity: string; summary: string; status: string; resolved_by?: string;
  owner?: string; device?: string; created: string; updated: string;
  data: { agent?: string; project?: string; evidence?: FindingEvidence[]; action?: string; rule?: string; count?: number; owners?: string[] };
}
