// Owlid agent API client: ask Owlid before an autonomous agent acts.
//
//   import { Owlid } from "@owlid/agent";
//   const owlid = new Owlid();                 // OWLID_URL, OWLID_AGENT_KEY
//   await owlid.check("erp.pay_invoice", { amount: 25000 }, { runId: "invoice-2026-0412" });
//   await payInvoice(...);                     // only after Owlid allowed it
//
// check() resolves when Owlid allows the action. When a person must decide
// it waits for the answer and sends the same action again in the same run,
// which Owlid then allows once. A deny, a declined approval or a timeout
// rejects with Denied. No dependencies (fetch). See docs/deploy/agents.md.

export type Outcome = "allow" | "deny" | "pending";

export interface Decision {
  id: string;
  outcome: Outcome;
  reason: string;
  tier?: string;
  rule_id?: string;
  request_id?: string;
  approvers?: string[];
}

export interface ActionOptions {
  kind?: "mcp" | "web" | "shell" | "file_read" | "file_write" | "other";
  command?: string;
  paths?: string[];
  urls?: string[];
  runId?: string;
  onBehalfOf?: string;
  via?: string[];
}

export interface CheckOptions extends ActionOptions {
  /** Seconds to wait for a person (default 900). */
  wait?: number;
  /** Seconds between polls (default 5). */
  poll?: number;
  onPending?: (d: Decision) => void;
}

export class OwlidError extends Error {
  constructor(message: string) { super(message); this.name = "OwlidError"; }
}
export class Unauthorized extends OwlidError {
  constructor(message: string) { super(message); this.name = "Unauthorized"; }
}
export class Denied extends OwlidError {
  readonly decision?: Decision;
  constructor(message: string, decision?: Decision) { super(message); this.name = "Denied"; this.decision = decision; }
}

const env = (k: string): string | undefined =>
  (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env[k];

export class Owlid {
  readonly url: string;
  #key: string;

  constructor(opts: { url?: string; key?: string; timeoutMs?: number; onBehalfOf?: string } = {}) {
    this.url = (opts.url ?? env("OWLID_URL") ?? "http://127.0.0.1:7341").replace(/\/+$/, "");
    this.#key = opts.key ?? env("OWLID_AGENT_KEY") ?? "";
    if (!this.#key) throw new OwlidError("no agent key: pass key or set OWLID_AGENT_KEY (from `owlid agents add`)");
    this.timeoutMs = opts.timeoutMs ?? 30000;
    this.onBehalfOf = opts.onBehalfOf;
  }
  timeoutMs: number;
  onBehalfOf?: string;

  whoami(): Promise<{ id: string; owner: string; process: string }> {
    return this.#call("GET", "/v1/whoami");
  }

  /** Ask once: allow, deny or pending. Never waits. */
  async decide(tool: string, args?: Record<string, unknown>, o: ActionOptions = {}): Promise<Decision> {
    const action: Record<string, unknown> = { tool };
    if (o.kind) action.kind = o.kind;
    if (args) action.args = args;
    if (o.command) action.command = o.command;
    if (o.paths) action.paths = o.paths;
    if (o.urls) action.urls = o.urls;
    const body: Record<string, unknown> = { action };
    if (o.runId) body.run_id = o.runId;
    const who = o.onBehalfOf ?? this.onBehalfOf;
    if (who) body.on_behalf_of = who;
    if (o.via) body.via = o.via;
    const d = await this.#call<Decision>("POST", "/v1/decide", body);
    return { ...d, outcome: d.outcome ?? "deny" };
  }

  /** Where a pending request stands: pending, approved, denied, unknown. */
  request(requestId: string): Promise<{ state: string; decided_by?: string }> {
    return this.#call("GET", `/v1/requests/${encodeURIComponent(requestId)}`);
  }

  /** Resolve when Owlid allows the action; reject with Denied otherwise. */
  async check(tool: string, args?: Record<string, unknown>, o: CheckOptions = {}): Promise<Decision> {
    const opts = { ...o, runId: o.runId ?? crypto.randomUUID() }; // the retry must be in the same run
    let d = await this.decide(tool, args, opts);
    if (d.outcome === "pending") {
      o.onPending?.(d);
      const deadline = Date.now() + (o.wait ?? 900) * 1000;
      let state = "pending";
      while (state === "pending" && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, (o.poll ?? 5) * 1000));
        state = (await this.request(d.request_id ?? "")).state ?? "unknown";
      }
      if (state !== "approved") throw new Denied(`Owlid: request ${d.request_id} is ${state}`, d);
      d = await this.decide(tool, args, opts);
    }
    if (d.outcome !== "allow") throw new Denied(d.reason, d);
    return d;
  }

  /** Wrap a tool function so it runs only when Owlid allows it. */
  guard<A extends Record<string, unknown>, R>(tool: string, fn: (args: A) => R | Promise<R>, o: CheckOptions = {}) {
    return async (args: A): Promise<R> => {
      await this.check(tool, args, o);
      return fn(args);
    };
  }

  async #call<T>(method: string, path: string, body?: unknown): Promise<T> {
    let res: Response;
    try {
      res = await fetch(this.url + path, {
        method,
        headers: { Authorization: `Bearer ${this.#key}`, "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (e) {
      throw new OwlidError(`Owlid agent API unreachable at ${this.url}: ${(e as Error).message}`);
    }
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.status === 401) throw new Unauthorized(`Owlid refused the key: ${data.error ?? res.statusText}`);
    if (res.status === 404 && path.startsWith("/v1/requests/")) return { state: "unknown" } as T;
    if (!res.ok) throw new OwlidError(`Owlid agent API ${res.status}: ${data.error ?? res.statusText}`);
    return data as T;
  }

  toJSON() { return { url: this.url }; } // never serialize the key
}
