// Starts a throwaway Owlid hub for the browser tests: builds the real
// binary, creates an admin with an invite, and serves on localhost (a
// secure context, so passkeys and __Host- cookies work over http).
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

export const PORT = 5198;
export const BASE = `http://localhost:${PORT}`;

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");

export default async function globalSetup() {
  const dir = mkdtempSync(join(tmpdir(), "owlid-e2e-"));
  const bin = join(dir, process.platform === "win32" ? "owlid.exe" : "owlid");
  execFileSync(process.env.GO || "go", ["build", "-o", bin, "./cmd/owlid"], { cwd: root, stdio: "inherit" });
  writeFileSync(join(dir, "hub.yaml"), `url: ${BASE}\naddr: 127.0.0.1:${PORT}\n`);
  const out = execFileSync(bin, ["hub", "user", "add", "qa", "--role", "admin", "--display", "QA Admin", "--groups", "security", "--data", dir]).toString();
  const invite = out.match(/https?:\/\/\S+\/invite\/\S+/)?.[0];
  if (!invite) throw new Error("no invite link in: " + out);
  const hub = spawn(bin, ["hub", "serve", "--data", dir], { stdio: "ignore" });
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${BASE}/healthz`)).ok) break;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  process.env.OWLID_E2E_INVITE = invite;
  return async () => {
    hub.kill();
    await new Promise((r) => setTimeout(r, 300));
    rmSync(dir, { recursive: true, force: true });
  };
}
