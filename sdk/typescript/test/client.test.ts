// Integration tests against a real daemon: run through scripts/sdk-test.sh.
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { test } from "node:test";
import { Denied, Owlid, Unauthorized } from "../src/index.ts";

const person = (verb: "approve" | "deny", id: string) => execFileSync(process.env.OWLID_BIN!, [verb, id]);
const owlid = new Owlid({ onBehalfOf: "ap-queue" });

test("whoami, and the key never serializes", async () => {
  const me = await owlid.whoami();
  assert.deepEqual([me.id, me.owner], ["sdk-bot", "maria"]);
  assert.ok(!JSON.stringify(owlid).includes("owlid_agent_"));
});

test("a bad key is unauthorized", async () => {
  await assert.rejects(new Owlid({ key: "owlid_agent_forged" }).whoami(), Unauthorized);
});

test("a routine payment is allowed", async () => {
  const d = await owlid.check("erp.pay_invoice", { amount: 950, vendor: "Acme Paper" });
  assert.equal(d.rule_id, "payments.routine");
});

test("a large payment waits for a person, then runs once", async () => {
  const d = await owlid.check("erp.pay_invoice", { amount: 48500 }, { poll: 0.2, onPending: (p) => person("approve", p.request_id!) });
  assert.equal(d.outcome, "allow");
  assert.match(d.reason, /one-time grant/);
});

test("a declined approval rejects", async () => {
  await assert.rejects(owlid.check("erp.pay_invoice", { amount: 48500 }, { poll: 0.2, onPending: (p) => person("deny", p.request_id!) }), Denied);
});

test("guard runs the tool only when allowed", async () => {
  const ran: string[] = [];
  const readSalaries = owlid.guard("hr.read_salaries", async (a: { employee: string }) => { ran.push(a.employee); });
  await assert.rejects(readSalaries({ employee: "all" }), (e: Denied) => e.decision?.rule_id === "hr.salaries");
  const pay = owlid.guard("erp.pay_invoice", async (a: { invoice: string; amount: number }) => { ran.push(a.invoice); return "paid"; });
  assert.equal(await pay({ invoice: "INV-1", amount: 100 }), "paid");
  assert.deepEqual(ran, ["INV-1"]);
});
