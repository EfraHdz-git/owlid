"""Invoice bot: an autonomous agent governed by Owlid.

It works through an accounts-payable queue. Before every action it asks
Owlid (POST /v1/decide); it acts only on "allow". When a person must decide,
it waits for the answer and retries the same action in the same run, which
Owlid allows once. Nothing here touches a real ERP: actions are printed.

Standard library only. Configure with:
  OWLID_URL        default http://127.0.0.1:7341
  OWLID_AGENT_KEY  the key from `owlid agents add` (never put it in code)
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

OWLID_URL = os.environ.get("OWLID_URL", "http://127.0.0.1:7341").rstrip("/")
WAIT_SECONDS = int(os.environ.get("OWLID_WAIT_SECONDS", "900"))


class Refused(Exception):
    """Owlid denied the action, or a person declined it."""


def _call(method, path, body=None):
    key = os.environ.get("OWLID_AGENT_KEY")
    if not key:
        sys.exit("Set OWLID_AGENT_KEY to the key printed by `owlid agents add`.")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(OWLID_URL + path, data=data, method=method,
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            return json.load(res)
    except urllib.error.HTTPError as e:
        detail = json.load(e).get("error", e.reason)
        raise SystemExit(f"Owlid refused the request ({e.code}): {detail}")


def owlid_check(tool, args, run_id, on_behalf_of="ap-queue"):
    """Return when Owlid allows the action; raise Refused otherwise."""
    body = {"action": {"tool": tool, "args": args}, "run_id": run_id, "on_behalf_of": on_behalf_of}
    d = _call("POST", "/v1/decide", body)
    if d["outcome"] == "pending":
        rid = d["request_id"]
        print(f"    waiting: {d['reason'].split(' Do not act yet.')[0]}")
        print(f"    (approve it from your phone or the hub, or on this machine: owlid approve {rid})")
        state, deadline = "pending", time.time() + WAIT_SECONDS
        while state == "pending" and time.time() < deadline:
            time.sleep(3)
            state = _call("GET", f"/v1/requests/{rid}")["state"]
        if state != "approved":
            raise Refused(f"request {rid} is {state}")
        d = _call("POST", "/v1/decide", body)  # the approval allows it once, in this run
    if d["outcome"] != "allow":
        raise Refused(d["reason"])
    return d


QUEUE = [
    ("pay", {"invoice": "INV-1041", "vendor": "Acme Paper", "amount": 1240.00}),
    ("pay", {"invoice": "INV-1042", "vendor": "Northwind Freight", "amount": 8730.50}),
    ("pay", {"invoice": "INV-1043", "vendor": "Contoso Cloud", "amount": 48500.00}),
    ("email", {"to": ["ap@acme.com", "billing@contoso-cloud.example"], "subject": "Remittance INV-1043"}),
    ("salaries", {"employee": "all"}),
]


def main():
    me = _call("GET", "/v1/whoami")
    print(f"Invoice bot running as {me['id']} (owner {me['owner']}, process {me['process'] or '-'})\n")
    batch = time.strftime("%Y%m%d-%H%M%S")  # one run per invoice in this batch
    for i, (kind, args) in enumerate(QUEUE, 1):
        run = f"ap-{batch}-{i}"
        tool = {"pay": "erp.pay_invoice", "email": "mail.send", "salaries": "hr.read_salaries"}[kind]
        label = {"pay": lambda a: f"pay {a['invoice']} to {a['vendor']}: {a['amount']:,.2f}",
                 "email": lambda a: f"email {', '.join(a['to'])}",
                 "salaries": lambda a: "read salaries (to 'check budget')"}[kind](args)
        print(f"[{i}] {label}")
        try:
            d = owlid_check(tool, args, run)
            print(f"    done: {d['reason'].removeprefix('Owlid: ')}\n")
        except Refused as e:
            print(f"    not done: {e}\n")
    print("Queue finished. Every decision above is in Owlid's signed audit: owlid audit tail")


if __name__ == "__main__":
    main()
