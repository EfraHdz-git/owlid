"""Integration tests against a real daemon: run through scripts/sdk-test.sh."""

import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from owlid_agent import Denied, Owlid, Unauthorized  # noqa: E402


def person(verb, request_id):
    """A person on the gateway decides, as `owlid approve|deny <id>`."""
    subprocess.run([os.environ["OWLID_BIN"], verb, request_id], check=True, capture_output=True)


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.owlid = Owlid(on_behalf_of="ap-queue")

    def test_whoami_and_key_hidden(self):
        me = self.owlid.whoami()
        self.assertEqual((me["id"], me["owner"]), ("sdk-bot", "maria"))
        self.assertNotIn("owlid_agent_", repr(self.owlid))

    def test_bad_key_is_unauthorized(self):
        with self.assertRaises(Unauthorized):
            Owlid(key="owlid_agent_forged").whoami()

    def test_routine_payment_allowed(self):
        d = self.owlid.check("erp.pay_invoice", {"amount": 950, "vendor": "Acme Paper"})
        self.assertEqual((d.outcome, d.rule_id), ("allow", "payments.routine"))

    def test_large_payment_waits_for_a_person(self):
        with self.owlid.run():
            d = self.owlid.check("erp.pay_invoice", {"amount": 48500}, poll=0.2,
                                 on_pending=lambda p: person("approve", p.request_id))
        self.assertEqual(d.outcome, "allow")
        self.assertIn("one-time grant", d.reason)

    def test_declined_approval_raises(self):
        with self.assertRaises(Denied) as cm:
            self.owlid.check("erp.pay_invoice", {"amount": 48500}, poll=0.2,
                             on_pending=lambda p: person("deny", p.request_id))
        self.assertIn("denied", str(cm.exception))

    def test_approval_does_not_carry_to_another_run(self):
        with self.owlid.run("run-a"):
            self.owlid.check("erp.pay_invoice", {"amount": 30000}, poll=0.2,
                             on_pending=lambda p: person("approve", p.request_id))
        with self.owlid.run("run-b"):
            self.assertEqual(self.owlid.decide("erp.pay_invoice", {"amount": 30000}).outcome, "pending")

    def test_deny_and_guard(self):
        ran = []

        @self.owlid.guard("hr.read_salaries")
        def read_salaries(employee):
            ran.append(employee)

        with self.assertRaises(Denied) as cm:
            read_salaries(employee="all")
        self.assertEqual((cm.exception.decision.rule_id, ran), ("hr.salaries", []))

        @self.owlid.guard("erp.pay_invoice")
        def pay(invoice, amount):
            ran.append(invoice)
            return "paid"

        self.assertEqual(pay(invoice="INV-1", amount=100), "paid")
        self.assertEqual(ran, ["INV-1"])

    def test_no_key(self):
        key = os.environ.pop("OWLID_AGENT_KEY")
        try:
            with self.assertRaises(Exception):
                Owlid()
        finally:
            os.environ["OWLID_AGENT_KEY"] = key


if __name__ == "__main__":
    unittest.main()
