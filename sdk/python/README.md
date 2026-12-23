# owlid-agent (Python)

Ask Owlid before an autonomous agent acts. Standard library only, Python 3.11+.

```python
from owlid_agent import Owlid, Denied

owlid = Owlid()  # OWLID_URL (default http://127.0.0.1:7341) and OWLID_AGENT_KEY

with owlid.run("invoice-2026-0412"):          # one run per task
    owlid.check("erp.pay_invoice", {"amount": 25000, "vendor": "Acme"})
    pay_invoice(...)                          # only after Owlid allowed it

@owlid.guard("mail.send")                     # wrap a tool: it runs only when allowed
def send_mail(to, subject, body): ...
```

- `check()` returns when Owlid allows the action. When a person must decide it waits (`wait=`, default 15 minutes) and sends the same action again in the same run, which Owlid allows once. A deny, a declined approval or a timeout raises `Denied` (with `.decision`).
- `decide()` asks once and never waits (`allow`, `deny` or `pending`).
- A bad, disabled or suspended key raises `Unauthorized`.

Install from the repository: `pip install "git+https://github.com/EfraHdz-git/owlid#subdirectory=sdk/python"`. Guide: [docs/deploy/agents.md](../../docs/deploy/agents.md); API: [docs/agent-api.openapi.yaml](../../docs/agent-api.openapi.yaml).
