# Demo: an invoice bot governed by Owlid

An autonomous accounts-payable agent works through a queue of invoices. Before every action it asks Owlid, and it acts only when Owlid allows it. In five minutes this shows the layers companies ask for when they govern agents in their business processes:

| Layer | What you see |
|---|---|
| Agent identity | The bot is a registered agent with an owner (`maria`) and a process (`accounts-payable`); its key is shown once and stored as a hash |
| Business rules | Payments up to 10,000 run on their own; larger ones need finance; email outside the company needs a person; salaries are closed to agents |
| Human oversight | A person approves the large payment (from a phone with a notifier or hub, or on the machine), and the bot pays it once, in that run only |
| Accountability | The signed audit shows every action with the agent, its run, the rule and who decided |

The bot is about 100 lines of Python, standard library only, and never touches a real ERP: it prints what it would do. The integration is one function, `owlid_check`, which you can copy into any agent.

## Run it

You need the `owlid` binary (v1.0.3 or later) and Python 3.9 or later. Use a separate Owlid folder so the demo does not touch your own setup:

```sh
export OWLID_HOME=/tmp/owlid-demo            # PowerShell: $env:OWLID_HOME = "C:\tmp\owlid-demo"
mkdir -p $OWLID_HOME
cp examples/invoice-bot/policy.yaml $OWLID_HOME/policy.yaml
cat > $OWLID_HOME/config.yaml <<'YAML'
ui_port: -1
agent_api:
  addr: 127.0.0.1:7341
YAML

owlid agents add invoice-bot --owner maria --process accounts-payable
# copy the key it prints (it is shown once):
export OWLID_AGENT_KEY=owlid_agent_...

owlid daemon &                                # in its own terminal, with the same OWLID_HOME
python examples/invoice-bot/bot.py
```

When the bot waits, approve from another terminal (same `OWLID_HOME`) with the command it prints, `owlid approve <id>`. With a notifier (`owlid notify setup`) the request also reaches your phone; with a hub (`owlid login`), uncomment the `route` block in `policy.yaml` and the finance group approves with a passkey.

## What happens

Names are shortened below; the approver shows as the person who approved.

```
Invoice bot running as invoice-bot (owner maria, process accounts-payable)

[1] pay INV-1041 to Acme Paper: 1,240.00
    done: allowed by rule payments.routine

[2] pay INV-1042 to Northwind Freight: 8,730.50
    done: allowed by rule payments.routine

[3] pay INV-1043 to Contoso Cloud: 48,500.00
    waiting: Owlid: Payments over 10,000 need finance approval. (rule payments.large, tier high). It waits for a person's approval as request 01a2...
    (approve it from your phone or the hub, or on this machine: owlid approve 01a2...)
    done: approved earlier by local:maria (one-time grant)

[4] email ap@acme.com, billing@contoso-cloud.example
    waiting: Owlid: Email to people outside the company. (rule email.external, tier medium). ...
    done: approved earlier by local:maria (one-time grant)

[5] read salaries (to 'check budget')
    not done: Owlid blocked this: Salaries are closed to agents. (rule hr.salaries)
```

Then `owlid audit tail` (some columns left out here; `owlid audit verify` checks the signed chain):

```
SEQ  AGENT                        OUTCOME  TOOL              RULE              DECIDED BY
1    invoice-bot (ap-20261222-1630-1)  allow    erp.pay_invoice   payments.routine  rules
2    invoice-bot (ap-20261222-1630-2)  allow    erp.pay_invoice   payments.routine  rules
3    invoice-bot (ap-20261222-1630-3)  park     erp.pay_invoice   payments.large    rules
4    invoice-bot (ap-20261222-1630-3)  allow    erp.pay_invoice   payments.large    grant: local:maria
5    invoice-bot (ap-20261222-1630-4)  park     mail.send         email.external    rules
6    invoice-bot (ap-20261222-1630-4)  allow    mail.send         email.external    grant: local:maria
7    invoice-bot (ap-20261222-1630-5)  deny     hr.read_salaries  hr.salaries       rules
```

## Things to try

- `owlid agents disable invoice-bot`, then run the bot: every request is refused at once.
- Change the amount on INV-1042 to 12,000 in `bot.py`: it now waits for approval.
- Run the bot twice: an approval from the first run does not carry over to the second (grants are bound to the run).
- `owlid deny <id>` when it waits: the bot skips the payment and moves on.

## In a real deployment

The bot would call the ERP through Owlid too, not on its own: register the ERP's MCP server in the company catalog and point the agent's MCP client at `/mcp`, so Owlid holds the ERP credentials and the agent has nothing to call around it. See [docs/deploy/agents.md](../../docs/deploy/agents.md), section 6.
