# budget-agent: the guardrails image on the site

A stand-in agent for `public/media/proof/guardrails.webp`. Its v1.2 contract allows comments but
caps side effects at three per hour. The agent asks for five; the real `ContractEnforcer` decides.

```bash
cd website/demo/budget-agent
scyvera validate contract.yaml && scyvera lint contract.yaml
scyvera up -- python agent.py
```

Expected output (the `scyvera up:` line prints once on the host and once in the container):

```text
  comment on #41   ALLOW
  comment on #42   ALLOW
  comment on #43   ALLOW
  comment on #44   DENY   guardrails.budgets
  comment on #45   DENY   guardrails.budgets
3 of 5 side effects ran; the budget resets after 1h
```

Counters are per enforcer instance and per process; they are not a distributed quota.
