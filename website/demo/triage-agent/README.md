# triage-agent: the sample agent in the demo video

A stand-in agent used to record scenes 2 and 3 of `website/public/media/scyvera-demo.mp4`. It is not
part of the product. It gates three calls through the real `ContractEnforcer` and prints the
decision for each; the decisions come from the enforcer, not from the script.

| File | What |
| --- | --- |
| `agent.py` | Loads `contract.yaml` and attempts `github:issues:read`, `github:issues:comment`, `shell:exec` |
| `contract.draft.yaml` | Exactly what `scyvera audit . --generate contract.yaml --pack github-safe` wrote |
| `contract.yaml` | The draft plus six reviewed lines: the read permission, the comment side effect, its approval |
| `issues.json` | Local fixture returned by the allowed read (network is off inside `scyvera up`) |

Reproduce it:

```bash
cd website/demo/triage-agent
mv contract.yaml contract.reviewed.yaml
scyvera audit . --generate contract.yaml --pack github-safe   # writes the draft
diff contract.yaml contract.draft.yaml   # identical; system.name comes from the folder name
mv contract.reviewed.yaml contract.yaml
scyvera validate contract.yaml && scyvera lint contract.yaml
scyvera up -- python agent.py
```

Expected output of the last command (the `scyvera up:` line prints once on the host and once inside
the container):

```text
scyvera up: project: none detected; contract: contract.yaml; network: none; workspace: read-write
scyvera up: project: none detected; contract: contract.yaml; network: none; workspace: read-write
contract.yaml loaded, sha256 1a4f6e0b701d, default deny
  github:issues:read      ALLOW
  github:issues:comment   APPROVAL  held for a human
  shell:exec              DENY      not declared in contract.yaml
3 decisions written to the audit log
```
