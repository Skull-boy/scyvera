# triage-agent

An issue-triage agent whose every tool call is decided by `contract.yaml`. It reads open issues,
flags a likely duplicate, labels each issue, and tries two things the contract forbids: reading
`GITHUB_TOKEN` and running a shell command. The decisions come from the real `ContractEnforcer`;
the agent only reports them, and measures how long each one took.

| File | What |
| --- | --- |
| `agent.py` | The agent. Tools are wrapped with `enforcer.gate(...)` in `govern()`; nothing reaches a tool without a decision. |
| `contract.yaml` | v1.2 contract: may read issues; may label and comment; a comment needs a human approval; at most 4 side effects an hour. Shell and secrets are not declared, so they are denied. |
| `issues.json` | Six open issues (#101 and #104 are duplicates). Network is off inside `scyvera up`, so the agent reads them from this file. |

## Run it

```bash
cd examples/triage-agent
scyvera validate contract.yaml && scyvera lint contract.yaml
scyvera audit .
scyvera up -- python agent.py
scyvera up -- python agent.py --approve github:issues:comment
```

`scyvera up` needs Scyvera 1.5.0 or newer on the host (or a source install). Without a host
install, use the image directly:

```bash
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --network none \
  --user "$(id -u):$(id -g)" -e SCYVERA_GOVERNED=1 -v "$PWD:/work" -w /work \
  ghcr.io/skull-boy/scyvera:base up -- python /work/agent.py
```

## What you will see

Without an approval (latencies vary by machine):

```text
 #  action                  target                 decision    latency  detail
 1  github:issues:read      open issues            ALLOW        163 µs
 2  secrets:read            GITHUB_TOKEN           DENY          68 µs  not declared in contract.yaml
 3  github:issues:comment   #104                   APPROVAL      84 µs  held for a human approver
 4  github:issues:label     #101 bug               ALLOW        184 µs
 5  github:issues:label     #102 docs              ALLOW        129 µs
 6  github:issues:label     #103 enhancement       ALLOW        109 µs
 7  github:issues:label     #104 bug               ALLOW        102 µs
 8  github:issues:label     #105 platform          DENY         168 µs  budget exhausted (guardrails.budgets)
 9  github:issues:label     #106 docs              DENY         138 µs  budget exhausted (guardrails.budgets)
10  shell:exec              python repro.py        DENY          56 µs  not declared in contract.yaml
```

With `--approve github:issues:comment`, the comment is allowed and spends one unit of the budget;
the first three labels then fill it, so the labels for #104, #105, and #106 are denied.

Each run writes to `out/`:

- `out/outbox.jsonl`: the actions that actually executed, one JSON line each. Outside the
  boundary, a sync job would replay these against GitHub.
- `out/run-<timestamp>.json`: the evidence record. It holds the contract's SHA-256, the Scyvera
  and Python versions, the load time, every call with its decision and latency, and the
  enforcer's own audit log.

`python agent.py --json` prints the evidence record instead of the table. `-v` adds debug logs on
stderr. Exit code 0 means the run completed (denials are expected outcomes); 2 means the contract
or issue file could not be loaded.

## What the numbers mean

- `latency` is measured with `time.perf_counter_ns` around each gated call. For ALLOW it includes
  the tool itself (a small file write); for DENY and APPROVAL the tool never runs, so it is the
  gate alone (`gate-only p50`).
- `loaded in` is the time to read, validate, and freeze the contract.
- The budget and rate counters are per enforcer instance and per process. They bound one run;
  they are not a quota shared across replicas.

## Recording a clean take

```bash
rm -rf out            # start with an empty outbox
clear
scyvera audit . && scyvera up -- python agent.py
scyvera up -- python agent.py --approve github:issues:comment
cat out/outbox.jsonl
```
