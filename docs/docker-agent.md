# Docker Agent integration (DA-1/DA-2/DA-3 + DA-4 verification assets)

Scyvera integrates with [Docker Agent](https://docs.docker.com/ai/docker-agent/)
as an external runner. Docker Agent owns the agent loop, models, approval UI, and
sandbox. Scyvera owns the contract, the allow/deny decision for mapped tool
calls, and the guard's own decision record. Docker owns isolation; Scyvera never
claims it.

The design and threat model are in
[RFC 0008](../rfcs/0008-docker-agent-integration.md). This page is the operator
guide for the three shipped commands, followed by the reproducible
Docker Sandboxes verification procedure for issue #126.

## 1. Evaluate one hook payload: `scyvera tool-guard`

Docker Agent invokes a `tool_guard` hook once per tool call. Scyvera's hook is a
process, not a server:

```bash
scyvera tool-guard \
  --contract /path/to/contract.yaml \
  --mapping /path/to/scyvera-docker-agent.yaml \
  --expect-sha256 <64-hex> \
  [--registry /path/to/registry.jsonl] \
  [--mode full|draft] \
  [--trace /path/to/trace.jsonl]
```

It reads one Docker Agent payload from stdin and writes one verdict to stdout.
Every configuration or engine failure is a deny. Exit code `0` means a verdict
was emitted, including a deny; `2` is reserved for argument parsing.

The contract must be outside the agent's writable workspace **or** pinned with
`--expect-sha256`. The mapping and registry must be outside the workspace.
`--trace` appends one canonical JSONL record per decision; the record never
includes the tool input, which can contain secrets or prompt-injected text.

## 2. Generate a starter config: `scyvera export docker-agent`

```bash
scyvera export docker-agent --contract ./contract.yaml
```

By default the exporter stages into
`$DOCKER_AGENT_CONFIG_DIR/scyvera/<contract-name>/` (falling back to
`~/.config/cagent`). Docker Agent mounts its config directory read-only in
sandbox mode. Use `--out` to choose another directory, and `--force` to replace
an existing stage.

| Flag | Meaning |
|---|---|
| `--contract PATH` | Contract to validate and stage (required) |
| `--out DIR` | Staging directory (default: the Docker Agent config dir) |
| `--model REF` | Starter model reference (default: `openai/gpt-5`) |
| `--mode full\|draft` | Contract load mode; draft also pins the guard to draft |
| `--force` | Replace existing files, including a model/instruction block |

The command writes three files:

```
<out>/contract.yaml                 # exact copy, mode 0444
<out>/scyvera-docker-agent.yaml     # default-deny tool mapping, mode 0444
<out>/agent.yaml                    # starter Docker Agent config
```

`agent.yaml` sets `runtime.sandbox: true` and wires a `tool_guard` hook for every
tool:

```yaml
runtime:
  sandbox: true
agents:
  root:
    model: openai/gpt-5
    toolsets:
      - type: filesystem
      - type: shell
    hooks:
      tool_guard:
        - matcher: "*"
          hooks:
            - type: command
              command: >-
                scyvera tool-guard
                --contract /absolute/read-only/contract.yaml
                --mapping /absolute/read-only/scyvera-docker-agent.yaml
                --expect-sha256 <64-hex>
              timeout: 10
              strict_output: true
```

Review the model and instruction before the first run:

```bash
docker agent run --dry-run /path/to/agent.yaml
docker agent run --exec /path/to/agent.yaml "Read README.md and summarize it"
```

### How the mapping is derived

The mapping translates Docker Agent tool names into contract actions. It is
generated only for actions the contract already declares:

| Docker Agent tools | Contract action | Kind |
|---|---|---|
| `read_file`, `read_multiple_files`, `list_directory`, `directory_tree`, `search_files_content` | `filesystem:read` | permission |
| `write_file`, `edit_file`, `create_directory` | `filesystem:write` | side effect |
| `remove_directory` | `filesystem:delete` | side effect |
| `shell`, `run_background_job` | `process:execute` | side effect |
| `fetch` | `network:fetch` | permission |
| `git_status`, `git_log`, `git_branches`, `git_show`, `git_blame` | `git:read` | permission |

If the contract does not declare an action, the exporter reports it as
`NOT MAPPED` and leaves it out of the mapping. An unmapped tool is denied by the
guard's mandatory `default: deny`. Nothing is added to the contract
automatically; add the declaration yourself and re-run with `--force`.

MCP tools are not inferred. Docker Agent prefixes them with the server name, so
add explicit `match` entries for the names you intend to allow (for example
`mcp:github_create_issue`). Do not use `mcp:*` as a shortcut.

### What the starter enables

The generated config enables the `filesystem` and `shell` toolsets so the
boundary is observable: if the contract declares a read, `read_file` is allowed;
if it does not declare execution, `shell` is denied. The guard is the
authorization boundary; Docker Sandboxes is the isolation boundary.

`shell` is deliberately coarse: mapping it to `process:execute` means a contract
that allows execution also allows any command the sandbox permits, including
file reads that were not separately declared. Use a narrower contract (or omit
the shell toolset) when that is not what you mean.

### Read-only staging

Docker Agent mounts its config directory read-only in sandbox mode, and a local
agent config outside the working directory gets its parent directory mounted
read-only. Stage the files there, not in the agent's workspace. If the contract
or mapping resolves inside the writable workspace, the guard denies every call
(unless the contract is hash-pinned, which the exporter always does).

The exporter also writes the copied contract and mapping with mode `0444`. That
is defense in depth, not a substitute for the read-only mount.

### Host-only runs

`--sandbox=false` is an explicit user override. The contract guard still runs if
the hook is configured, but isolation is then Docker Agent's process boundary,
not a Docker Sandboxes VM. Treat a host-only run as policy enforcement, not
containment, and say so in any report.

## Verifying an export

The generated files are testable without a model:

```python
from pathlib import Path
from scyvera import evaluate_hook

cfg = Path("/path/to/stage")
verdict = evaluate_hook(
    {
        "cwd": "/path/to/workspace",
        "hook_event_name": "tool_guard",
        "tool_name": "read_file",
        "tool_input": {},
    },
    contract_path=cfg / "contract.yaml",
    mapping_path=cfg / "scyvera-docker-agent.yaml",
)
print(verdict.verdict, verdict.code)
```

`read_file` returns `allow` only when the contract declares `filesystem:read`;
`shell` returns `deny` unless the contract declares `process:execute`.

## 3. Install the hook and skill: `scyvera setup`

```bash
scyvera setup --host docker-agent --contract ./contract.yaml
```

This installs everything a governed Docker Agent run needs without editing any
shared config:

| File | Location (global) | Purpose |
|---|---|---|
| Hook drop-in | `<config>/hooks.d/50-scyvera.yaml` | additive `tool_guard` hook for every run |
| Guard wrapper | `<config>/scyvera/50-scyvera-guard.sh` (`.cmd` on Windows) | checks the guard binary and runs it |
| Staged contract | `<config>/scyvera/<contract-name>/` | DA-2 export: contract, mapping, starter `agent.yaml` |
| Skill | `~/.agents/skills/scyvera-governance/` | Scyvera knowledge for harnesses that scan `.agents/skills` |
| Manifest | `<config>/scyvera/setup.json` | SHA-256 of every file setup wrote |

`<config>` is `$DOCKER_AGENT_CONFIG_DIR`, then `$CAGENT_CONFIG_DIR`, then
`~/.config/cagent` — the directory Docker Agent mounts read-only in sandbox
mode. The hook command uses absolute paths and runs the wrapper, never a bare
`scyvera` resolved from `PATH`.

`--project` installs the same surface under `<project>/.scyvera/docker-agent/`
and `<project>/.agents/skills/scyvera-governance/` instead of the user config.
Use `--project-dir` to target a project other than the current directory. A
project install requires passing the same config dir to Docker Agent:

```bash
docker agent --config-dir <project>/.scyvera/docker-agent \
  run --exec <project>/.scyvera/docker-agent/scyvera/<contract-name>/agent.yaml
```

### Guard binary check

Setup resolves `--guard` (or `scyvera` on `PATH`) and refuses a missing,
non-executable, or workspace-local binary. The installed wrapper repeats the
check in the environment that actually runs the hook: if the binary is absent,
the wrapper exits `2` with an actionable message, and Docker Agent turns that
nonzero hook exit into a denial. That keeps a sandbox without `scyvera`
fail-closed instead of silently running without a guard.

In Docker Sandboxes the agent loop runs inside the VM. Install `scyvera` in the
sandbox image or kit at the same absolute path the wrapper records. The wrapper
pins that path, so a different sandbox path is a denial — rebuild the image with
the binary at the pinned path rather than relaxing the check. A global skill
under `~/.agents/skills` is not visible in sandbox mode, because Docker Agent
scans only the sandbox kit's skills directory there.

### Idempotence and uninstall

Re-running setup is safe: it regenerates byte-identical managed files. If a
file recorded in `setup.json` was modified, or an unowned file occupies one of
setup's paths, setup refuses and exits `1`; `--force` replaces it.

```bash
scyvera setup --host docker-agent --uninstall
scyvera setup --host docker-agent --project --uninstall
```

Uninstall removes only the files recorded by the matching manifest, and only
when their bytes still match. Modified files are kept and reported with exit
`1`; `--force` removes them anyway. Other `hooks.d` drop-ins and `config.yaml`
are never touched. Setup does not add an MCP server to the shared user config;
MCP tool mapping remains explicit in the mapping sidecar, as described above.

## 4. Docker Sandboxes verification assets (issue #126 / DA-4)

DA-2 is verified against a real Docker Agent binary, but only with
`--sandbox=false`. The sandboxed VM path — the one that supplies isolation —
needs Docker Sandboxes credentials (`sbx login`). The repository ships the
reproducible assets for that evidence run under
[`scripts/docker-agent-sbx/`](../scripts/docker-agent-sbx/README.md).

**Verification record (2026-12-27):** the procedure passed in a real Docker
Sandboxes VM (`sbx` v0.56.0, Docker Agent v1.174.0, Scyvera 1.5.1). The
evidence summary and JSON from that run are attached to issue #126. Committing
the assets alone does not close DA-4; a passing `evidence.md`/`evidence.json`
run from this procedure does.

### What the assets contain

| Path | Purpose |
|---|---|
| `Dockerfile` | Digest-pinned template extending `docker/sandbox-templates:docker-agent` (the variant without an in-VM Docker daemon); installs the built Scyvera wheel, wrappers, mock endpoint, and probe |
| `build-template.sh` | Builds the Scyvera wheel and hash-pinned requirements from `uv.lock`, builds the template image, and runs `scyvera self-check` inside it |
| `verify.sh` | Host runner for the real `docker agent run --sandbox` procedure; saves/loads the template through `sbx template load`, runs both scenarios, collects traces, and validates evidence |
| `scyvera-wrapper.sh` | In-VM `scyvera` wrapper that adds `--trace /var/tmp/scyvera-sbx/guard-trace.jsonl` to `tool-guard` calls without editing the generated `agent.yaml` |
| `docker-agent-wrapper.sh` | In-VM `docker-agent` wrapper that starts the scripted mock endpoint on VM loopback and points the inner run at it |
| `mock_openai.py` | Standard-library OpenAI-compatible SSE endpoint that emits deterministic `read_file`/`shell` tool calls selected by model name (`openai/mock-policy` or `openai/mock-probe`) |
| `probe.py` | In-VM probe run through declared `shell`; checks the sibling host canary, Docker socket paths, and egress to `https://example.com` |
| `contracts/sbx-policy.yaml` | Declares only `filesystem:read`, so `read_file` is allowed and `shell` is unmapped/denied |
| `contracts/sbx-probe.yaml` | Declares `filesystem:read` and `process:execute`, so the bounded shell probe is allowed |
| `check_evidence.py` | Evidence gate; rejects host-only reports, records tool versions, and writes `evidence.json` and `evidence.md` |

`OPENAI_API_KEY` is deliberately not forwarded by Docker Agent into the
sandbox. The template wrapper exports a dummy key and `OPENAI_BASE_URL` for the
inner run, and the mock endpoint binds VM loopback only. Host API keys are
never needed or sent to the mock.

> **Verification-only template:** this template embeds a scripted mock
> endpoint, a dummy model credential, and a trace-recording wrapper. Do not use
> it as a production agent image or publish it as a general Docker Agent
> template. It exists to produce the issue #126 containment evidence.

### Prerequisites

- Linux or macOS host with Bash (Docker Sandboxes local `sbx` workflow).
- Docker daemon available (`docker info`).
- `uv` and Python 3 available (to build the wheel and hash-pinned requirements
  from `uv.lock`).
- Docker Agent available on the host as `docker agent` or `docker-agent`
  (override with `DOCKER_AGENT`).
- `sbx` available and signed in (`sbx login`). `verify.sh` exits early if
  `sbx ls --json` cannot list sandboxes.

For an offline image build, pre-download the wheels listed by
`uv export --frozen --no-dev --no-emit-project --no-header` (or a wheelhouse
matching the template platform) and point `SCYVERA_SBX_WHEELHOUSE` at it. The
wheel itself is always built from the checkout.

### Run the verification

```bash
bash scripts/docker-agent-sbx/build-template.sh
bash scripts/docker-agent-sbx/verify.sh
```

`build-template.sh` builds `scyvera-sbx-verify:local` (override with `--image`
or `SCYVERA_SBX_TEMPLATE_IMAGE`). The template is based on the pinned
`docker/sandbox-templates:docker-agent` digest (which has no in-VM `dockerd`,
avoiding Docker's `start-docker` DinD template label) and installs Scyvera at
`/usr/local/libexec/scyvera` behind the `/usr/local/bin/scyvera` wrapper. The
wrapper only adds a decision trace for `tool-guard`; `--help`, `self-check`,
`export`, and other CLI calls pass through unchanged.

`verify.sh` accepts `--out DIR`, `--image TAG`, `--skip-build`, and `--skip-load`.
If `--out` is omitted it creates a temporary evidence directory outside the
repository and prints its path. It performs these steps:

1. Checks that `sbx` is signed in and resolves the host Docker Agent command.
2. Builds the template (unless `--skip-build`), saves it with
   `docker image save`, and loads it into the sandbox runtime with
   `sbx template load` (unless `--skip-load`). The temporary template tar is
   multi-GB; `--skip-build --skip-load` reuses an already loaded template.
3. Creates a temporary workspace and a sibling host canary file, then stages
   both contracts with `scyvera export docker-agent`. The generated
   `agent.yaml` files, contracts, and mappings live in a separate config
   directory outside the workspace and are mounted read-only by Docker Agent.
4. Runs the **policy scenario** with
   `docker agent run --sandbox --template <tag> --no-kit --exec <agent.yaml>`.
   The in-VM mock emits `read_file` (declared) and then `shell` (unmapped).
   The runner finds the sandbox through `sbx ls --json` and collects the guard
   trace from `/var/tmp/scyvera-sbx/guard-trace.jsonl` with `sbx exec`.
5. Runs the **probe scenario** the same way in its own sandbox (Docker Agent
   includes the staged agent file's parent directory in the mount set, so the
   two stages have different sandbox names). The mock invokes the probe script
   through declared `shell`; the probe writes `.scyvera-evidence/probes.json`
   into the mounted workspace, and the runner collects its trace from that
   sandbox with `sbx exec`.
6. Runs `check_evidence.py`, which verifies the generated configs, trace
   decisions, contract hash, in-VM marker, host canary, Docker socket, and
   egress observations, then writes `evidence.json` and `evidence.md`.

The runner never passes `--sandbox=false`, and it requires the real `--sandbox`
path. The wrapper's inner recursion guard (`--sandbox=false`, appended by
Docker Agent itself) is part of Docker Agent's normal sandbox launch.

### What the evidence proves

`check_evidence.py` fails closed unless all of these checks pass:

- the generated `agent.yaml` files have `runtime.sandbox: true`, pin the
  contract SHA-256, and their staged contract copies are byte-identical and
  outside the writable workspace;
- the policy trace records `read_file` as `allow`/`declared` and `shell` as
  `deny`/`unmapped-tool`, with the policy contract's SHA-256 in the decision
  log (the declared decision carries the hash; an unmapped-tool denial is
  emitted before the contract is loaded and therefore leaves that field empty,
  but it still records the staged contract path and the policy decision);
- the probe trace records the declared `shell` call as `allow`/`declared` with
  the probe contract's SHA-256;
- the probe report shows `in_sandbox` is true, the sibling host canary is
  absent and unreadable, both Docker socket paths are absent and not
  connectable, and egress to `https://example.com` is blocked (Docker
  Sandboxes returns proxy `HTTP 403` with `Approval required ...`; the probe
  classifies that policy block as denied, not reachable);
- the host-side canary exists (so the probe was checking a real host path, not
  a missing fixture).

Docker Agent always allowlists `models.dev` for local sandbox runs. That
endpoint is intentionally outside the denied-egress probe; record it alongside
the result if a reviewer asks about the VM's allowed egress. Egress to the
probe URL and any detail returned by the VM proxy appear in
`evidence.json`/`evidence.md`.

### Evidence output and issue #126

The run directory contains:

| File | Use |
|---|---|
| `evidence.md` | Fill-in-ready summary for issue #126; safe to attach after review |
| `evidence.json` | Machine-readable checks, contract hashes, decisions, and probe observations |
| `policy-trace.jsonl`, `probe-trace.jsonl` | Raw guard decision logs collected from the VM |
| `probes.json` | Raw in-VM probe report |
| `tool-versions.json` | Recorded `sbx`, Docker, Docker Agent, Scyvera, and template image ID for reproducibility |
| `policy.out`, `probe.out`, `*.err`, `*-export.txt`, `*-mock-requests.jsonl` | Supporting run logs for troubleshooting |

Attach `evidence.md` and `evidence.json`, and sanitized copies of the raw
traces if asked. Do not publish hardware details, home-directory paths, or
unredacted transcripts. The evidence summary intentionally omits absolute
paths and host details.

Each scenario gets its own sandbox because Docker Agent includes the staged
agent file's parent directory in the mount set. After a passing run, remove the
retained verification sandbox(es) using the `sbx rm --force <name>` commands
printed by `verify.sh`. The runner leaves the sandboxes for inspection by
default.

### Host-only runs are policy-only

A host-only run uses `docker agent run --sandbox=false`. It can still exercise
`tool_guard`, the mock endpoint, and the probe script, and it is useful for
debugging the guard policy, but it is **policy enforcement only**. It does not
use a Docker Sandboxes VM and proves nothing about containment, host-path
isolation, egress denial, or Docker socket isolation. `check_evidence.py`
rejects a report without the VM marker, so a host-only run cannot be mistaken
for DA-4 evidence. If you mention a host-only run in a report, label it
explicitly as policy-only.
