# Docker Agent integration (DA-1/DA-2/DA-3)

Scyvera integrates with [Docker Agent](https://docs.docker.com/ai/docker-agent/)
as an external runner. Docker Agent owns the agent loop, models, approval UI, and
sandbox. Scyvera owns the contract, the allow/deny decision for mapped tool
calls, and the guard's own decision record. Docker owns isolation; Scyvera never
claims it.

The design and threat model are in
[RFC 0008](../rfcs/0008-docker-agent-integration.md). This page is the operator
guide for the three shipped commands.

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
