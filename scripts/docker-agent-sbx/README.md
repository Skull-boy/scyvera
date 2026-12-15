# Docker Sandboxes verification assets (issue #126)

These files produce reproducible evidence for the DA-4 Docker Agent integration
inside a real Docker Sandboxes VM. They do not close DA-4 by themselves; see
the full procedure, checks, and evidence template in
[docs/docker-agent.md](../../docs/docker-agent.md#4-docker-sandboxes-verification-assets-issue-126--da-4).

Quick start from the repository root (requires Docker, `uv`, Docker Agent, and
a signed-in `sbx`):

```bash
bash scripts/docker-agent-sbx/build-template.sh
bash scripts/docker-agent-sbx/verify.sh
```

`verify.sh` prints the temporary evidence directory, which holds `evidence.md`,
`evidence.json`, and the raw guard traces/probe report. It always invokes
`docker agent run --sandbox` and never treats a host-only `--sandbox=false` run
as containment evidence.
