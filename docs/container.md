# Container images

Scyvera defines two container images so a user can get the full control plane
without installing a language runtime, and can run an agent in any of the three
supported languages without choosing a "runtime package."

| Image | Contains | Use |
|---|---|---|
| `scyvera:control` | Python control plane | `audit` (including `--generate`), `init`, `validate`, `lint`, `check`, `vectors` |
| `scyvera:base` | `control` + Python, Node, and Rust toolchains | run an agent in any of the three inside one image |

The image tags below are the planned names; the build definition in this
repository is the source of truth. CI builds and smoke-tests the control image
on pull requests, and both images on `main` and tags; registry publishing,
multi-arch, signing, and SBOM attestation are follow-ups. Until the tags exist,
build locally with the commands below.

The shared guard and the `scyvera up` launcher are specified in
[RFC 0006](../rfcs/0006-runtime-containment.md) and are not shipped yet.

## Build

```bash
docker build -f Containerfile --target control -t scyvera:control .
docker build -f Containerfile --target base    -t scyvera:base .
```

The `control` target is small on purpose. The `base` target adds Node 22,
Rust stable, and the build tools an agent needs; it is the "one download"
image.

## Scan any repository

The control plane is language-neutral. `audit` already scans `.py`, `.js`,
`.ts`, and `.rs`, so a Python-only, Node-only, or Rust-only user can audit a
polyglot repository with the same command:

```bash
docker run --rm -v "$PWD:/work:ro" scyvera:control audit /work
```

The mount is read-only. `audit` never writes to the scanned tree.

## Draft and verify a contract

`init` and `audit --generate` write to the target, so mount it writable and map
the host UID. Otherwise the new file is owned by the image's user.

```bash
docker run --rm -v "$PWD:/work:rw" --user "$(id -u):$(id -g)" \
  -e HOME=/tmp scyvera:control init /work/contract.yaml

docker run --rm -v "$PWD:/work:ro" scyvera:control validate /work/contract.yaml
docker run --rm -v "$PWD:/work:ro" scyvera:control lint /work/contract.yaml
```

## Run the conformance suite

The image bakes the pinned suite in at `/opt/scyvera/vectors`, so conformance
does not need a checkout:

```bash
docker run --rm scyvera:control vectors --root /opt/scyvera/vectors
```

## Run an agent

The universal image has the three toolchains, so the same image can run a
Python, Node, or Rust process:

```bash
docker run --rm -v "$PWD:/work" --entrypoint python scyvera:base /work/agent.py
docker run --rm -v "$PWD:/work" --entrypoint node   scyvera:base /work/agent.js
docker run --rm -v "$PWD:/work" --entrypoint /work/target/release/agent scyvera:base
```

The image's `ENTRYPOINT` is `scyvera`, so `--entrypoint` selects the agent
process. Without it, the arguments are parsed as `scyvera` subcommands.

The `scyvera up` flow that detects the project, builds an app image on top of
`scyvera:base`, and applies the containment flags is specified in
[RFC 0006 §7.6](../rfcs/0006-runtime-containment.md). It is not shipped yet.
Until it is, run the agent with the command above and keep the container flags
explicit.

## Container flags are part of the boundary

Docker's defaults are not a policy. For a governed run, at minimum:

```bash
docker run --rm \
  --read-only \
  --tmpfs /tmp \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" \
  -v "$PWD:/work:ro" \
  --entrypoint <command> \
  scyvera:base <args>
```

Add a network policy that matches the contract. `--network none` is the
strictest starting point; a proxy or an egress allowlist is the next step.

## What the image does not do

- It does not inject an audit hook into a **host** process. A process outside
  the container is outside the image boundary.
- It does not turn Docker's default flags into a policy; the flags above are
  the caller's responsibility until `scyvera up` generates them.
- It does not replace the host packages. `scyvera`, `@scyvera/scyvera-ts`, and
  `scyvera-rs` remain for CI and for teams that cannot run containers.

The honest containment tiers are in
[RFC 0006 §4](../rfcs/0006-runtime-containment.md).
