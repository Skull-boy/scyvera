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
on pull requests, and both images on `main` and tags. Publishing is a
maintainer command (see below) that builds multi-arch images with SBOM and
provenance attestations and signs them. Until you publish, build locally with
the commands below.

The shared guard and the `scyvera up` launcher are specified in
[RFC 0006](../rfcs/0006-runtime-containment.md) and are not shipped yet.

## Build

```bash
docker build -f Containerfile --target control -t scyvera:control .
docker build -f Containerfile --target base    -t scyvera:base .
```

The `control` target is small on purpose. The `base` target adds Node 22,
Rust 1.100, and the build tools an agent needs; it is the "one download"
image.

Every external base image is pinned by tag and digest. The Rust toolchain is
copied from a pinned `rust:1.100-slim-bookworm` stage instead of being
installed by a remote `curl | sh` script. Bump a digest deliberately; a moved
tag will not silently change the build.

## Publish (maintainers)

Publishing is a host-side command, not a job in the pull-request gate. The gate
must not hold a registry credential, and a new CI publish workflow would add a
governed `AU-CI-002` finding and change the pinned `92/82/2` covenant. That is
a contract decision, not a side effect of shipping an image.

```bash
docker login ghcr.io
python -m tools.publish_container --version 1.4.0            # dry run
python -m tools.publish_container --version 1.4.0 --push     # publish
```

The command builds both targets for `linux/amd64` and `linux/arm64`, attaches
BuildKit SBOM and provenance attestations, pushes stable, version, and commit
tags, and signs the resulting digest with `cosign` (keyless):

```text
ghcr.io/skull-boy/scyvera:control
ghcr.io/skull-boy/scyvera:control-1.4.0
ghcr.io/skull-boy/scyvera:control-sha-<short>
ghcr.io/skull-boy/scyvera:base
ghcr.io/skull-boy/scyvera:base-1.4.0
ghcr.io/skull-boy/scyvera:base-sha-<short>
```

It never accepts or stores a registry token. Requirements: Docker with buildx,
`cosign`, a GHCR login, and an arm64 builder or QEMU/binfmt registered with
buildx. `--no-sign` exists for local tests only; a release image must be
signed.

CI publishing is intentionally absent. If the project later decides to publish
from CI, the contract must declare the container publish capability and the
covenant must be updated deliberately.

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

## Run an agent: `scyvera up`

`scyvera up` applies the boundary and runs one command:

```bash
scyvera up -- python agent.py
scyvera up --path ./service -- npm start
scyvera up --dry-run -- ./target/release/agent
```

It requires `contract.yaml` in the project root and validates it before
starting. Defaults: read-only root filesystem, tmpfs `/tmp`, all capabilities
dropped, `no-new-privileges`, host UID/GID, a writable workspace, and network
`none`. Opt in with `--network bridge`; freeze the tree with
`--workspace-ro`; repeat `--env KEY=VALUE`.

On the host, `up` launches `scyvera:base`; inside the image it executes in
place. It never mounts the Docker socket.

| You have | Use |
|---|---|
| Python + Docker | `scyvera up -- ...` |
| Docker only | the explicit `docker run` below |

v0 runs the command against the mounted workspace. It does not build a derived
app image or install dependencies yet; install them in your own app image when
you need that.

## Run an agent without the CLI

The universal image has the three toolchains:

```bash
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --network none \
  -v "$PWD:/work" -w /work \
  scyvera:base up -- python /work/agent.py
```

For a raw process instead of a `scyvera` subcommand, override the entrypoint:

```bash
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --network none \
  -v "$PWD:/work" -w /work \
  --entrypoint node scyvera:base /work/agent.js
```

The image's `ENTRYPOINT` is `scyvera`; `--entrypoint` is only for a process
that is not a `scyvera` subcommand. Both forms are the same boundary.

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
- It does not interpret the contract's permissions yet. `up` validates the
  declaration and applies the container boundary; the gate and supervisor land
  with the rest of [RFC 0006](../rfcs/0006-runtime-containment.md).

The honest containment tiers are in
[RFC 0006 §4](../rfcs/0006-runtime-containment.md).
