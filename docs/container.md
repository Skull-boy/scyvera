# Container images

Scyvera provides three multi-arch container targets, so a user can get the full
control plane without installing a language runtime, and can run an agent in
any of the three supported languages without choosing a "runtime package."

| Image | Contains | Use |
|---|---|---|
| `ghcr.io/skull-boy/scyvera:control` | Python control plane | `audit` (including `--generate`), `init`, `validate`, `lint`, `check`, `vectors` |
| `ghcr.io/skull-boy/scyvera:base` | control plane + Python, Node, and Rust toolchains on Debian/glibc | default; supports glibc binaries and manylinux wheels |
| `ghcr.io/skull-boy/scyvera:base-alpine` | the same toolchains on Alpine/musl | smaller opt-in alternative for musl-compatible workloads |

Publishing targets `linux/amd64` and `linux/arm64` with SBOM and provenance
attestations. CI builds and smoke-tests all three images on image-related pull
requests, `main`, and tags. Publishing is a maintainer command (see below)
that builds multi-arch and signs the image digest.

The shared guard is specified in
[RFC 0006](../rfcs/0006-runtime-containment.md) and is not shipped yet.
`scyvera up` and the images are shipped.

## Pull the published images

```bash
docker pull ghcr.io/skull-boy/scyvera:control
docker pull ghcr.io/skull-boy/scyvera:base
```

The packages are public; no registry login is needed to pull.

The current release record — index digests, tags, in-image versions, audit
result, and signer identity — is in
[releases/1.5.0-container-images.md](releases/1.5.0-container-images.md).
Local changes do not update GHCR: the Debian default and new `base-alpine` tag
require a maintainer publish before they are available from the registry.

## Build locally (maintainers)

```bash
docker build -f Containerfile --target control -t scyvera:control .
docker build -f Containerfile --target base    -t scyvera:base .
docker build -f Containerfile --target base-alpine -t scyvera:base-alpine .
```

Use `scyvera up --image scyvera:base -- ...` for the local Debian build, or
`scyvera up --image scyvera:base-alpine -- ...` to opt into Alpine.

Builds require Docker with BuildKit/buildx.

- `control`: distroless Python 3.13 on Debian 13, without a shell or pip.
- `base`: Debian 13 slim/glibc with Python 3.12, Node 22, Rust 1.100, and native build tools.
- `base-alpine`: Alpine 3.23/musl with the same toolchain versions and native build tools.

All run as non-root. Base images are pinned by tag and SHA256 digest for
reproducible builds; update the digests deliberately to receive upstream fixes.
`base` is also the default when building without `--target`. Choose it for
glibc compatibility; `base-alpine` requires musllinux wheels or source builds
instead of manylinux-only wheels.

Dependencies are resolved once into `uv.lock`. The image build exports that lock
with `uv export --frozen` and installs the result with hash verification, so the
same commit produces the same runtime dependency set. Change dependencies in
`pyproject.toml`, then refresh the lock deliberately:

```bash
uv lock
uv lock --check
```

## Publish (maintainers)

Publishing is a host-side command, not a job in the pull-request gate. The gate
must not hold a registry credential, and a new CI publish workflow would add a
governed `AU-CI-002` finding and change the pinned `92/82/2` covenant. That is
a contract decision, not a side effect of shipping an image.

```bash
docker login ghcr.io
python -m tools.publish_container --version 1.5.0            # dry run
python -m tools.publish_container --version 1.5.0 --push     # publish
```

The command builds all three targets for `linux/amd64` and `linux/arm64`, attaches
BuildKit SBOM and provenance attestations, pushes stable, version, and commit
tags, and signs the resulting digest with `cosign` (keyless):

```text
ghcr.io/skull-boy/scyvera:control
ghcr.io/skull-boy/scyvera:control-1.5.0
ghcr.io/skull-boy/scyvera:control-sha-<short>
ghcr.io/skull-boy/scyvera:base
ghcr.io/skull-boy/scyvera:base-1.5.0
ghcr.io/skull-boy/scyvera:base-sha-<short>
ghcr.io/skull-boy/scyvera:base-alpine
ghcr.io/skull-boy/scyvera:base-alpine-1.5.0
ghcr.io/skull-boy/scyvera:base-alpine-sha-<short>
```

It never accepts or stores a registry token. Requirements: Docker with buildx,
`cosign`, a GHCR login, and an arm64 builder or QEMU/binfmt registered with
buildx. `--no-sign` exists for local tests only; a release image must be
signed.
Use `--target base-alpine` to publish only Alpine; `--target all` is the default.
The legacy `--target both` still selects only `control` and `base`.

CI publishing is intentionally absent. If the project later decides to publish
from CI, the contract must declare the container publish capability and the
covenant must be updated deliberately.

## Scan any repository

The control plane is language-neutral. `audit` already scans `.py`, `.js`,
`.ts`, and `.rs`, so a Python-only, Node-only, or Rust-only user can audit a
polyglot repository with the same command:

```bash
docker run --rm -v "$PWD:/work:ro" ghcr.io/skull-boy/scyvera:control audit /work
```

The mount is read-only. `audit` never writes to the scanned tree.

## Draft and verify a contract

`init` and `audit --generate` write to the target, so mount it writable and map
the host UID. Otherwise the new file is owned by the image's user.

```bash
docker run --rm -v "$PWD:/work:rw" --user "$(id -u):$(id -g)" \
  -e HOME=/tmp ghcr.io/skull-boy/scyvera:control init /work/contract.yaml

docker run --rm -v "$PWD:/work:ro" ghcr.io/skull-boy/scyvera:control validate /work/contract.yaml
docker run --rm -v "$PWD:/work:ro" ghcr.io/skull-boy/scyvera:control lint /work/contract.yaml
```

## Run the conformance suite

The image bakes the pinned suite in at `/opt/scyvera/vectors`, so conformance
does not need a checkout:

```bash
docker run --rm ghcr.io/skull-boy/scyvera:control vectors --root /opt/scyvera/vectors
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
dropped, `no-new-privileges`, host UID/GID, a writable workspace, network
`none`, and the published `ghcr.io/skull-boy/scyvera:base` image. Opt in with
`--network bridge`; freeze the tree with `--workspace-ro`; repeat
`--env KEY=VALUE`; use `--image scyvera:base` for a local build.

On the host, `up` launches the base image; inside the image it executes in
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
  ghcr.io/skull-boy/scyvera:base up -- python /work/agent.py
```

For a raw process instead of a `scyvera` subcommand, override the entrypoint:

```bash
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --network none \
  -v "$PWD:/work" -w /work \
  --entrypoint node ghcr.io/skull-boy/scyvera:base /work/agent.js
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
  ghcr.io/skull-boy/scyvera:base <args>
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
