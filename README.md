# gitiverse

Decentralised peer-to-peer Git forge built on `wire-mesh`.

`gitiverse` is built for developers and teams who want peer-to-peer Git hosting, CRDT-backed issues and pull requests, sandboxed CI check attestations, and private repository sharing without relying on a central server. It pairs standard Git repositories with cryptographically signed ref snapshots, single-use magic-link sharing, and capability-based access control over mutual-TLS `wire-mesh` transports and `HubMailbox` store-and-forward relays.

## Architecture

- **`gitiverse-core`**: Deterministic identifiers (`RepoId`, `ActorId`), signed repository manifests (`RepoManifest`), monotone signed ref snapshots (`SignedRefMap` with optional offline COSE `writer_token`), capability evaluation (`evaluate_access`, including native mTLS repo-authority grants), compact `#fragment` invite payloads (`InvitePayload`), and wire protocol messages (`GitiverseRequest` / `GitiverseResponse`).
- **`gitiverse-git`**: CLI-backed Git object and ref operations (`CliGitStore`), quarantine pack ingestion (`quarantine_ingest`), packfile building (`build_pack`), mergeability checks, diff summaries, and canonical serialisation.
- **`gitiverse-cob`**: Signed causal DAGs stored under `refs/cobs/*` and folded into strongly eventually consistent governance (`GovernanceState`), issue (`IssueState`), and pull-request (`PatchState`) projections with maintainer quorum checks.
- **`gitiverse-ci`**: Declarative `.gitiverse/ci.{yml,yaml,toml}` specifications, signed check attestations (`CheckAttestation`), merge-gate enforcement (`evaluate_merge_gate`), container sandbox execution (`ContainerSandbox`), and opt-in allowlisted local execution (`LocalProcessSandbox`).
- **`gitiverse-node`**: Uniform node daemon and runtime binding mTLS/WebSocket transports (with WebPKI root verification for `wss://`), optional `RelayHub` and `HubMailbox`, end-to-end encrypted offline invite bundles and private `HubMailbox` updates (`EncryptedPrivateUpdate`), transitive peer discovery, non-destructive multi-writer ref convergence (`refs/peers/<signer>/heads/<branch>`), event-driven background sync gossip, zero-config Tailscale discovery, UDP multicast LAN discovery, automatic hub/LAN-to-direct mTLS upgrades, bulk packfile streaming (`BulkSender` / `BulkReceiver`), durable invite and revocation stores (`InviteStore` / `RevocationStore`), CI runner orchestration, an embedded pure-Rust Axum Web UI (`127.0.0.1:9420`), and Unix domain socket IPC (`0600`).
- **`gitiverse`**: Unified crate exposing the library facade (`core`, `git`, `cob`, `ci`, `node`), the `gitiverse` CLI client and daemon (`init`, `daemon`, `web`, `id`, `peer`, `repo`, `share`, `join`, `clone`, `invite`, `open`, `install-handler`, `uninstall-handler`, `token`, `issue`, `pr`, `checks`), and the `git-remote-gitiverse` standard `gitremote-helpers(7)` binary enabling `git clone`, `git fetch`, and `git push` against `gitiverse://<repo-id>` URLs.

## Installation

### Prerequisites

- Git 2.30+ on `PATH`
- Rust toolchain (only when building from source or installing via `cargo install`)

### Homebrew Tap (macOS and Linux)

This repository doubles as a self-hosted Homebrew tap containing [Formula/gitiverse.rb](Formula/gitiverse.rb):

```sh
brew tap exadev/gitiverse https://github.com/ExaDev/gitiverse
brew install exadev/gitiverse/gitiverse
```

To build the latest `main` branch from source:

```sh
brew install --HEAD exadev/gitiverse/gitiverse
```

To run `gitiverse daemon start` as a managed background service:

```sh
brew services start exadev/gitiverse/gitiverse
```

### crates.io and Prebuilt Archives

Install published releases of `gitiverse` and `git-remote-gitiverse` from crates.io:

```sh
cargo install gitiverse
```

Prebuilt binary tarballs (`gitiverse` and `git-remote-gitiverse`) for `aarch64-macos`, `x86_64-macos`, `aarch64-linux`, and `x86_64-linux` are attached to each tagged release on [GitHub Releases](https://github.com/ExaDev/gitiverse/releases). To install directly from a local git clone:

```sh
cargo install --locked --path crates/gitiverse
```

## Quick Start

Start the node daemon with zero prior setup (`gitiverse daemon start` runs in the foreground, automatically generates an identity under `$GITIVERSE_HOME` or `~/.local/share/gitiverse`, writes default configuration on first run, listens for mTLS peers on `0.0.0.0:9418`, connects to `wss://mesh.exadev.io/`, enables Tailscale and LAN discovery automatically when available, and starts the local Web UI on `http://127.0.0.1:9420/`):

```sh
gitiverse daemon start
```

Open a second terminal for CLI commands (or run `gitiverse daemon start` via `brew services start exadev/gitiverse/gitiverse`), and use `gitiverse daemon status` or `gitiverse daemon stop` to inspect or stop the running daemon.

To write a non-default configuration before running `gitiverse daemon start`, initialise explicitly with `gitiverse init` (supports `--listen`, `--web-listen`, `--no-web`, `--no-hub`, `--no-tailscale`, `--no-lan`, and `--hub <addr>`). LAN discovery binds UDP `0.0.0.0:47777` by default, so when running multiple daemons on the same machine pass `--no-lan` alongside distinct `--listen` and `--web-listen` (or `--no-web`) options; add `--no-hub` for fast local-only testing without connecting to `wss://mesh.exadev.io/`:

```sh
gitiverse init --no-hub --no-tailscale --no-web --no-lan --listen 127.0.0.1:9418
gitiverse init --hub wss://hub.example.com/
gitiverse daemon start
```

### Share a Private Repository in One Command

With a daemon running, run `gitiverse share` inside any committed Git working tree to create a private repository, push all branches and tags, mint a single-use magic link, and publish an encrypted offline bundle to connected `HubMailbox` relays (disable offline mailbox fallback with `--no-offline`). Running `gitiverse share` without `--repo` creates a new repository each time; pass `--repo <repo-id>` to mint additional invite links for an already-shared repository:

```sh
gitiverse share
# Or mint another invite link for an existing shared repository:
gitiverse share --repo <repo-id>
```

`gitiverse share` prints three link forms carrying the same 128-bit single-use secret solely in the URL `#fragment`:

- **HTTPS launcher link**: `https://exadev.github.io/gitiverse/open#<payload>` (static client-side page offering **Open via `gitiverse://` handler**, **Open in local Web UI**, and a copyable CLI command)
- **Native URI**: `gitiverse://invite#<payload>`
- **Local Web UI link**: `http://127.0.0.1:9420/#invite=<payload>`

Your peer can accept the invite and clone into an optional `[DEST]` directory (defaulting to the repository name) with a peer-agnostic `gitiverse://<repo-id>` remote using any of those link forms (supporting multi-peer failover and encrypted private `HubMailbox` store-and-forward sync when an inviter later goes offline):

```sh
gitiverse join 'gitiverse://invite#<payload>' [DEST]
# Or pass any invite link, gitiverse://<repo-id>, or bare RepoId directly to clone:
gitiverse clone 'gitiverse://invite#<payload>' [DEST]
```

To allow non-maintainer collaborators to onboard further collaborators (`--cap write` / `read` / `maintain`) without requiring the original inviter to remain online, pass `--delegations <N>` (`1` for live re-sharing, `2` to include offline encrypted `HubMailbox` invites):

```sh
gitiverse share --cap write --delegations 1
```

Repository maintainers can also promote peers directly (`gitiverse repo maintainer add <repo-id> <actor-id>`), authorising them without a delegation hop limit. Diverged concurrent pushes preserve every collaborator's commits non-destructively under `refs/peers/<signer>/heads/<branch>` so another peer's work is never overwritten, and the interactive daemon synchronises known repositories automatically on peer directory changes, mailbox notices, and periodic intervals.

To make clicked `gitiverse://` links open directly into your local Web UI confirmation prompt, register the OS protocol handler once per machine:

```sh
gitiverse install-handler
```

List or revoke active invitations (which also revokes tokens issued from that invite, online and offline):

```sh
gitiverse invite list
gitiverse invite revoke <invite-id-hex>
```

### Manual Git Remote Workflow

For direct control over repository creation, visibility (`--visibility public|private`, defaulting to `public`), and explicit peer connections while a daemon is running:

```sh
gitiverse repo create my-repo --visibility private --description "Peer-to-peer repository"
# Copy the 64-character hex <repo-id> after gitiverse: into git remote add below
# (`gitiverse://gitiverse:<repo-id>` is also accepted)
mkdir my-repo && cd my-repo
git init -b main
echo "# my-repo" > README.md
git add . && git commit -m "Initial commit"
git remote add origin gitiverse://<repo-id>
git push -u origin main
```

When peers are on the same tailnet, LAN, or connected through `wss://mesh.exadev.io/`, you can clone directly by repository ID (`gitiverse://<repo-id>`) or target a specific peer (`gitiverse://<peer-actor>/<repo-id>`; run `gitiverse id` on the host machine to display its `ActorId`). For an explicit direct connection over mTLS (default port `9418`), connect before cloning:

```sh
gitiverse peer connect 192.0.2.10:9418
git clone gitiverse://<repo-id>
```

### Local Web UI

The daemon serves the embedded pure-Rust Web UI at `http://127.0.0.1:9420/` by default (`--no-web` disables it). You can also launch the Web UI standalone over local repositories when the daemon is stopped (or started with `--no-web` so port `9420` is free):

```sh
gitiverse web --listen 127.0.0.1:9420
```

## Building and Testing from Source

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --bins --locked
cargo test --workspace --locked
```

Compiled binaries are written to `target/debug/gitiverse` and `target/debug/git-remote-gitiverse`.

## Where to Go Next

- Start sharing immediately with `gitiverse daemon start` followed by `gitiverse share` in any committed Git repository.
- Review the static browser launcher source in [docs/open/index.html](docs/open/index.html) or open `http://127.0.0.1:9420/` while the daemon is running.
- Explore subcommands and `--json` automation options with `gitiverse --help` and `gitiverse <command> --help`.

## Getting Help

- Run `gitiverse --help` or `gitiverse <command> --help` for usage, flags, and examples.
- File bug reports or feature requests in [GitHub Issues](https://github.com/ExaDev/gitiverse/issues).

## Releases, Formula Rendering, GitHub Pages, and crates.io Publishing

Releasable Conventional Commits landing on `main` trigger [ci.yml](.github/workflows/ci.yml) automatically: `convco` computes the next Cargo-aligned SemVer bump ([.convco](.convco)), `scripts/set-release-version.sh` updates workspace crate versions and `Cargo.lock`, `build-release` builds archives for `aarch64-macos`, `x86_64-macos`, `aarch64-linux`, and `x86_64-linux`, and `release` updates [Formula/gitiverse.rb](Formula/gitiverse.rb), commits `chore(release): prepare release v<version>`, pushes the `v<version>` tag, and publishes the GitHub Release. Manual `workflow_dispatch` runs also accept an explicit `bump` override (`auto`, `patch`, `minor`, `major`).

The `commits` job validates PR commits with `convco check`, while `crates` verifies workspace crate metadata, root version alignment, and internal sibling constraints via `cargo metadata --locked --no-deps --format-version 1` and `jq`, lists packaged files with `cargo package --locked --list`, and runs `cargo publish --locked --dry-run` across all six publishable workspace crates. After a release publishes to GitHub, `publish-crates` verifies `https://index.crates.io` readiness, exchanges a short-lived OIDC token via `rust-lang/crates-io-auth-action` (`id-token: write`, no stored registry secret), and publishes unpublished workspace crates via `cargo publish --locked` in dependency order (`gitiverse-core`, `gitiverse-git`, `gitiverse-cob`, `gitiverse-ci`, `gitiverse-node`, `gitiverse`). Static pages under `docs/` deploy to GitHub Pages via [pages.yml](.github/workflows/pages.yml).

## Licence

MIT
