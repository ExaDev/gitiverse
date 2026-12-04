# gitiverse

Decentralised peer-to-peer Git forge built on `wire-mesh`.

`gitiverse` pairs standard Git repositories with cryptographically signed ref snapshots, CRDT-backed collaboration objects (governance, issues, pull requests, and reviews), sandboxed CI check attestations, and capability-based access control over mutual-TLS `wire-mesh` transports and `HubMailbox` store-and-forward relays.

## Architecture

- **`gitiverse-core`**: Deterministic identifiers (`RepoId`, `ActorId`), signed repository manifests (`RepoManifest`), monotone signed ref snapshots (`SignedRefMap`), capability evaluation (`evaluate_access`), and wire protocol messages (`GitiverseRequest` / `GitiverseResponse`).
- **`gitiverse-git`**: CLI-backed Git object and ref operations (`CliGitStore`), quarantine pack ingestion (`quarantine_ingest`), packfile building (`build_pack`), mergeability checks, diff summaries, and canonical serialisation.
- **`gitiverse-cob`**: Signed causal DAGs stored under `refs/cobs/*` and folded into strongly eventually consistent governance (`GovernanceState`), issue (`IssueState`), and pull-request (`PatchState`) projections with maintainer quorum checks.
- **`gitiverse-ci`**: Declarative `.gitiverse/ci.{yml,yaml,toml}` specifications, signed check attestations (`CheckAttestation`), merge-gate enforcement (`evaluate_merge_gate`), container sandbox execution (`ContainerSandbox`), and opt-in allowlisted local execution (`LocalProcessSandbox`).
- **`gitiverse-node`**: Uniform node daemon and runtime binding mTLS/WebSocket transports (with WebPKI root verification for `wss://`), optional `RelayHub` and `HubMailbox`, zero-config Tailscale discovery, UDP multicast LAN discovery, automatic hub/LAN-to-direct mTLS upgrades, bulk packfile streaming (`BulkSender` / `BulkReceiver`), live capability revocation (`RevocationStore`), CI runner orchestration, an embedded pure-Rust Axum Web UI, and Unix domain socket IPC (`0600`).
- **`gitiverse-cli` (`gitiverse`)**: CLI client for initialising nodes, managing the background daemon, launching the local Web UI (`gitiverse web`), adding/connecting peers, creating and syncing repositories, minting/granting/revoking capability tokens, managing issues and PRs, and running/attesting CI checks.
- **`git-remote-gitiverse`**: Standard `gitremote-helpers(7)` binary enabling `git clone`, `git fetch`, and `git push` against `gitiverse://<repo-id>` URLs.

## Installation

### Homebrew Tap

This repository doubles as a self-hosted Homebrew tap containing `Formula/gitiverse.rb`:

```sh
brew tap exadev/gitiverse https://github.com/ExaDev/gitiverse
brew install exadev/gitiverse/gitiverse
```

To build directly from `main`:

```sh
brew install --HEAD exadev/gitiverse/gitiverse
```

To run the background node daemon as a Homebrew service:

```sh
brew services start gitiverse
```

### crates.io

Once `0.1.0` is published on crates.io, install both binaries directly with Cargo:

```sh
cargo install gitiverse-cli git-remote-gitiverse
```

## Quick Start

Initialise a node home directory (defaults to `$GITIVERSE_HOME` or `~/.local/share/gitiverse`) and start the daemon:

```sh
gitiverse init
gitiverse daemon start
gitiverse id
```

By default, `gitiverse init` configures `0.0.0.0:9418` for direct mTLS peering, enables automatic Tailscale tailnet discovery and UDP multicast LAN discovery, connects resiliently to `wss://mesh.exadev.io/` (any `http://mesh.exadev.io` or `https://...` hub URL is normalised to `wss://`), and upgrades discovered peers to direct mTLS automatically while falling back seamlessly to hub relay and `HubMailbox` store-and-forward when offline or behind NAT.

For isolated, air-gapped, or custom hub setups, pass `--no-hub`, `--no-tailscale`, `--no-lan`, or `--hub <addr>`:

```sh
gitiverse init --no-hub --no-tailscale --listen 127.0.0.1:9418
gitiverse init --hub http://mesh.exadev.io
```

Create a repository, configure a Git remote, and push commits via `git-remote-gitiverse`:

```sh
gitiverse repo create my-repo --description "Peer-to-peer repository"
git init -b main
git add . && git commit -m "Initial commit"
git remote add origin gitiverse://<repo-id>
git push -u origin main
```

When peers are on the same tailnet, LAN, or connected through `wss://mesh.exadev.io/`, they discover each other automatically and you can clone directly by repository ID (or connect explicitly over mTLS if preferred):

```sh
git clone gitiverse://<repo-id>
# Or connect to an explicit peer address first:
gitiverse peer connect 127.0.0.1:9418
```

### Local Web UI

To browse repositories, inspect commits and diffs, manage issues and pull requests, view signed CI check attestations, and administer peers and tokens in a browser, launch the embedded pure-Rust Web UI alongside the live daemon (sharing live peer/hub sync state) or standalone:

```sh
# Start the Web UI inside the live daemon so peer/hub sync stays active:
gitiverse init --web-listen 127.0.0.1:9420
gitiverse daemon start

# Or serve local repositories, issues, PRs, and checks standalone:
gitiverse web --listen 127.0.0.1:9420
```

## Building and Testing from Source

Note that `Cargo.toml` references the sibling `wire-mesh` workspace at `../../wire-mesh-worktrees/rust-parity/rust/crates/`.

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --bins --locked
cargo test --workspace --locked
```

## Releases, Formula Rendering, and crates.io Publishing

Tagged pushes matching `v*` trigger `.github/workflows/ci.yml` to build archives for `aarch64-macos`, `x86_64-macos`, `aarch64-linux`, and `x86_64-linux`, publish the GitHub Release, and run `scripts/render-formula.sh` to update `Formula/gitiverse.rb` on `main`.

The `crates` job verifies workspace crate metadata, root version alignment, and internal sibling constraints via `cargo metadata --locked --no-deps --format-version 1` and `jq`, lists packaged files with `cargo package --locked --list`, and queries `https://index.crates.io` via `curl` and `jq` to run `cargo publish --locked --dry-run` once `wire-mesh-core` and `wire-mesh-wire` are indexed at their locked versions (falling back to `cargo package --locked --no-verify --exclude-lockfile` while `wire-mesh` is not yet indexed). On `v*` tag pushes, `publish-crates` runs after `ci`, `crates`, and `release` so Homebrew and GitHub Release publishing are never blocked if crates.io OIDC has not been registered yet: it checks `https://index.crates.io` readiness via `curl` and `jq`, exchanges a short-lived OIDC token via `rust-lang/crates-io-auth-action` (`id-token: write`, no stored registry secret), and publishes unpublished workspace crates via `cargo publish --locked` in dependency order (`gitiverse-core`, `gitiverse-git`, `gitiverse-cob`, `gitiverse-ci`, `gitiverse-node`, `gitiverse-cli`, `git-remote-gitiverse`).

**One-time `0.1.0` registration prerequisite:** crates.io trusted publishing configures an existing crate rather than creating new crates, so the initial `0.1.0` release must be published once with a crates.io API token before OIDC tag publishing takes over: first publish `wire-mesh-wire` and `wire-mesh-core` (`0.1.0`) from `ExaDev/wire-mesh`, then publish all seven `gitiverse` workspace crates (`0.1.0`) in topological order and register `ExaDev/gitiverse` (`.github/workflows/ci.yml`) as the trusted publisher for each crate on crates.io.
