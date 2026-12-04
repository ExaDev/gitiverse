# gitiverse

Decentralised peer-to-peer Git forge built on `wire-mesh`.

`gitiverse` pairs standard Git repositories with cryptographically signed ref snapshots, CRDT-backed collaboration objects (governance, issues, pull requests, and reviews), sandboxed CI check attestations, and capability-based access control over mutual-TLS `wire-mesh` transports and `HubMailbox` store-and-forward relays.

## Architecture

- **`gitiverse-core`**: Deterministic identifiers (`RepoId`, `ActorId`), signed repository manifests (`RepoManifest`), monotone signed ref snapshots (`SignedRefMap`), capability evaluation (`evaluate_access`), and wire protocol messages (`GitiverseRequest` / `GitiverseResponse`).
- **`gitiverse-git`**: CLI-backed Git object and ref operations (`CliGitStore`), quarantine pack ingestion (`quarantine_ingest`), packfile building (`build_pack`), mergeability checks, diff summaries, and canonical serialisation.
- **`gitiverse-cob`**: Signed causal DAGs stored under `refs/cobs/*` and folded into strongly eventually consistent governance (`GovernanceState`), issue (`IssueState`), and pull-request (`PatchState`) projections with maintainer quorum checks.
- **`gitiverse-ci`**: Declarative `.gitiverse/ci.{yml,yaml,toml}` specifications, signed check attestations (`CheckAttestation`), merge-gate enforcement (`evaluate_merge_gate`), container sandbox execution (`ContainerSandbox`), and opt-in allowlisted local execution (`LocalProcessSandbox`).
- **`gitiverse-node`**: Uniform node daemon and runtime binding mTLS/WebSocket transports, optional `RelayHub` and `HubMailbox`, optional UDP multicast LAN discovery, bulk packfile streaming (`BulkSender` / `BulkReceiver`), live capability revocation (`RevocationStore`), CI runner orchestration, and Unix domain socket IPC (`0600`).
- **`gitiverse-cli` (`gitiverse`)**: CLI client for initialising nodes, managing the background daemon, adding/connecting peers, creating and syncing repositories, minting/granting/revoking capability tokens, managing issues and PRs, and running/attesting CI checks.
- **`git-remote-gitiverse`**: Standard `gitremote-helpers(7)` binary enabling `git clone`, `git fetch`, and `git push` against `gitiverse://<repo-id>` URLs.

## Installation (Homebrew Tap)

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

## Quick Start

Initialise a node home directory (defaults to `$GITIVERSE_HOME` or `~/.local/share/gitiverse`) and start the daemon:

```sh
gitiverse init
gitiverse daemon start
gitiverse id
```

Create a repository, configure a Git remote, and push commits via `git-remote-gitiverse`:

```sh
gitiverse repo create my-repo --description "Peer-to-peer repository"
git init -b main
git add . && git commit -m "Initial commit"
git remote add origin gitiverse://<repo-id>
git push -u origin main
```

Connect two peers over mutual TLS (or through an upstream `RelayHub`) and clone directly:

```sh
gitiverse peer connect 127.0.0.1:9418
git clone gitiverse://<repo-id>
```

## Building and Testing from Source

Note that `Cargo.toml` references the sibling `wire-mesh` workspace at `../../wire-mesh-worktrees/rust-parity/rust/crates/`.

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --bins
cargo test --workspace
```

## Releases and Formula Rendering

Tagged pushes matching `v*` trigger `.github/workflows/ci.yml` to build archives for `aarch64-macos`, `x86_64-macos`, `aarch64-linux`, and `x86_64-linux`, publish the GitHub Release, and run `scripts/render-formula.sh` to update `Formula/gitiverse.rb` on `main`.
