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

Prebuilt binary tarballs (`gitiverse` and `git-remote-gitiverse`) for `aarch64-macos`, `x86_64-macos`, `aarch64-linux`, and `x86_64-linux` are attached to each tagged release on [GitHub Releases](https://github.com/ExaDev/gitiverse/releases). To install directly from a local git clone (ensure Cargo's `bin` directory, normally `~/.cargo/bin`, is on `PATH` so `git` can invoke `git-remote-gitiverse`):

```sh
cargo install --locked --path crates/gitiverse
```

## Quick Start

Commands that talk to a local node (`gitiverse share`, `gitiverse join`, `gitiverse clone`, and `gitiverse open`) automatically start the local daemon in the background on first run if one is not already listening (pass `--no-autostart` or set `GITIVERSE_NO_AUTOSTART=1` to require an already-running daemon). On first run, it automatically generates an identity under `$GITIVERSE_HOME` or `~/.local/share/gitiverse`, writes default configuration, listens for mTLS peers on `0.0.0.0:9418`, connects to `wss://mesh.exadev.io/`, enables Tailscale and LAN discovery automatically when available, and starts the local Web UI on `http://127.0.0.1:9420/`.

You can also start the daemon explicitly in the background (`--background` / `-d`), in the foreground, or via Homebrew services, then inspect or stop it at any time:

```sh
gitiverse daemon start --background
# Or run in foreground (`gitiverse daemon` defaults to foreground start):
gitiverse daemon start
# Inspect or stop:
gitiverse daemon status
gitiverse daemon stop
```

To write a non-default configuration before starting the daemon, initialise explicitly with `gitiverse init` (supports `--listen`, `--ws-listen`, `--web-listen`, `--no-web`, `--relay-hub`, `--no-hub`, `--no-tailscale`, `--no-lan`, `--ci`, `--ci-allow-local`, `--force`, and `--hub <addr>`). Re-running `gitiverse init` updates `config.toml` directly even without `--force` and resets `--listen` to `0.0.0.0:9418` unless specified again. LAN discovery binds UDP `0.0.0.0:47777` by default, so when running multiple daemons on the same machine pass `--no-lan` alongside distinct `--listen` and `--web-listen` (or `--no-web`) options; add `--no-hub` for fast local-only testing without connecting to `wss://mesh.exadev.io/` (when `--no-hub`, `--no-tailscale`, and `--no-lan` are all set, reconnect local peers with `gitiverse peer connect <addr>` after restarting a daemon):

```sh
# Local-only test configuration (no hub, no LAN broadcast, no Web UI):
gitiverse init --no-hub --no-tailscale --no-web --no-lan --listen 127.0.0.1:9418

# Or configure a custom relay hub in a separate/fresh $GITIVERSE_HOME:
gitiverse init --hub wss://hub.example.com/
gitiverse daemon start --background
```

### Share a Private Repository in One Command

Run `gitiverse share` inside any committed Git working tree to share immediately (auto-starting the background daemon if needed):

```sh
gitiverse share
# Grant push access with a human-readable expiry duration:
gitiverse share --cap write --expires 12h
```

When run inside a Git working tree without `--repo`, `gitiverse share`:

- Detects an existing `gitiverse` (or `gitiverse://`) remote and reuses that repository idempotently to mint another invite link without creating duplicate repositories (pass `--new` to force creating a brand-new repository, `--remote <name>` to name a different remote, or `--no-remote` to skip adding a local Git remote).
- Adds the `gitiverse` remote (`gitiverse://<repo-id>`) when missing and sets the current branch upstream only if no upstream is already configured, leaving any existing `origin` remote and tracking branch untouched.
- Sets repository-local `lfs.locksverify false` when appropriate so `gitiverse://` pushes never stall on unrelated Git LFS lock checks.
- Pushes all local branches and tags, mints a single-use magic link (configurable with `--cap`, `--expires <DURATION>`, `--expires-secs <N>`, `--max-uses <N>`, `--delegations <N>`, `--public`, `--https-base <URL>`), and publishes an encrypted offline bundle to connected `HubMailbox` relays unless `--no-offline` is passed.

By default, `gitiverse share` prints a compact summary with the bound remote, the browser HTTPS launcher link (`https://exadev.github.io/gitiverse/open#<payload>`), and the terminal `gitiverse join` command; pass `--verbose` (`-v`) to print the invite ID, local Web UI URL, and raw `gitiverse://` URI as well.

Every magic-link URL keeps the 128-bit single-use secret solely in its `#fragment`, and the static launcher page decodes the repository name, capability, and peer fingerprint strictly client-side in your browser while offering **Open via `gitiverse://` handler**, **Open in local Web UI** (`http://127.0.0.1:9420/#invite=<payload>`), and a copyable CLI command.

Your peer can accept the invite and clone into an optional `[DEST]` directory (defaulting to the repository name) with a peer-agnostic `gitiverse://<repo-id>` remote using any of those link forms (supporting multi-peer failover and encrypted private `HubMailbox` store-and-forward sync when an inviter later goes offline):

```sh
gitiverse join 'gitiverse://invite#<payload>' [DEST]
# Or pass any invite link, gitiverse://<repo-id>, or bare RepoId directly to clone:
gitiverse clone 'gitiverse://invite#<payload>' [DEST]
```

Once inside a shared or cloned working directory with a `gitiverse://` remote, `gitiverse repo info`, `gitiverse repo sync`, `gitiverse repo visibility`, and `gitiverse repo maintainer` automatically infer the repository from the current directory (explicit `gitiverse:<64-hex>` repository IDs remain supported from anywhere, while `gitiverse://` URLs and `gitiverse clone` also accept bare 64-character hex IDs):

```sh
gitiverse repo info
gitiverse repo sync
gitiverse repo visibility public
gitiverse repo maintainer add <actor-id>
```

To allow non-maintainer collaborators to onboard further collaborators (`--cap write` / `read` / `maintain`) without requiring the original inviter to remain online, pass `--delegations <N>` (`1` for live re-sharing, `2` to include offline encrypted `HubMailbox` invites); delegated non-maintainer collaborators must pass their granted capability explicitly when re-sharing (for example `gitiverse share --cap write`, since bare `gitiverse share` defaults to `--cap read`):

```sh
gitiverse share --cap write --delegations 1
```

Repository maintainers can also promote peers directly (`gitiverse repo maintainer add [repo-id] <actor-id>`), authorising them without a delegation hop limit. When peers push commits concurrently on separate nodes, replication preserves every collaborator's diverged branch non-destructively under `refs/peers/<signer>/heads/<branch>` so another peer's work is never overwritten (`git push` against a single local node that already holds newer synced commits still requires fetching and merging first, or `--force`); `git fetch` and `gitiverse repo info` report diverged peer branches with ready-to-run `git fetch <remote> refs/peers/... && git merge FETCH_HEAD` hints, and the interactive daemon synchronises known repositories automatically on peer directory changes, mailbox notices, and periodic intervals.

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

For direct control over repository creation, visibility (`--visibility public|private`, defaulting to `public`), and explicit peer connections while a daemon is running (creating a `private` repository requires inviting collaborators via `gitiverse share --repo gitiverse:<repo-id>` + `gitiverse join`, or making it `public`, before peers can clone it; if `git-lfs` prints a lock-check warning on manually added remotes, silence it per repo with `git config --local lfs.https://gitiverse///<repo-id>.git/info/lfs.locksverify false`):

```sh
gitiverse repo create my-repo --visibility public --description "Peer-to-peer repository"
# Copy the 64-character hex <repo-id> after gitiverse: into git remote add below
# (`gitiverse://gitiverse:<repo-id>` is also accepted)
mkdir my-repo && cd my-repo
git init -b main
echo "# my-repo" > README.md
git add . && git commit -m "Initial commit"
git remote add origin gitiverse://<repo-id>
git push -u origin main
```

When peers are on the same tailnet, LAN, or connected through `wss://mesh.exadev.io/`, you can clone directly by repository ID (`gitiverse://<repo-id>`) or target a specific peer (`gitiverse clone --peer <actor-id> gitiverse://<repo-id>` or `git clone gitiverse://<peer-actor>/<repo-id>`; run `gitiverse id` on the host machine to display its `ActorId`). For an explicit direct connection over mTLS (default port `9418`), connect before cloning:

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

- Start sharing immediately by running `gitiverse share` inside any committed Git repository (or `gitiverse share --cap write --expires 12h`).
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
