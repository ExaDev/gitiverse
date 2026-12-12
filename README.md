# gitiverse

Decentralised peer-to-peer Git forge built on `wire-mesh`.

`gitiverse` is built for developers and teams who want private peer-to-peer Git hosting, CRDT-backed issues and pull requests, cryptographically signed CI check attestations, and a zero-trust browser viewer without operating a central Git server. Nodes share and sync on demand without leaving a background daemon running, speak standard Git via `git-remote-gitiverse`, and connect over mutual-TLS `wire-mesh` connections or encrypted `HubMailbox` store-and-forward relays, with an optional background daemon for continuous hosting and the local Web UI.

## Architecture

```mermaid
flowchart LR
  dev["Developer CLI (gitiverse + git-remote-gitiverse)"]
  node["Ephemeral P2P Node / Optional Background Daemon (mTLS 9418, Web UI 127.0.0.1:9420)"]
  peer["Collaborator Node (Direct mTLS / Tailscale / LAN)"]
  hub["wire-mesh Relay Hub (wss://mesh.exadev.io/ + HubMailbox)"]
  browser["Zero-Trust Browser Viewer (GitHub Pages /gitiverse/open/)"]

  dev <-->|"In-process or Unix IPC 0600"| node
  node <-->|"Direct mTLS Sync"| peer
  node <-->|"WSS Relay + Encrypted Bundles"| hub
  browser <-->|"WSS Invite Redeem + core/bulk + Encrypted Mailbox"| hub
```

Each magic link stores its 128-bit single-use secret strictly inside the URL `#fragment`. When a recipient opens the HTTPS viewer link in a browser, the client decodes preview metadata offline without making a network request and connects only when clicked, either fetching verified Git packs and CRDT state live from the host peer via `core/bulk` or decrypting the host's offline `HubMailbox` snapshot (`EncryptedRepoBundle`).

## Comparison

| Capability | gitiverse | Hosted Forges (GitHub / GitLab) | Other P2P Git (Radicle) |
| --- | --- | --- | --- |
| Central server required | No (peer-to-peer with optional stateless WSS relay) | Yes | No (seeding nodes) |
| Private repo invites | Capability-scoped `#fragment` magic links with expiry and revocation | Server accounts and org roles | Delegate DIDs / threshold replication |
| Offline peer delivery | Encrypted `HubMailbox` snapshots and private updates | Always-on server | Requires an online seed |
| Browser inspection without CLI | Yes (zero-trust static SPA at `/gitiverse/open/`) | Yes (server-rendered) | Web gateway required |
| Standard Git transport | Yes (`gitremote-helpers(7)` over `gitiverse://`) | HTTPS / SSH | Custom remote helper (`rad://`) |

## Prerequisites and Installation

### Prerequisites

- **Git 2.30+** on `PATH`
- **Rust toolchain** (Edition 2024, Rust 1.85+; only required when building from source or installing via `cargo install`)

### Homebrew Tap (macOS and Linux)

Install released binaries cleanly through the self-hosted tap in [Formula/gitiverse.rb](Formula/gitiverse.rb) (and on macOS, optionally install the ad-hoc signed `Gitiverse.app` URL handler Cask):

```sh
brew tap exadev/gitiverse https://github.com/ExaDev/gitiverse
brew install exadev/gitiverse/gitiverse
# Optional macOS gitiverse:// URL handler Cask (ad-hoc signed, depends on the formula):
brew install --cask --no-quarantine exadev/gitiverse/gitiverse
```

To build the latest `main` commit from source via Homebrew:

```sh
brew install --HEAD exadev/gitiverse/gitiverse
```

To run `gitiverse daemon` as a background service managed by Homebrew:

```sh
brew services start exadev/gitiverse/gitiverse
```

### crates.io and Prebuilt Archives

Install published releases of `gitiverse` and `git-remote-gitiverse` from `crates.io`:

```sh
cargo install gitiverse
```

Prebuilt archives (`aarch64-macos`, `x86_64-macos`, `aarch64-linux`, `x86_64-linux`) are attached to each release on [GitHub Releases](https://github.com/ExaDev/gitiverse/releases). To build directly from a local source checkout (ensure `~/.cargo/bin` is prepended to `PATH` ahead of Homebrew or version-manager shims so `cargo` builds and `git` finds the newly installed `git-remote-gitiverse`):

```sh
cargo install --locked --path crates/gitiverse
```

## Quickstart

Share any committed Git repository in one command, inspect it immediately in a browser, and let peers clone it with full Git history.

1. Run `gitiverse share` inside any committed Git repository. When no background daemon is running, it stays live in the foreground until live peer delivery or browser `sync.ack` confirms all recipients finished receiving the repository, and then exits automatically without leaving a background process behind (if a recipient pulls asynchronously via `offline_mailbox`, the sender is not notified automatically, so press `d` to hand over or `Ctrl+C` to exit). Press `d` while waiting to hand the session over to a background daemon, or pass `--detach` (`-d`) to hand over immediately:

```sh
gitiverse share
# Or grant push access with a human-readable expiry:
gitiverse share --cap write --expires 12h
# Or hand over immediately to a background daemon:
gitiverse share --detach
```

2. Open the printed `https://exadev.github.io/gitiverse/open#<payload>` URL in any browser to inspect the repository without installing `gitiverse`. The viewer renders invite metadata locally on load, waits for you to click **Inspect in browser** before touching the network, verifies the manifest, signed refs, commit tree, issues, pull requests, and CI checks in-browser, caches the redeemed credential in IndexedDB so reloads do not re-spend single-use links, and acknowledges completion (`sync.ack`) so a foreground `gitiverse share` sender knows delivery finished.

3. Or accept and clone the repository in a terminal on another machine (`join`, `clone`, `repo sync`, and plain `git` commands all work without a running daemon and automatically reuse one if present; writes via `git push` replicate to online/connected peers or a running daemon, while offline replication covers published invites):

```sh
gitiverse join 'https://exadev.github.io/gitiverse/open#<payload>' [DEST]
# Both `join` and `clone` accept `gitiverse://invite#...`, `https://...#<payload>`, or bare payloads:
gitiverse clone 'gitiverse://invite#<payload>' [DEST]
```

## Common Workflows

### Invites, Capabilities, and Revocation

When run inside a Git working tree without `--repo` (which takes `gitiverse:<repo-hex>`), `gitiverse share` creates a private repository (or reuses an existing `gitiverse` remote idempotently unless `--new` is passed; `--new` preserves an existing remote unless `--remote <NAME>` or `--no-remote` is also passed), configures the `gitiverse` remote (`--remote <NAME>` or `--no-remote`), sets `lfs.locksverify false` where appropriate so `git-lfs` never stalls pushes, pushes all local branches and tags, and publishes an encrypted offline snapshot to connected `HubMailbox` relays unless `--no-offline` or `--offline` is passed. In daemonless mode, `gitiverse share` waits until `--max-uses` recipients finish receiving the repository (`d` in an interactive TTY hands over cleanly to a background daemon, `Ctrl+C` or `SIGTERM` cancels; non-TTY invocations omit `[d]`, so pass `--detach` in scripts), while `--wait` (`-w`) also waits for receipt when delegating to an already-running daemon. Pass `--verbose` (`-v`) to print the invite ID and raw `gitiverse://` URI (plus `local_web_link` when a background daemon is running), or `--offline` (`GITIVERSE_OFFLINE=1`) to prepare local state without touching the network.

Collaborators can only re-share repositories if granted `--delegations <N>` (`1` with `--no-offline` for live re-sharing, or `2` to allow recipients to re-share after redeeming an offline `HubMailbox` invite), and delegated non-maintainer users must pass `--cap` matching the exact capability granted in their invitation (for example `gitiverse share --cap write` when invited with `--cap write --delegations 2` or live `--cap write --delegations 1 --no-offline`, because `gitiverse share` defaults to `--cap read` and a `write` token does not authorise minting a `read` invite):

```sh
# Allow collaborators to push and re-share after offline or live joins (use --delegations 1 --no-offline for live-only re-sharing):
gitiverse share --cap write --delegations 2

# Allow multi-use onboarding links, or create a new public repository (--public applies only on creation; use `repo visibility public` on existing repos):
gitiverse share --max-uses 5 --expires 7d
gitiverse share --public

# Share and wait when an optional background daemon is running, or create a purely local invite offline:
gitiverse share --wait
gitiverse share --offline --no-offline

# Audit active invitations (`uses` tracks live redemptions; `offline_mailbox` pulls happen without contacting the issuer) or revoke them:
gitiverse invite list
gitiverse invite revoke <invite-id-hex>
```

### Collaborators, Governance, and Diverged Peer Branches

Inside any working tree with a `gitiverse://` remote, `gitiverse repo` subcommands automatically infer the repository ID; outside a checkout, `repo info` and `repo sync` require the `gitiverse:<repo-hex>` prefix, while `repo visibility [<repo-hex>] <public|private>`, `repo maintainer add/remove [<repo-hex>] <actor-id>`, and `repo clone` also accept bare 64-character hex IDs:

```sh
gitiverse repo info
gitiverse repo sync
gitiverse repo visibility public
gitiverse repo maintainer add [<repo-hex>] <actor-id>
gitiverse repo maintainer remove [<repo-hex>] <actor-id>
```

When two peers commit concurrently on separate nodes, replication preserves every diverged branch non-destructively under `refs/peers/<signer>/heads/<branch>` instead of rejecting or overwriting history. Running `git fetch` or `gitiverse repo info` prints ready-to-run `git fetch <remote> refs/peers/... && git merge FETCH_HEAD` hints.

### Desktop Protocol Handler and `gitiverse open`

Register the OS-native `gitiverse://` URL handler once per machine so clicked links open in your local confirmation UI, or invoke `gitiverse open` from the terminal:

```sh
gitiverse install-handler
gitiverse uninstall-handler

# Preview in terminal without opening a browser tab, or accept directly from CLI:
gitiverse open --no-browser 'gitiverse://invite#<payload>'
gitiverse open --accept 'gitiverse://invite#<payload>'
```

The repository also ships an ad-hoc signed universal (`arm64` + `x86_64`) handler bundle from [macos/GitiverseHandler/](macos/GitiverseHandler/) via `Casks/gitiverse.rb` on release (`brew install --cask --no-quarantine exadev/gitiverse/gitiverse`, or clear Gatekeeper quarantine with `xattr -dr com.apple.quarantine /Applications/Gitiverse.app` when installed without `--no-quarantine`).

### Optional Daemon Configuration, Custom Homes, and Local Web UI

Commands run without a background daemon by default, starting temporary in-process networking when needed and reusing an already-running daemon socket automatically whenever present. Run `gitiverse daemon start` when you want continuous peer hosting (so peers can push to or pull from your node later when no live `share` session is active), periodic background sync, a persistent direct mTLS endpoint, or the local Web UI on `http://127.0.0.1:9420/`. By default a node stores its identity and data in `$GITIVERSE_HOME` (default `~/.local/share/gitiverse`), listens on `0.0.0.0:9418`, connects to `wss://mesh.exadev.io/`, and enables Tailscale and UDP LAN discovery (`47777`):

```sh
# Start detached background daemon logging to <home>/daemon.log:
gitiverse daemon start --background

# Foreground start runs quietly without banner output; verify readiness via status (`Relay hub` reflects `--relay-hub`, while `Hubs` lists configured upstream relays):
gitiverse daemon start
gitiverse daemon status
# Shutdown returns asynchronously before closing sockets; allow a brief moment before restarting on the same port:
gitiverse daemon stop

# Serve the local Web UI standalone over local storage when the daemon is stopped (or started with --no-web):
gitiverse web --listen 127.0.0.1:9420
```

Configure custom listeners, relay hubs, or isolated local test nodes before starting with `gitiverse init` (passing `--no-hub --no-tailscale --no-lan` gives fast local-only tests without connecting to public hub peers, and re-running `gitiverse init` updates `config.toml` directly; note that macOS caps Unix domain socket paths at 104 bytes `SUN_LEN`, so use a short `GITIVERSE_HOME` such as `/tmp/gv-a` for temporary test nodes, and give two local nodes distinct loopback `--listen 127.0.0.1:<port>` addresses because `0.0.0.0:9418` omits `direct-addr` from invites, making live `--no-offline` depend on hub/LAN/Tailscale discovery):

```sh
# Isolated single-node or multi-daemon local test configuration (use distinct ports per local home, e.g. 19418 and 19419):
gitiverse init --no-hub --no-tailscale --no-web --no-lan --listen 127.0.0.1:9418

# Point a separate node home at a self-hosted hub:
export GITIVERSE_HOME="$HOME/.local/share/gitiverse-alt"
gitiverse init --hub wss://hub.example.com/
gitiverse daemon start --background
```

Keep `GITIVERSE_HOME` exported in your shell whenever running plain `git` commands (`git clone`, `git fetch`, `git push`) against a custom home directory so `git-remote-gitiverse` uses that node home (connecting to its running daemon if present, or starting a temporary in-process peer session otherwise; pass `--offline` or set `GITIVERSE_OFFLINE=1` to inspect or update only local `$GITIVERSE_HOME` state without network dials).

### Manual Git Remote Workflow and Direct Peers

For public repositories without magic-link invites, or explicit direct mTLS peer connections:

```sh
gitiverse repo create my-repo --visibility public --description "Peer-to-peer repository"
# `repo create` prints `gitiverse:<repo-hex>`; use bare `<repo-hex>` in `gitiverse://<repo-hex>` (or `gitiverse://gitiverse:<repo-hex>`):
mkdir my-repo && cd my-repo
git init -b main
echo "# my-repo" > README.md
git add README.md && git commit -m "Initial commit"
git remote add origin gitiverse://<repo-hex>
git push -u origin main
```

When a peer has not synced the repository yet, fetch it by ID via `gitiverse clone` (after connecting or on the same hub/tailnet/LAN; `peer connect` and pushing to a `gitiverse://<peer-actor>/<repo-hex>` remote require the target peer's listener or daemon to be online, and `gitiverse id` prints a node's `ActorId`):

```sh
gitiverse peer connect 192.0.2.10:9418
gitiverse clone --peer <actor-id> gitiverse://<repo-hex> my-repo
```

Once cloned, normal `git pull` and `git push` run directly through `git-remote-gitiverse`. If `git-lfs` prints a lock-check warning on manually configured remotes, disable LFS lock verification per repository (`git config --local lfs.https://gitiverse///<repo-hex>.git/info/lfs.locksverify false`, or include `<peer-actor>/` ahead of `<repo-hex>` when `--peer` was used in the remote URL).

### Issues, Pull Requests, and CI Check Attestations

Collaborative CRDT state lives under signed `refs/cobs/*` DAGs and replicates alongside Git objects (`issue`, `pr`, and `checks` require explicit `gitiverse:<repo-hex>` arguments even inside a working tree, and `pr propose --head` expects a commit SHA-1 OID so `pr merge` can resolve it):

```sh
gitiverse issue open gitiverse:<repo-hex> --title "Support offline sync" --label bug
gitiverse issue list gitiverse:<repo-hex>
gitiverse issue comment gitiverse:<repo-hex> <issue-id> --body "Verified on Linux"
gitiverse issue close gitiverse:<repo-hex> <issue-id>

gitiverse pr propose gitiverse:<repo-hex> --title "Add feature X" --head "$(git rev-parse feat-x)" --base refs/heads/main
gitiverse pr review gitiverse:<repo-hex> <pr-id> --verdict approve --body "Looks good"
gitiverse pr merge gitiverse:<repo-hex> <pr-id>

gitiverse checks run gitiverse:<repo-hex> --commit "$(git rev-parse HEAD)"
gitiverse checks list gitiverse:<repo-hex> --commit "$(git rev-parse HEAD)"
gitiverse checks attest gitiverse:<repo-hex> --commit "$(git rev-parse HEAD)" --job test --status pass
```

Declarative workflows live in `.gitiverse/ci.yml`, `.gitiverse/ci.yaml`, or `.gitiverse/ci.toml`. Jobs run inside hardened `docker run --network=none --read-only` containers when `image` is set, or via opt-in local host execution when `gitiverse init --ci --ci-allow-local` is set alongside `allow_local_process: true` in the job and `[ci]` allowlists in `$GITIVERSE_HOME/config.toml` (restart any already-running daemon after editing `[ci]` settings so it reloads `config.toml`; omitted fields such as `trusted_runners` and `container_fallback` use safe defaults):

```yaml
# .gitiverse/ci.yml
version: 1
jobs:
  test:
    allow_local_process: true
    steps:
      - name: test
        run: cargo test --workspace --locked
```

```toml
# $GITIVERSE_HOME/config.toml ([ci] section for local host execution)
[ci]
enabled = true
allow_local_process = true
allowed_repos = ["gitiverse:<repo-hex>"]
allowed_signers = ["<actor-id>"]
```

## Workspace Layout

| Path | Role |
| --- | --- |
| [crates/gitiverse-core/](crates/gitiverse-core/) | Deterministic `RepoId` and `ActorId`, signed `RepoManifest`, `SignedRefMap`, capability evaluation, `#fragment` invites, and canonical CBOR protocol types |
| [crates/gitiverse-git/](crates/gitiverse-git/) | `CliGitStore`, packfile builder, quarantine pack ingestion, merge/diff checks, and canonical serialisation |
| [crates/gitiverse-cob/](crates/gitiverse-cob/) | Signed causal DAG CRDTs for repository governance, issues, and pull requests with maintainer quorum checks |
| [crates/gitiverse-ci/](crates/gitiverse-ci/) | `.gitiverse/ci.{yml,yaml,toml}` parser, `CheckAttestation` signing, merge-gate enforcement, container and allowlisted local runners |
| [crates/gitiverse-node/](crates/gitiverse-node/) | Node daemon and runtime over `wire-mesh` (mTLS, WSS RelayHub, `HubMailbox` encrypted bundles, Tailscale, UDP LAN discovery, `core/bulk`, Axum Web UI, Unix IPC) |
| [crates/gitiverse/](crates/gitiverse/) | Unified library facade, `gitiverse` CLI binary, and `git-remote-gitiverse` `gitremote-helpers(7)` binary |
| [web-viewer/](web-viewer/) | Static zero-trust TypeScript browser repository viewer deployed to `/gitiverse/open/` |
| [macos/GitiverseHandler/](macos/GitiverseHandler/) | Native Swift universal (`arm64` + `x86_64`) `gitiverse://` protocol handler app bundle |

## Development and Testing

Run the Rust workspace verification suite (matching CI):

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --bins --locked
cargo test --workspace --locked
```

Compiled binaries are placed under `target/debug/gitiverse` and `target/debug/git-remote-gitiverse`.

For the static browser viewer in [web-viewer/](web-viewer/) (requires Node.js 24 and `pnpm`):

```sh
pnpm --dir web-viewer install --frozen-lockfile
pnpm --dir web-viewer run lint
pnpm --dir web-viewer run typecheck
pnpm --dir web-viewer run build
pnpm --dir web-viewer run test
pnpm --dir web-viewer run test:e2e
```

## Next Steps

- Share your current repository with `gitiverse share` and open the generated URL in the live viewer at [https://exadev.github.io/gitiverse/open/](https://exadev.github.io/gitiverse/open/).
- Browse the static viewer implementation in [web-viewer/](web-viewer/) or start the daemon to use the local Web UI on `http://127.0.0.1:9420/`.
- Read maintainer release, Homebrew formula, macOS Cask, and `crates.io` OIDC publishing instructions in [docs/releasing.md](docs/releasing.md).

## Getting Help

- Run `gitiverse --help` or `gitiverse <command> --help` for full CLI flags and subcommands.
- Report bugs or request features on [GitHub Issues](https://github.com/ExaDev/gitiverse/issues).

## Releasing

Automated semantic versioning, multi-platform release archives, Homebrew formula updates, macOS Cask builds, `crates.io` OIDC publishing, and GitHub Pages deployments are documented in [docs/releasing.md](docs/releasing.md).

## Licence

MIT
