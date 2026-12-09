# Releasing and Packaging

This document describes the automated release, Homebrew packaging, `crates.io` publishing, and GitHub Pages pipelines for `gitiverse`.

## Semantic Release Pipeline

Releasable Conventional Commits landing on `main` trigger [ci.yml](../.github/workflows/ci.yml) automatically. Below `1.0.0`, [`.convco`](../.convco) follows Cargo's `0.x` SemVer convention: a breaking change (`!` or `BREAKING CHANGE` footer) increments the minor version, and other releasing commit types (`feat`, `fix`, `perf`, `revert`, `refactor`, `build`) increment the patch version. Documentation, CI, test, style, and chore commits do not cut a release on their own. Manual `workflow_dispatch` runs accept a `bump` override (`auto`, `patch`, `minor`, `major`).

1. **Plan (`scripts/plan-release.sh`)**: Computes the next SemVer version with `convco` relative to the latest `v*` tag.
2. **Version stamping (`scripts/set-release-version.sh`)**: Updates `[workspace.package].version`, internal sibling dependency requirements across all six crates, and `Cargo.lock` without network access.
3. **Binary archives (`build-release`)**: Builds optimised `gitiverse` and `git-remote-gitiverse` release archives and `.sha256` digests for `aarch64-macos`, `x86_64-macos`, `aarch64-linux`, and `x86_64-linux`.
4. **Release commit, tag, and Homebrew Formula (`release`)**: Renders [Formula/gitiverse.rb](../Formula/gitiverse.rb) via `scripts/render-formula.sh`, commits `chore(release): prepare release v<version>`, pushes the commit and annotated `v<version>` tag atomically, and publishes the GitHub Release with changelog notes and binary archives.

## macOS Handler App and Homebrew Cask

Each PR and `main` run builds and validates an ad-hoc signed universal (`arm64` + `x86_64`) `Gitiverse.app` bundle from [`macos/GitiverseHandler/`](../macos/GitiverseHandler/) using `scripts/build-macos-app.sh --ad-hoc`. Release runs always package `Gitiverse-macos.zip` (plus `Gitiverse-macos.zip.sha256`) and render `Casks/gitiverse.rb` via `scripts/render-cask.sh`, using Developer ID signing, notarisation, and stapling when the five Apple GitHub Actions secrets (`APPLE_DEVELOPER_ID_CERT_P12`, `APPLE_DEVELOPER_ID_PASSWORD`, `APPLE_NOTARY_KEY_P8`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_ISSUER_ID`) are configured, or falling back to ad-hoc signing with Gatekeeper quarantine caveats otherwise.

## Publishing Crates to `crates.io`

Before release artifacts are built, the `crates` CI job verifies workspace metadata via `cargo metadata --locked --no-deps --format-version 1`, runs `cargo package --locked --list`, and checks `cargo publish --locked --dry-run` across all six workspace crates in dependency order (`gitiverse-core`, `gitiverse-git`, `gitiverse-cob`, `gitiverse-ci`, `gitiverse-node`, `gitiverse`).

Once `release` pushes the `v<version>` tag, `publish-crates` checks `https://index.crates.io` readiness, exchanges a short-lived OIDC trusted-publisher token via `rust-lang/crates-io-auth-action` (`id-token: write`, with no stored registry secret), and publishes any unpublished workspace crates with `cargo publish --locked`.

## GitHub Pages Deployment

Pushes to `main` modifying `docs/**`, `web-viewer/**`, or [pages.yml](../.github/workflows/pages.yml) build `web-viewer/` with `pnpm`, copy static site assets from `docs/` while stripping standalone Markdown docs, place the Vite output at `/open/`, and publish the site to `https://exadev.github.io/gitiverse/`.

## Release Script Self-Test

Verify version-stamping, SemVer bumping, Cask rendering, and ad-hoc signed universal macOS app bundling locally:

```sh
bash scripts/test-release-scripts.sh
```
