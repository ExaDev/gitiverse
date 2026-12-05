#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(CDPATH='' cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

assert_eq() {
  local expected="$1"
  local actual="$2"
  local msg="$3"
  if [ "$expected" != "$actual" ]; then
    echo "FAIL: $msg (expected '$expected', got '$actual')" >&2
    exit 1
  fi
}

# 1. Verify scripts/set-release-version.sh updates only workspace packages & preserves external lock entries.
WS_DIR="$TMP_DIR/workspace"
mkdir -p "$WS_DIR"
cp "$REPO_ROOT/Cargo.toml" "$WS_DIR/Cargo.toml"
cp "$REPO_ROOT/Cargo.lock" "$WS_DIR/Cargo.lock"
cp -R "$REPO_ROOT/crates" "$WS_DIR/crates"
mkdir -p "$WS_DIR/scripts"
cp "$SCRIPT_DIR/set-release-version.sh" "$WS_DIR/scripts/set-release-version.sh"

(
  cd "$WS_DIR"
  python3 -c '
import json, subprocess, sys
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"], text=True))
ws = set(meta["workspace_members"])
ext = {p["name"]: p["version"] for p in meta["packages"] if p["id"] not in ws}
with open("ext-before.json", "w") as f:
    json.dump(ext, f, sort_keys=True)
'
  bash scripts/set-release-version.sh 9.8.7
  python3 - <<'PYEOF'
import json, subprocess
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"], text=True))
ws = set(meta["workspace_members"])
assert len(ws) == 6, f"expected 6 workspace crates, got {len(ws)}"
ws_names = {p["name"] for p in meta["packages"] if p["id"] in ws}
for pkg in meta["packages"]:
    if pkg["id"] in ws:
        name = pkg["name"]
        ver = pkg["version"]
        assert ver == "9.8.7", f"{name} version {ver} != 9.8.7"
        for dep in pkg["dependencies"]:
            if dep["name"] in ws_names and dep["kind"] != "dev":
                dname = dep["name"]
                dreq = dep["req"]
                assert dreq == "^9.8.7", f"{name} -> {dname} req {dreq} != ^9.8.7"

full = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"], text=True))
ext_after = {p["name"]: p["version"] for p in full["packages"] if p["id"] not in ws}
with open("ext-before.json") as f:
    ext_before = json.load(f)
assert ext_after == ext_before, "external Cargo.lock dependencies changed unexpectedly"
PYEOF
)
echo "PASS: scripts/set-release-version.sh"

# 2. Verify .convco + scripts/plan-release.sh versioning, changelog generation, and zero-loop behaviour.
GIT_DIR="$TMP_DIR/repo"
mkdir -p "$GIT_DIR"
cp "$REPO_ROOT/.convco" "$GIT_DIR/.convco"
git_local() {
  git -C "$GIT_DIR" -c user.name="Test Bot" -c user.email="test@example.com" -c commit.gpgsign=false -c tag.gpgsign=false "$@"
}
git_local init -b main >/dev/null
git_local remote add origin "https://github.com/ExaDev/gitiverse.git"
echo "v0.2.0" > "$GIT_DIR/file.txt"
git_local add .convco file.txt
git_local commit -m "chore: initial repository commit" >/dev/null
git_local tag -a "v0.2.0" -m "v0.2.0"

run_plan() {
  local bump="$1"
  local out_file="$TMP_DIR/plan.out"
  : > "$out_file"
  (cd "$GIT_DIR" && FORCE_BUMP="$bump" OUTPUT_FILE="$out_file" bash "$SCRIPT_DIR/plan-release.sh")
  SHOULD_RELEASE="$(awk -F= '$1 == "should_release" {print $2}' "$out_file")"
  PLAN_VERSION="$(awk -F= '$1 == "version" {print $2}' "$out_file")"
  PLAN_TAG="$(awk -F= '$1 == "tag" {print $2}' "$out_file")"
}

echo "docs" >> "$GIT_DIR/file.txt"
git_local add file.txt
git_local commit -m "docs: update guide without releasing" >/dev/null
git_local commit --allow-empty -m "chore: routine repository maintenance" >/dev/null
git_local commit --allow-empty -m "ci: tweak workflow caching settings" >/dev/null
git_local commit --allow-empty -m "test: expand unit test assertions" >/dev/null
run_plan auto
assert_eq "false" "$SHOULD_RELEASE" "non-releasing commit types should not trigger a release"
assert_eq "0.2.0" "$PLAN_VERSION" "version stays at v0.2.0 for non-releasing commits"

git_local commit --allow-empty -m "feat(core): add example feature" >/dev/null
run_plan auto
assert_eq "true" "$SHOULD_RELEASE" "feat commit under 0.x triggers patch release"
assert_eq "0.2.1" "$PLAN_VERSION" "feat under 0.x bumps 0.2.0 -> 0.2.1"
assert_eq "v0.2.1" "$PLAN_TAG" "tag is v0.2.1"

git_local commit --allow-empty -m "build(release)!: breaking change example" >/dev/null
run_plan auto
assert_eq "true" "$SHOULD_RELEASE" "breaking change under 0.x triggers minor release"
assert_eq "0.3.0" "$PLAN_VERSION" "breaking change under 0.x bumps 0.2.0 -> 0.3.0"
assert_eq "v0.3.0" "$PLAN_TAG" "tag is v0.3.0"

run_plan major
assert_eq "true" "$SHOULD_RELEASE" "forced major bump triggers release"
assert_eq "1.0.0" "$PLAN_VERSION" "forced major bump gives 1.0.0"

git_local commit --allow-empty -m "chore(release): prepare release v0.3.0" >/dev/null
git_local tag -a "v0.3.0" -m "Release v0.3.0"
notes="$(cd "$GIT_DIR" && convco changelog --max-versions 1 --no-wrap)"
echo "$notes" | grep -q "compare/v0.2.0...v0.3.0"
echo "$notes" | grep -q "add example feature"
echo "$notes" | grep -q "breaking change example"
if echo "$notes" | grep -q "prepare release v0.3.0"; then
  echo "FAIL: hidden chore(release) commit appeared in changelog" >&2
  exit 1
fi

run_plan auto
assert_eq "false" "$SHOULD_RELEASE" "release tag commit does not trigger another release"

git_local commit --allow-empty -m "chore: post-release cleanup commit" >/dev/null
git_local tag -a "v1.0.0" -m "Release v1.0.0"
git_local commit --allow-empty -m "feat(core): post-1.0 minor feature" >/dev/null
run_plan auto
assert_eq "true" "$SHOULD_RELEASE" "feat after 1.0.0 triggers release"
assert_eq "1.1.0" "$PLAN_VERSION" "feat after 1.0.0 bumps minor 1.0.0 -> 1.1.0"

echo "PASS: scripts/plan-release.sh and .convco"
