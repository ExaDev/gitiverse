#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <version>" >&2
  exit 1
fi

VERSION="${1#v}"
if [[ ! "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "error: invalid semantic version '$1'" >&2
  exit 1
fi

METADATA="$(cargo metadata --locked --format-version 1 --no-deps)"

printf '%s' "$METADATA" | python3 -c '
import json
import pathlib
import re
import sys
import tomllib

version = sys.argv[1]
data = json.load(sys.stdin)
workspace_ids = set(data["workspace_members"])
ws_packages = [pkg for pkg in data["packages"] if pkg["id"] in workspace_ids]
ws_names = {pkg["name"] for pkg in ws_packages}
root_manifest = pathlib.Path(data["workspace_root"]) / "Cargo.toml"

root_text = root_manifest.read_text(encoding="utf-8")
wp_sec = re.search(r"(?ms)^\[workspace\.package\]\s*$.*?(?=^\[|\Z)", root_text)
if wp_sec is None:
    raise SystemExit("missing [workspace.package] in " + str(root_manifest))
wp_updated, wp_count = re.subn(
    r"(?m)^(\s*version\s*=\s*)(?:\"[^\"]+\"|\x27[^\x27]+\x27)",
    lambda m: m.group(1) + "\"" + version + "\"",
    wp_sec.group(),
)
if wp_count != 1:
    raise SystemExit("expected exactly one version in [workspace.package], updated " + str(wp_count))
root_text = root_text[:wp_sec.start()] + wp_updated + root_text[wp_sec.end():]

wd_sec = re.search(r"(?ms)^\[workspace\.dependencies\]\s*$.*?(?=^\[|\Z)", root_text)
if wd_sec is None:
    raise SystemExit("missing [workspace.dependencies] in " + str(root_manifest))
root_parsed = tomllib.loads(root_text)
wd_table = root_parsed.get("workspace", {}).get("dependencies", {})
wd_updated = wd_sec.group()
for name in sorted(ws_names):
    entry = wd_table.get(name)
    if isinstance(entry, dict) and "version" in entry:
        pattern = r"(?m)^(\s*" + re.escape(name) + r"\s*=\s*\{[^\n}]*?\bversion\s*=\s*)(?:\"[^\"]+\"|\x27[^\x27]+\x27)"
        wd_updated, dep_count = re.subn(
            pattern,
            lambda m: m.group(1) + "\"" + version + "\"",
            wd_updated,
        )
        if dep_count != 1:
            raise SystemExit("expected one [workspace.dependencies] version entry for " + name + ", updated " + str(dep_count))
root_text = root_text[:wd_sec.start()] + wd_updated + root_text[wd_sec.end():]
root_manifest.write_text(root_text, encoding="utf-8")

for pkg in ws_packages:
    manifest = pathlib.Path(pkg["manifest_path"])
    text = manifest.read_text(encoding="utf-8")
    parsed = tomllib.loads(text)
    pkg_version = parsed.get("package", {}).get("version")
    if isinstance(pkg_version, str):
        sec = re.search(r"(?ms)^\[package\]\s*$.*?(?=^\[|\Z)", text)
        if sec is None:
            raise SystemExit("missing [package] in " + str(manifest))
        updated, count = re.subn(
            r"(?m)^(\s*version\s*=\s*)(?:\"[^\"]+\"|\x27[^\x27]+\x27)",
            lambda m: m.group(1) + "\"" + version + "\"",
            sec.group(),
        )
        if count != 1:
            raise SystemExit("cannot update [package].version in " + str(manifest))
        text = text[:sec.start()] + updated + text[sec.end():]

    processed = set()
    for dep in pkg["dependencies"]:
        if dep["name"] not in ws_names or dep["path"] is None or dep["req"] == "*":
            continue
        key = dep["rename"] or dep["name"]
        if key in processed:
            continue
        processed.add(key)
        dep_parsed = tomllib.loads(text)
        decls = [
            dep_parsed.get(sec_name, {}).get(key)
            for sec_name in ("dependencies", "dev-dependencies", "build-dependencies")
        ]
        for target in dep_parsed.get("target", {}).values():
            for sec_name in ("dependencies", "dev-dependencies", "build-dependencies"):
                decls.append(target.get(sec_name, {}).get(key))
        direct = [d for d in decls if isinstance(d, dict) and "version" in d]
        inherited = [d for d in decls if isinstance(d, dict) and d.get("workspace") is True]
        if not (direct or inherited):
            raise SystemExit("cannot locate dependency declaration for " + dep["name"] + " in " + str(manifest))
        if direct:
            pattern = r"(?m)^(\s*" + re.escape(key) + r"\s*=\s*\{[^\n}]*?\bversion\s*=\s*)(?:\"[^\"]+\"|\x27[^\x27]+\x27)"
            text, count = re.subn(
                pattern,
                lambda m: m.group(1) + "\"" + version + "\"",
                text,
            )
            if count != len(direct):
                raise SystemExit("cannot update direct workspace dependency " + key + " in " + str(manifest))

    manifest.write_text(text, encoding="utf-8")
' "$VERSION"

cargo update --workspace
cargo metadata --locked --format-version 1 --no-deps >/dev/null
