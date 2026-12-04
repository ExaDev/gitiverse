#!/usr/bin/env python3
"""Checks crates.io packaging metadata and version consistency for gitiverse workspace crates, and lists publishable crates in topological order.

Usage:
  crate-versions.py check        verifies metadata, workspace version consistency, and explicit version requirements on path dependencies
  crate-versions.py published    prints `-p <crate>` argument pairs in topological publish order
  crate-versions.py unpublished  prints `-p <crate>` argument pairs for versions not yet on crates.io, failing if any crate has never been published

Requires only Python 3.9+ standard library and Cargo (`cargo metadata`).
"""
from __future__ import annotations

import heapq
import json
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
# The sparse index serves one JSON-lines file per crate without API rate limits.
INDEX = "https://index.crates.io"
USER_AGENT = "gitiverse-release (https://github.com/ExaDev/gitiverse)"


@dataclass(frozen=True)
class PathDependency:
    """A dependency declared with a local path (workspace sibling or external sibling repository)."""

    name: str
    req: str
    kind: str | None


@dataclass(frozen=True)
class Crate:
    """A publishable workspace crate with its metadata and path dependencies."""

    name: str
    version: str
    manifest: Path
    description: str | None
    license: str | None
    repository: str | None
    homepage: str | None
    keywords: tuple[str, ...]
    categories: tuple[str, ...]
    path_deps: tuple[PathDependency, ...]


def read_metadata() -> dict[str, object]:
    """Reads workspace metadata via `cargo metadata` without resolving external registry updates."""
    output = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    loaded: object = json.loads(output)
    if not isinstance(loaded, dict):
        raise SystemExit("cargo metadata did not print a JSON object")
    return loaded


def published_crates(metadata: dict[str, object]) -> list[Crate]:
    """Returns publishable workspace crates in valid topological publish order."""
    packages = metadata.get("packages")
    if not isinstance(packages, list):
        raise SystemExit("cargo metadata has no packages list")
    workspace_members = metadata.get("workspace_members")
    if not isinstance(workspace_members, list):
        raise SystemExit("cargo metadata has no workspace_members list")

    member_order = {str(pkg_id): idx for idx, pkg_id in enumerate(workspace_members)}
    entries = [entry for entry in packages if isinstance(entry, dict) and str(entry.get("id")) in member_order]
    # `publish = false` is reported as an empty list of registries; an absent setting is null.
    publishable_entries = [entry for entry in entries if entry.get("publish") != []]
    by_name: dict[str, tuple[int, Crate]] = {}

    for entry in publishable_entries:
        name = str(entry["name"])
        pkg_id = str(entry["id"])
        deps: list[PathDependency] = []
        for dep in entry.get("dependencies", []):
            if isinstance(dep, dict) and dep.get("path") is not None:
                kind = dep.get("kind")
                deps.append(
                    PathDependency(
                        name=str(dep["name"]),
                        req=str(dep.get("req", "")),
                        kind=str(kind) if isinstance(kind, str) else None,
                    )
                )
        keywords = entry.get("keywords")
        categories = entry.get("categories")
        crate = Crate(
            name=name,
            version=str(entry["version"]),
            manifest=Path(str(entry["manifest_path"])),
            description=str(entry["description"]) if isinstance(entry.get("description"), str) else None,
            license=str(entry["license"]) if isinstance(entry.get("license"), str) else None,
            repository=str(entry["repository"]) if isinstance(entry.get("repository"), str) else None,
            homepage=str(entry["homepage"]) if isinstance(entry.get("homepage"), str) else None,
            keywords=tuple(str(item) for item in keywords) if isinstance(keywords, list) else (),
            categories=tuple(str(item) for item in categories) if isinstance(categories, list) else (),
            path_deps=tuple(deps),
        )
        by_name[name] = (member_order[pkg_id], crate)

    publishable_names = set(by_name)
    dependents: dict[str, list[str]] = {name: [] for name in publishable_names}
    in_degree: dict[str, int] = {name: 0 for name in publishable_names}

    for name, (_, crate) in by_name.items():
        # Dev-dependencies without versions are stripped during packaging and do not constrain publish order.
        internal_deps = {
            dep.name for dep in crate.path_deps if dep.name in publishable_names and dep.kind != "dev"
        }
        in_degree[name] = len(internal_deps)
        for dep_name in internal_deps:
            dependents[dep_name].append(name)

    heap: list[tuple[int, str]] = [
        (by_name[name][0], name) for name, degree in in_degree.items() if degree == 0
    ]
    heapq.heapify(heap)
    ordered: list[Crate] = []

    while heap:
        _, current = heapq.heappop(heap)
        ordered.append(by_name[current][1])
        for downstream in dependents[current]:
            in_degree[downstream] -= 1
            if in_degree[downstream] == 0:
                heapq.heappush(heap, (by_name[downstream][0], downstream))

    if len(ordered) != len(by_name):
        remaining = sorted(name for name, degree in in_degree.items() if degree > 0)
        raise SystemExit(f"cyclic publish dependencies among workspace crates: {', '.join(remaining)}")

    return ordered


def problems_in(metadata: dict[str, object], crates: list[Crate]) -> list[str]:
    """Checks metadata completeness, version alignment, and path dependency version constraints."""
    problems: list[str] = []
    if not crates:
        problems.append("the workspace publishes no crate")
        return problems

    packages = metadata.get("packages")
    workspace_members = set(metadata.get("workspace_members", [])) if isinstance(metadata.get("workspace_members"), list) else set()
    unpublishable_workspace_names = {
        str(entry["name"])
        for entry in (packages if isinstance(packages, list) else [])
        if isinstance(entry, dict) and str(entry.get("id")) in workspace_members and entry.get("publish") == []
    }

    by_name = {crate.name: crate for crate in crates}
    versions = {crate.version for crate in crates}
    if len(versions) > 1:
        summary = ", ".join(f"{crate.name}={crate.version}" for crate in crates)
        problems.append(f"publishable workspace crates have mismatched versions: {summary}")

    for crate in crates:
        if not crate.description:
            problems.append(f"{crate.name}: missing package description")
        if not crate.license:
            problems.append(f"{crate.name}: missing package license")
        if not crate.repository:
            problems.append(f"{crate.name}: missing package repository URL")
        if not crate.homepage:
            problems.append(f"{crate.name}: missing package homepage URL")
        if not crate.keywords:
            problems.append(f"{crate.name}: missing crates.io keywords")
        if not crate.categories:
            problems.append(f"{crate.name}: missing crates.io categories")

        for dep in crate.path_deps:
            if dep.kind == "dev":
                continue
            if dep.name in unpublishable_workspace_names:
                problems.append(f"{crate.name} depends on unpublishable workspace crate {dep.name}")
                continue
            if dep.req in ("", "*"):
                problems.append(f"{crate.name} depends on path crate {dep.name} without an explicit version requirement")
            if dep.name in by_name:
                expected_req = f"^{by_name[dep.name].version}"
                if dep.req != expected_req:
                    problems.append(f"{crate.name} requires {dep.name} at {dep.req}, expected {expected_req}")

    return problems


def index_path(name: str) -> str:
    """Returns a crate's sparse index path, sharded by length and leading characters."""
    lowered = name.lower()
    if len(lowered) <= 2:
        return f"{len(lowered)}/{lowered}"
    if len(lowered) == 3:
        return f"3/{lowered[0]}/{lowered}"
    return f"{lowered[:2]}/{lowered[2:4]}/{lowered}"


def indexed_versions(name: str) -> set[str] | None:
    """Returns every version held by crates.io for `name`, or None if the crate has never been published."""
    request = urllib.request.Request(f"{INDEX}/{index_path(name)}", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    return {str(json.loads(line)["vers"]) for line in body.splitlines() if line.strip()}


def unpublished(crates: list[Crate], lookup: Callable[[str], set[str] | None]) -> tuple[list[Crate], list[Crate]]:
    """Splits crates into versions missing from crates.io and crates crates.io has never held."""
    missing: list[Crate] = []
    never: list[Crate] = []
    for crate in crates:
        held = lookup(crate.name)
        if held is None:
            never.append(crate)
        elif crate.version not in held:
            missing.append(crate)
    return missing, never


def arguments(crates: list[Crate]) -> str:
    """Formats crates as newline-separated `-p` / `<crate>` argument pairs."""
    return "".join(f"-p\n{crate.name}\n" for crate in crates)


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else ""
    if command == "check" and len(argv) == 2:
        metadata = read_metadata()
        crates = published_crates(metadata)
        problems = problems_in(metadata, crates)
        for problem in problems:
            print(problem, file=sys.stderr)
        if problems:
            return 1
        summary = ", ".join(f"{crate.name}@{crate.version}" for crate in crates)
        print(f"ok: {len(crates)} publishable crates verified ({summary})")
        return 0
    if command == "published" and len(argv) == 2:
        sys.stdout.write(arguments(published_crates(read_metadata())))
        return 0
    if command == "unpublished" and len(argv) == 2:
        missing, never = unpublished(published_crates(read_metadata()), indexed_versions)
        if never:
            names = " ".join(crate.name for crate in never)
            print(
                f"crates.io has never held {names}. Trusted publishing configures a crate that exists, so each crate's initial release must be published once with an API token and have its trusted publisher registered before this workflow job can publish updates.",
                file=sys.stderr,
            )
            return 1
        sys.stdout.write(arguments(missing))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
