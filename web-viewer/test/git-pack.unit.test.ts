import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { hexToBytes } from "../src/cbor.js";
import { parseGitPackfile } from "../src/git-pack.js";

interface FixtureJson {
  readonly pack_bytes_hex: string;
  readonly delta_pack_bytes_hex: string;
  readonly expected: {
    readonly base_commit: string;
    readonly head_commit: string;
    readonly pr_head_commit: string;
  };
}

function loadFixture(): FixtureJson {
  const path = resolve(
    import.meta.dirname,
    "../../crates/gitiverse-node/tests/fixtures/web-viewer-golden-repo.json",
  );
  return JSON.parse(readFileSync(path, "utf8")) as FixtureJson;
}

describe("git packfile v2 parser", () => {
  it("parses empty packfile cleanly", async () => {
    const { checksumVerified, archive } = await parseGitPackfile(new Uint8Array(0));
    expect(checksumVerified).toBe(true);
    expect(archive.hasObject("0".repeat(40))).toBe(false);
  });

  it("parses Rust-generated packfile, resolves OFS_DELTA, protects binary files, and computes diffs", async () => {
    const fixture = loadFixture();
    const { checksumVerified, archive } = await parseGitPackfile(hexToBytes(fixture.pack_bytes_hex));
    expect(checksumVerified).toBe(true);

    const headCommit = archive.readCommit(fixture.expected.head_commit);
    const rootTree = archive.readTree(headCommit.treeOid);
    expect(rootTree.map((e) => e.name)).toContain("README.md");
    expect(rootTree.map((e) => e.name)).toContain("beacon.toml");

    const cfgBlob = archive.readFileAtPath(headCommit.treeOid, ["beacon.toml"]);
    expect(cfgBlob.isBinary).toBe(false);
    expect(cfgBlob.text).toContain("port = 9420");

    const nestedBlob = archive.readFileAtPath(headCommit.treeOid, ["src", "nested", "config.rs"]);
    expect(nestedBlob.text).toContain("DEFAULT_PORT: u16 = 9420");

    const binaryBlob = archive.readFileAtPath(headCommit.treeOid, ["assets", "logo.png"]);
    expect(binaryBlob.isBinary).toBe(true);
    expect(binaryBlob.text).toBeUndefined();

    const commits = archive.listCommits(fixture.expected.pr_head_commit);
    expect(commits.map((c) => c.oid)).toEqual([
      fixture.expected.pr_head_commit,
      fixture.expected.head_commit,
      fixture.expected.base_commit,
    ]);

    const diffs = archive.diffCommits(fixture.expected.head_commit, fixture.expected.pr_head_commit);
    expect(diffs.map((d) => `${d.status}:${d.path}`)).toEqual([
      "modified:src/lib.rs",
      "added:src/telemetry.rs",
    ]);
    expect(diffs[0]?.patch).toContain("+pub mod telemetry;");
  });

  it("rejects corrupted trailing SHA-1 checksum", async () => {
    const fixture = loadFixture();
    const bytes = Uint8Array.from(hexToBytes(fixture.pack_bytes_hex));
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0xff;
    await expect(parseGitPackfile(bytes)).rejects.toThrow(/checksum mismatch/);
  });

  it("parses thin REF_DELTA packfile headers when combined or throws explicitly on missing base", async () => {
    const fixture = loadFixture();
    const thinBytes = hexToBytes(fixture.delta_pack_bytes_hex);
    await expect(parseGitPackfile(thinBytes)).rejects.toThrow(/unable to resolve .* delta object/);
  });
});
