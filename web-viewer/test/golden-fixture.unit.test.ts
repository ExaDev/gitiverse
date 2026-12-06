import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { hexToBytes } from "../src/cbor.js";
import { verifyAndFoldGovernance, verifyAndFoldIssues, verifyAndFoldPatches } from "../src/cob.js";
import {
  verifyCheckAttestationCbor,
  verifyRepoManifestCbor,
  verifySignedRefMapCbor,
} from "../src/crypto.js";
import { parseInviteInput } from "../src/invite.js";
import { decryptAndLoadOfflineMailbox } from "../src/offline-bundle.js";

interface WebViewerGoldenFixture {
  readonly invite_fragment: string;
  readonly invite_url: string;
  readonly manifest_cbor_hex: string;
  readonly repo_info: {
    readonly name: string;
    readonly description: string;
    readonly visibility: string;
    readonly founder: string;
    readonly merge_policy: {
      readonly quorum: number;
      readonly required_checks: readonly string[];
      readonly require_signed_refs: boolean;
    };
    readonly maintainers: readonly string[];
  };
  readonly signed_refs_cbor_hex: string;
  readonly refs: Readonly<Record<string, string>>;
  readonly issue_ops_json: readonly string[];
  readonly patch_ops_json: readonly string[];
  readonly governance_ops_json: readonly string[];
  readonly attestations_cbor_hex: readonly string[];
  readonly encrypted_bundle_mailbox_entry_json: string;
  readonly expected: {
    readonly repo_name: string;
    readonly repo_id: string;
    readonly peer_actor: string;
    readonly contributor_actor: string;
    readonly invite_id_hex: string;
    readonly head_commit: string;
    readonly pr_head_commit: string;
    readonly open_issue_id: string;
    readonly open_issue_title: string;
    readonly closed_issue_id: string;
    readonly pr_id: string;
    readonly pr_title: string;
  };
}

function loadGoldenFixture(): WebViewerGoldenFixture {
  const path = resolve(
    import.meta.dirname,
    "../../crates/gitiverse-node/tests/fixtures/web-viewer-golden-repo.json",
  );
  return JSON.parse(readFileSync(path, "utf8")) as WebViewerGoldenFixture;
}

describe("Rust golden fixture interoperability", () => {
  it("verifies every Rust-signed manifest, signed-refs, COB DAG, attestation, and offline bundle in TypeScript", async () => {
    const f = loadGoldenFixture();
    const invite = await parseInviteInput(f.invite_url);
    expect(invite.fragment).toBe(f.invite_fragment);
    expect(invite.repoIdString).toBe(f.expected.repo_id);
    expect(invite.peerActorHex).toBe(f.expected.peer_actor);
    expect(invite.inviteIdHex).toBe(f.expected.invite_id_hex);

    const manifest = await verifyRepoManifestCbor(hexToBytes(f.manifest_cbor_hex), invite.repoIdHex);
    expect(manifest.name).toBe(f.expected.repo_name);
    expect(manifest.founderHex).toBe(f.repo_info.founder);

    const govBytes = f.governance_ops_json.map((s) => new TextEncoder().encode(s));
    const gov = await verifyAndFoldGovernance(govBytes, invite.repoIdString);
    expect(gov).toBeDefined();
    expect(gov?.maintainers).toEqual([f.expected.peer_actor, f.expected.contributor_actor].sort());

    const authorities = new Set([manifest.founderHex, ...(gov?.maintainers ?? [])]);
    const signedRefs = await verifySignedRefMapCbor(
      hexToBytes(f.signed_refs_cbor_hex),
      invite.repoIdHex,
      authorities,
    );
    expect(signedRefs.refs["refs/heads/main"]).toBe(f.expected.head_commit);
    expect(signedRefs.refs["refs/heads/feat/telemetry"]).toBe(f.expected.pr_head_commit);

    const issues = await verifyAndFoldIssues(
      f.issue_ops_json.map((s) => new TextEncoder().encode(s)),
      invite.repoIdString,
    );
    expect(issues).toHaveLength(2);
    const openIssue = issues.find((i) => i.id === f.expected.open_issue_id);
    expect(openIssue?.title).toBe(f.expected.open_issue_title);
    expect(openIssue?.labels).toEqual(["enhancement"]);
    expect(openIssue?.comments).toHaveLength(1);
    expect(openIssue?.comments[0]?.body).toBe("Tested on macOS and Linux.");
    const closedIssue = issues.find((i) => i.id === f.expected.closed_issue_id);
    expect(closedIssue?.status).toBe("Closed");

    const patches = await verifyAndFoldPatches(
      f.patch_ops_json.map((s) => new TextEncoder().encode(s)),
      invite.repoIdString,
      gov?.maintainers ?? [],
      f.repo_info.merge_policy.quorum,
    );
    expect(patches).toHaveLength(1);
    expect(patches[0]?.id).toBe(f.expected.pr_id);
    expect(patches[0]?.title).toBe(f.expected.pr_title);
    expect(patches[0]?.meetsQuorum).toBe(true);
    expect(patches[0]?.maintainerApprovals).toEqual([f.expected.contributor_actor]);

    for (const hexAtt of f.attestations_cbor_hex) {
      const att = await verifyCheckAttestationCbor(hexToBytes(hexAtt), invite.repoIdHex);
      expect(att.status).toBe("pass");
      expect(att.jobName).toBe("ci/test");
    }

    const offline = await decryptAndLoadOfflineMailbox(
      [new TextEncoder().encode(f.encrypted_bundle_mailbox_entry_json)],
      invite,
    );
    expect(offline).not.toBeNull();
    expect(offline?.source).toBe("offline-mailbox");
    expect(offline?.repo.name).toBe(f.expected.repo_name);
    expect(offline?.verification.manifestVerified).toBe(true);
    expect(offline?.verification.signedRefsVerified).toBe(true);
    expect(offline?.issues).toHaveLength(2);
    expect(offline?.patches[0]?.meetsQuorum).toBe(true);
  });

  it("fails closed when a signature byte is tampered", async () => {
    const f = loadGoldenFixture();
    const manifestBytes = Uint8Array.from(hexToBytes(f.manifest_cbor_hex));
    manifestBytes[manifestBytes.length - 1] = (manifestBytes[manifestBytes.length - 1] ?? 0) ^ 0x01;
    await expect(verifyRepoManifestCbor(manifestBytes)).rejects.toThrow(/signature/);

    const attBytes = Uint8Array.from(hexToBytes(f.attestations_cbor_hex[0] ?? ""));
    attBytes[attBytes.length - 1] = (attBytes[attBytes.length - 1] ?? 0) ^ 0x01;
    await expect(verifyCheckAttestationCbor(attBytes)).rejects.toThrow(/signature/);
  });
});
