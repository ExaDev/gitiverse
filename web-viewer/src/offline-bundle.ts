import { bytesToLowerHex, hexToBytes } from "./cbor.js";
import { verifyAndFoldGovernance, verifyAndFoldIssues, verifyAndFoldPatches } from "./cob.js";
import {
  verifyCheckAttestationCbor,
  verifyRepoManifestCbor,
  verifySignedRefMapCbor,
} from "./crypto.js";
import { parseGitPackfile } from "./git-pack.js";
import type { CheckAttestationView, LoadedRepository, ParsedInvite } from "./types.js";

interface EncryptedRepoBundleEntry {
  readonly EncryptedRepoBundle: {
    readonly invite_id_hex: string;
    readonly nonce_hex: string;
    readonly ciphertext_hex: string;
  };
}

interface AttestationEntry {
  readonly Attestation: {
    readonly attestation_cbor_hex: string;
  };
}

interface SealedCobOps {
  readonly kind: string;
  readonly object_id: string;
  readonly ops_json: readonly number[][];
}

interface SealedPrivateRepoBundle {
  readonly manifest_cbor_hex: string;
  readonly signed_refs_cbor_hex?: string | null;
  readonly pack_bytes_hex: string;
  readonly cob_ops: readonly SealedCobOps[];
}

const HKDF_INFO = new TextEncoder().encode("gitiverse-private-invite-v1");

export async function decryptAndLoadOfflineMailbox(
  entries: readonly Uint8Array[],
  invite: ParsedInvite,
): Promise<LoadedRepository | null> {
  const decoder = new TextDecoder();
  let matchingBundle: EncryptedRepoBundleEntry["EncryptedRepoBundle"] | undefined;
  const mailboxAttestationHexes: string[] = [];

  for (const raw of entries) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(decoder.decode(raw));
    } catch {
      continue;
    }
    if (typeof parsed !== "object" || parsed === null) {
      continue;
    }
    if ("EncryptedRepoBundle" in parsed) {
      const candidate = (parsed as EncryptedRepoBundleEntry).EncryptedRepoBundle;
      if (candidate.invite_id_hex === invite.inviteIdHex) {
        matchingBundle = candidate;
      }
    } else if ("Attestation" in parsed) {
      const att = (parsed as AttestationEntry).Attestation;
      if (typeof att.attestation_cbor_hex === "string") {
        mailboxAttestationHexes.push(att.attestation_cbor_hex);
      }
    }
  }

  if (matchingBundle === undefined) {
    return null;
  }

  const salt = new Uint8Array(64);
  salt.set(invite.repoId, 0);
  salt.set(invite.peerActor, 32);

  const ikmKey = await crypto.subtle.importKey(
    "raw",
    invite.inviteCode,
    { name: "HKDF" },
    false,
    ["deriveKey"],
  );
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: HKDF_INFO,
    },
    ikmKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );

  const iv = hexToBytes(matchingBundle.nonce_hex, "EncryptedRepoBundle.nonce_hex");
  const ciphertext = hexToBytes(matchingBundle.ciphertext_hex, "EncryptedRepoBundle.ciphertext_hex");
  const aad = new TextEncoder().encode(matchingBundle.invite_id_hex);

  const plaintextBuf = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
    },
    aesKey,
    ciphertext,
  );
  const sealed = JSON.parse(decoder.decode(plaintextBuf)) as SealedPrivateRepoBundle;

  const manifest = await verifyRepoManifestCbor(
    hexToBytes(sealed.manifest_cbor_hex, "SealedPrivateRepoBundle.manifest_cbor_hex"),
    invite.repoIdHex,
  );

  const issueOpsBytes: Uint8Array[] = [];
  const patchOpsBytes: Uint8Array[] = [];
  const govOpsBytes: Uint8Array[] = [];
  for (const item of sealed.cob_ops) {
    for (const opBytes of item.ops_json) {
      const u8 = new Uint8Array(opBytes);
      if (item.kind === "issue") issueOpsBytes.push(u8);
      else if (item.kind === "patch") patchOpsBytes.push(u8);
      else if (item.kind === "governance") govOpsBytes.push(u8);
    }
  }

  const governance = await verifyAndFoldGovernance(govOpsBytes, invite.repoIdString);
  const maintainers = governance?.maintainers ?? [manifest.founderHex, ...manifest.maintainers];
  const mergePolicy = governance?.mergePolicy ?? manifest.mergePolicy;
  const authorities = new Set<string>([manifest.founderHex, ...maintainers]);

  let signedRefs;
  if (typeof sealed.signed_refs_cbor_hex === "string" && sealed.signed_refs_cbor_hex.length > 0) {
    signedRefs = await verifySignedRefMapCbor(
      hexToBytes(sealed.signed_refs_cbor_hex, "SealedPrivateRepoBundle.signed_refs_cbor_hex"),
      invite.repoIdHex,
      authorities,
    );
  }
  const refs = signedRefs?.refs ?? {};
  const gitRefNames = Object.entries(refs)
    .filter(([name]) => name.startsWith("refs/heads/") || name.startsWith("refs/tags/"));
  const cleanRefs: Record<string, string> = Object.fromEntries(gitRefNames);
  const repoInfo = {
    repoIdString: `gitiverse:${bytesToLowerHex(invite.repoId)}`,
    name: manifest.name,
    description: manifest.description,
    visibility: governance?.visibility ?? manifest.visibility,
    founderHex: governance?.founder ?? manifest.founderHex,
    mergePolicy,
    maintainers,
  };

  const packBytes = hexToBytes(sealed.pack_bytes_hex, "SealedPrivateRepoBundle.pack_bytes_hex");
  const parsedPack = await parseGitPackfile(packBytes);

  const issues = await verifyAndFoldIssues(issueOpsBytes, invite.repoIdString);
  const patches = await verifyAndFoldPatches(
    patchOpsBytes,
    invite.repoIdString,
    maintainers,
    mergePolicy.quorum,
  );

  const checksByCommit: Record<string, CheckAttestationView[]> = {};
  let attestationsVerified = 0;
  for (const hexAtt of mailboxAttestationHexes) {
    try {
      const att = await verifyCheckAttestationCbor(hexToBytes(hexAtt), invite.repoIdHex);
      const list = checksByCommit[att.commitOid] ?? [];
      list.push(att);
      checksByCommit[att.commitOid] = list;
      attestationsVerified += 1;
    } catch {
      // Unverified or unrelated mailbox attestations are ignored on the fallback path.
    }
  }

  return {
    source: "offline-mailbox",
    repo: repoInfo,
    refs: cleanRefs,
    ...(signedRefs !== undefined ? { signedRefs } : {}),
    pack: parsedPack.archive,
    issues,
    patches,
    ...(governance !== undefined ? { governance } : {}),
    checksByCommit,
    verification: {
      manifestVerified: true,
      signedRefsVerified: signedRefs !== undefined,
      ...(signedRefs !== undefined ? { signedRefsSeq: signedRefs.seq } : {}),
      cobOpsVerified: issueOpsBytes.length + patchOpsBytes.length + govOpsBytes.length,
      attestationsVerified,
      packChecksumVerified: parsedPack.checksumVerified,
    },
    capability: invite.capability ?? "exadev.io/gitiverse:read",
    reusedSession: false,
  };
}
