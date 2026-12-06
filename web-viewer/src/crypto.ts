import {
  deriveDeviceId,
  verifyWithPublicKey,
} from "wire-mesh-browser/adapters/web-crypto-identity";
import {
  asCborTextMap,
  assertOnlyKeys,
  bytesToLowerHex,
  canonicalJsonBytes,
  decodeCde,
  encodeCde,
  hexToBytes,
  hexToFixedBytes,
  optionalBytes,
  requireBool,
  requireBytes,
  requireBytesArray,
  requireInt,
  requireSafeUint,
  requireText,
  requireTextArray,
  sha256,
} from "./cbor.js";
import type {
  CheckAttestationView,
  IdentityKey,
  MergePolicyView,
  RepoManifestView,
  RepoVisibility,
  SignedRefMapView,
} from "./types.js";

const DOMAIN_MANIFEST = "gitiverse.repo-manifest.v1";
const DOMAIN_SIGNED_REFS = "gitiverse.signed-refs.v1";
const DOMAIN_ATT = "gitiverse.ci.attestation.v1";
const DOMAIN_COB_OP_SIGN = "gitiverse.cob.op-sign.v1";
const DOMAIN_COB_OP_ID = "gitiverse.cob.op-id.v1";

function parseIdentityKeyCbor(value: unknown, label: string): IdentityKey {
  const map = asCborTextMap(value, label);
  assertOnlyKeys(map, ["alg", "public-key"], label);
  const alg = requireInt(map, "alg", label);
  const publicKey = requireBytes(map, "public-key", label);
  return { alg, "public-key": publicKey };
}

function parseMergePolicyCbor(value: unknown, label: string): MergePolicyView {
  const map = asCborTextMap(value, label);
  assertOnlyKeys(map, ["quorum", "required-checks", "require-signed-refs"], label);
  return {
    quorum: requireSafeUint(map, "quorum", label),
    requiredChecks: requireTextArray(map, "required-checks", label),
    requireSignedRefs: requireBool(map, "require-signed-refs", label),
  };
}

function parseVisibility(raw: string, label: string): RepoVisibility {
  if (raw === "public" || raw === "private") {
    return raw;
  }
  throw new Error(`invalid visibility "${raw}" in ${label}`);
}

export function deriveRepoId(
  founder: Readonly<Uint8Array>,
  name: string,
  createdAt: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const signing = encodeCde(
    new Map<string, unknown>([
      ["domain", "gitiverse.repo-id.v1"],
      ["founder", founder],
      ["name", name],
      ["created-at", createdAt],
    ]),
  );
  return sha256(signing);
}

export async function verifyRepoManifestCbor(
  rawCbor: Readonly<Uint8Array>,
  expectedRepoIdHex?: string,
): Promise<RepoManifestView> {
  const map = asCborTextMap(decodeCde(rawCbor), "RepoManifest");
  assertOnlyKeys(
    map,
    [
      "name",
      "description",
      "visibility",
      "founder",
      "founder-key",
      "created-at",
      "merge-policy",
      "maintainers",
      "signature",
    ],
    "RepoManifest",
  );

  const name = requireText(map, "name", "RepoManifest");
  const description = requireText(map, "description", "RepoManifest");
  const visibility = parseVisibility(requireText(map, "visibility", "RepoManifest"), "RepoManifest");
  const founderBytes = requireBytes(map, "founder", "RepoManifest", 32);
  const founderKey = parseIdentityKeyCbor(map.get("founder-key"), "RepoManifest.founder-key");
  const createdAt = requireSafeUint(map, "created-at", "RepoManifest");
  const mergePolicyRaw = map.get("merge-policy");
  const mergePolicy = parseMergePolicyCbor(mergePolicyRaw, "RepoManifest.merge-policy");
  const maintainerBytes = requireBytesArray(map, "maintainers", "RepoManifest", 32);
  const signature = requireBytes(map, "signature", "RepoManifest");

  const derivedFounder = await deriveDeviceId(founderKey["public-key"]);
  const founderHex = bytesToLowerHex(founderBytes);
  if (bytesToLowerHex(derivedFounder) !== founderHex) {
    throw new Error("RepoManifest founder does not match founder-key");
  }

  const signingBytes = encodeCde(
    new Map<string, unknown>([
      ["domain", DOMAIN_MANIFEST],
      ["name", name],
      ["description", description],
      ["visibility", visibility],
      ["founder", founderBytes],
      ["founder-key", map.get("founder-key")],
      ["created-at", createdAt],
      ["merge-policy", mergePolicyRaw],
      ["maintainers", maintainerBytes],
    ]),
  );
  const sigOk = await verifyWithPublicKey(
    { alg: founderKey.alg, "public-key": Uint8Array.from(founderKey["public-key"]) },
    signingBytes,
    signature,
  );
  if (!sigOk) {
    throw new Error("RepoManifest signature verification failed");
  }

  const derivedIdHex = bytesToLowerHex(await deriveRepoId(founderBytes, name, createdAt));
  if (expectedRepoIdHex !== undefined && derivedIdHex !== expectedRepoIdHex) {
    throw new Error(
      `RepoManifest repo-id ${derivedIdHex} does not match expected ${expectedRepoIdHex}`,
    );
  }

  return {
    name,
    description,
    visibility,
    founderHex,
    founderKey,
    createdAt,
    mergePolicy,
    maintainers: maintainerBytes.map((m) => bytesToLowerHex(m)),
    signature,
  };
}

export async function verifySignedRefMapValue(
  value: unknown,
  expectedRepoIdHex: string,
  allowedAuthorities?: ReadonlySet<string>,
): Promise<SignedRefMapView> {
  const map = asCborTextMap(value, "SignedRefMap");
  assertOnlyKeys(
    map,
    ["repo-id", "refs", "seq", "timestamp", "signer", "signer-key", "signature", "writer-token"],
    "SignedRefMap",
  );

  const repoIdBytes = requireBytes(map, "repo-id", "SignedRefMap", 32);
  const repoIdHex = bytesToLowerHex(repoIdBytes);
  if (repoIdHex !== expectedRepoIdHex) {
    throw new Error(`SignedRefMap repo-id ${repoIdHex} mismatch expected ${expectedRepoIdHex}`);
  }

  const refsRaw = map.get("refs");
  const refsMap = asCborTextMap(refsRaw, "SignedRefMap.refs");
  const refsRecord: Record<string, string> = {};
  for (const [k, v] of refsMap.entries()) {
    if (typeof v !== "string") {
      throw new Error(`SignedRefMap ref "${k}" is not a string OID`);
    }
    refsRecord[k] = v;
  }

  const seq = requireSafeUint(map, "seq", "SignedRefMap");
  const timestamp = requireSafeUint(map, "timestamp", "SignedRefMap");
  const signerBytes = requireBytes(map, "signer", "SignedRefMap", 32);
  const signerHex = bytesToLowerHex(signerBytes);
  const signerKey = parseIdentityKeyCbor(map.get("signer-key"), "SignedRefMap.signer-key");
  const signature = requireBytes(map, "signature", "SignedRefMap");
  const writerToken = optionalBytes(map, "writer-token", "SignedRefMap");

  const derivedSigner = await deriveDeviceId(signerKey["public-key"]);
  if (bytesToLowerHex(derivedSigner) !== signerHex) {
    throw new Error("SignedRefMap signer does not match signer-key");
  }
  if (
    writerToken === undefined &&
    allowedAuthorities !== undefined &&
    !allowedAuthorities.has(signerHex)
  ) {
    throw new Error(`SignedRefMap signer ${signerHex} is not a repository authority`);
  }

  const signingMap = new Map<string, unknown>([
    ["domain", DOMAIN_SIGNED_REFS],
    ["repo-id", repoIdBytes],
    ["refs", refsRaw],
    ["seq", seq],
    ["timestamp", timestamp],
    ["signer", signerBytes],
    ["signer-key", map.get("signer-key")],
  ]);
  if (writerToken !== undefined) {
    signingMap.set("writer-token", writerToken);
  }
  const signingBytes = encodeCde(signingMap);

  const sigOk = await verifyWithPublicKey(
    { alg: signerKey.alg, "public-key": Uint8Array.from(signerKey["public-key"]) },
    signingBytes,
    signature,
  );
  if (!sigOk) {
    throw new Error("SignedRefMap signature verification failed");
  }

  return {
    repoIdHex,
    refs: refsRecord,
    seq,
    timestamp,
    signerHex,
    signerKey,
    signature,
    hasWriterToken: writerToken !== undefined,
  };
}

export async function verifySignedRefMapCbor(
  rawCbor: Readonly<Uint8Array>,
  expectedRepoIdHex: string,
  allowedAuthorities?: ReadonlySet<string>,
): Promise<SignedRefMapView> {
  return verifySignedRefMapValue(decodeCde(rawCbor), expectedRepoIdHex, allowedAuthorities);
}

export async function verifyCheckAttestationCbor(
  rawCbor: Readonly<Uint8Array>,
  expectedRepoIdHex?: string,
): Promise<CheckAttestationView> {
  const map = asCborTextMap(decodeCde(rawCbor), "CheckAttestation");
  assertOnlyKeys(
    map,
    [
      "repo-id",
      "commit-oid",
      "job-name",
      "spec-digest",
      "status",
      "log-digest",
      "finished-at",
      "runner-id",
      "runner-key",
      "signature",
    ],
    "CheckAttestation",
  );

  const repoIdBytes = requireBytes(map, "repo-id", "CheckAttestation", 32);
  const repoIdHex = bytesToLowerHex(repoIdBytes);
  if (expectedRepoIdHex !== undefined && repoIdHex !== expectedRepoIdHex) {
    throw new Error(`CheckAttestation repo-id ${repoIdHex} mismatch expected ${expectedRepoIdHex}`);
  }
  const commitOid = requireText(map, "commit-oid", "CheckAttestation");
  const jobName = requireText(map, "job-name", "CheckAttestation");
  const specDigest = requireBytes(map, "spec-digest", "CheckAttestation", 32);
  const statusRaw = requireText(map, "status", "CheckAttestation");
  if (statusRaw !== "pass" && statusRaw !== "running" && statusRaw !== "fail") {
    throw new Error(`invalid CheckAttestation status "${statusRaw}"`);
  }
  const logDigest = requireBytes(map, "log-digest", "CheckAttestation", 32);
  const finishedAt = requireSafeUint(map, "finished-at", "CheckAttestation");
  const runnerId = requireBytes(map, "runner-id", "CheckAttestation", 32);
  const runnerIdHex = bytesToLowerHex(runnerId);
  const runnerKey = parseIdentityKeyCbor(map.get("runner-key"), "CheckAttestation.runner-key");
  const signature = requireBytes(map, "signature", "CheckAttestation");

  const derivedRunner = await deriveDeviceId(runnerKey["public-key"]);
  if (bytesToLowerHex(derivedRunner) !== runnerIdHex) {
    throw new Error("CheckAttestation runner-id does not match runner-key");
  }

  const signingBytes = encodeCde(
    new Map<string, unknown>([
      ["domain", DOMAIN_ATT],
      ["repo-id", repoIdBytes],
      ["commit-oid", commitOid],
      ["job-name", jobName],
      ["spec-digest", specDigest],
      ["status", statusRaw],
      ["log-digest", logDigest],
      ["finished-at", finishedAt],
      ["runner-id", runnerId],
      ["runner-key", map.get("runner-key")],
    ]),
  );

  const sigOk = await verifyWithPublicKey(
    { alg: runnerKey.alg, "public-key": Uint8Array.from(runnerKey["public-key"]) },
    signingBytes,
    signature,
  );
  if (!sigOk) {
    throw new Error(`CheckAttestation "${jobName}" signature verification failed`);
  }

  return {
    repoIdHex,
    commitOid,
    jobName,
    specDigestHex: bytesToLowerHex(specDigest),
    status: statusRaw,
    logDigestHex: bytesToLowerHex(logDigest),
    finishedAt,
    runnerIdHex,
  };
}

export interface RawDagOpJson {
  readonly repo_id: string;
  readonly kind: string;
  readonly author: string;
  readonly author_key: {
    readonly alg: number;
    readonly public_key: string;
  };
  readonly parents: readonly string[];
  readonly lamport: number;
  readonly timestamp: number;
  readonly payload: unknown;
  readonly signature: string;
}

export async function verifyAndHashDagOp(
  op: RawDagOpJson,
  expectedRepoIdString: string,
  expectedKind: string,
): Promise<string> {
  if (op.repo_id !== expectedRepoIdString) {
    throw new Error(`COB op repo_id ${op.repo_id} does not match ${expectedRepoIdString}`);
  }
  if (op.kind !== expectedKind) {
    throw new Error(`COB op kind "${op.kind}" does not match "${expectedKind}"`);
  }
  if (!Number.isSafeInteger(op.lamport) || op.lamport < 1) {
    throw new Error("COB op lamport clock must be >= 1");
  }
  for (let i = 1; i < op.parents.length; i += 1) {
    const prev = op.parents[i - 1];
    const curr = op.parents[i];
    if (prev !== undefined && curr !== undefined && prev >= curr) {
      throw new Error("COB op parents must be strictly ascending and unique");
    }
  }

  const repoHex = expectedRepoIdString.startsWith("gitiverse:")
    ? expectedRepoIdString.slice("gitiverse:".length)
    : expectedRepoIdString;
  const repoIdBytes = hexToFixedBytes(repoHex, 32, "DagOp.repo_id");
  const authorBytes = hexToFixedBytes(op.author, 32, "DagOp.author");
  const pubBytes = hexToBytes(op.author_key.public_key, "DagOp.author_key.public_key");
  const parentBytes = op.parents.map((p, idx) => hexToFixedBytes(p, 32, `DagOp.parents[${String(idx)}]`));
  const signatureBytes = hexToBytes(op.signature, "DagOp.signature");

  const derivedAuthor = await deriveDeviceId(pubBytes);
  if (bytesToLowerHex(derivedAuthor) !== op.author) {
    throw new Error("COB op author does not match author_key");
  }

  const payloadBytes = canonicalJsonBytes(op.payload);
  const signingBytes = encodeCde(
    new Map<string, unknown>([
      ["domain", DOMAIN_COB_OP_SIGN],
      ["repo-id", repoIdBytes],
      ["kind", op.kind],
      ["author", authorBytes],
      [
        "author-key",
        new Map<string, unknown>([
          ["alg", op.author_key.alg],
          ["public-key", pubBytes],
        ]),
      ],
      ["parents", parentBytes],
      ["lamport", op.lamport],
      ["timestamp", op.timestamp],
      ["payload", payloadBytes],
    ]),
  );

  const sigOk = await verifyWithPublicKey(
    { alg: op.author_key.alg, "public-key": pubBytes },
    signingBytes,
    signatureBytes,
  );
  if (!sigOk) {
    throw new Error("COB op signature verification failed");
  }

  const opIdBytes = await sha256(
    encodeCde(
      new Map<string, unknown>([
        ["domain", DOMAIN_COB_OP_ID],
        ["signing", signingBytes],
        ["signature", signatureBytes],
      ]),
    ),
  );
  return bytesToLowerHex(opIdBytes);
}
