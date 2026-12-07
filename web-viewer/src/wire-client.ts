import "./zod-csp.js";
import { createCertificateMemory } from "wire-mesh-browser/certificate-memory";
import { toDialAddress } from "wire-mesh-browser/dial-address";
import { createDialTransport } from "wire-mesh-browser/adapters/dial-transport";
import { createIndexedDbStorage } from "wire-mesh-browser/adapters/indexeddb-storage";
import { createPersistedWebCryptoIdentity } from "wire-mesh-browser/adapters/web-crypto-identity";
import { createMemoryStorage } from "wire-mesh-core/adapters/memory-storage";
import { createSystemClock } from "wire-mesh-core/adapters/system-clock";
import {
  createBulkReceiver,
  createSessionBulkConnection,
  storedTransferSource,
} from "wire-mesh-core/domain/bulk";
import { consumeEach } from "wire-mesh-core/domain/consume-incoming";
import { bytesToHex } from "wire-mesh-core/domain/device-id";
import {
  createMeshSession,
  type MeshSession,
} from "wire-mesh-core/domain/mesh-session";
import {
  capabilityTokenSchema,
  type CapabilityScope,
  type CapabilityToken,
  type DeviceId,
} from "wire-mesh-core/generated/protocol";
import type { Clock } from "wire-mesh-core/ports/clock";
import type { IdentityPort } from "wire-mesh-core/ports/identity";
import type { KeyValueStorage } from "wire-mesh-core/ports/storage";
import type { Transport } from "wire-mesh-core/ports/transport";
import {
  asCborTextMap,
  bytesToLowerHex,
  decodeCde,
  encodeCde,
  hexToBytes,
  optionalBytes,
  requireBool,
  requireBytes,
  requireBytesArray,
  requireSafeUint,
  requireText,
  requireTextArray,
} from "./cbor.js";
import { verifyAndFoldGovernance, verifyAndFoldIssues, verifyAndFoldPatches } from "./cob.js";
import { verifyCheckAttestationCbor, verifySignedRefMapValue } from "./crypto.js";
import { parseGitPackfile } from "./git-pack.js";
import { decryptAndLoadOfflineMailbox } from "./offline-bundle.js";
import { createSessionStore, type SessionStore } from "./session-store.js";
import type {
  CheckAttestationView,
  LoadedRepository,
  MergePolicyView,
  ParsedInvite,
  RepoInfoView,
  RepoVisibility,
  SavedSession,
  SignedRefMapView,
} from "./types.js";

const DOMAIN_ID = "exadev.io/gitiverse";
const CAP_READ = "exadev.io/gitiverse:read";
const BULK_WINDOW = 65_536;
const DEFAULT_REQUEST_TIMEOUT_MS = 6_000;
const DEFAULT_MAILBOX_IDLE_MS = 2_000;
const TRANSFER_ID_BYTES = 16;

export interface WireClientDeps {
  readonly transport?: Transport;
  readonly identity?: IdentityPort;
  readonly storage?: KeyValueStorage;
  readonly sessionStore?: SessionStore;
  readonly clock?: Clock;
  readonly requestTimeoutMs?: number;
  readonly mailboxIdleTimeoutMs?: number;
}

export interface ConnectProgress {
  readonly stage: string;
}

function repoScope(repoIdString: string): CapabilityScope {
  return { kind: "repo", path: `repo:${repoIdString}` };
}

function asOutcomeMap(outcome: Readonly<Record<string, unknown>>): Map<string, unknown> {
  return new Map(Object.entries(outcome));
}

function parseRepoInfoOutcome(
  outcome: Readonly<Record<string, unknown>>,
  expectedRepoIdString: string,
): RepoInfoView {
  const map = asOutcomeMap(outcome);
  const name = requireText(map, "name", "repo.info");
  const description = requireText(map, "description", "repo.info");
  const visRaw = requireText(map, "visibility", "repo.info");
  if (visRaw !== "public" && visRaw !== "private") {
    throw new Error(`unexpected repository visibility "${visRaw}"`);
  }
  const visibility: RepoVisibility = visRaw;
  const founderBytes = requireBytes(map, "founder", "repo.info", 32);
  const policyMap = asCborTextMap(map.get("merge-policy"), "repo.info.merge-policy");
  const mergePolicy: MergePolicyView = {
    quorum: requireSafeUint(policyMap, "quorum", "repo.info.merge-policy"),
    requiredChecks: requireTextArray(policyMap, "required-checks", "repo.info.merge-policy"),
    requireSignedRefs: requireBool(policyMap, "require-signed-refs", "repo.info.merge-policy"),
  };
  const maintainersBytes = requireBytesArray(map, "maintainers", "repo.info", 32);
  return {
    repoIdString: expectedRepoIdString,
    name,
    description,
    visibility,
    founderHex: bytesToLowerHex(founderBytes),
    mergePolicy,
    maintainers: maintainersBytes.map((m) => bytesToLowerHex(m)),
  };
}

function parseRefsListOutcome(outcome: Readonly<Record<string, unknown>>): {
  readonly refs: Record<string, string>;
  readonly rawSignedRefs: unknown;
} {
  const map = asOutcomeMap(outcome);
  const refsRaw = asCborTextMap(map.get("refs"), "refs.list.refs");
  const refs: Record<string, string> = {};
  for (const [k, v] of refsRaw.entries()) {
    if (typeof v !== "string") {
      throw new Error(`refs.list ref "${k}" is not a string OID`);
    }
    refs[k] = v;
  }
  return {
    refs,
    rawSignedRefs: map.get("signed-refs"),
  };
}

function decodeTokenExpiresMs(token: CapabilityToken): number | undefined {
  const payload = token[2];
  if (!(payload instanceof Uint8Array)) {
    return undefined;
  }
  try {
    const claims = asCborTextMap(decodeCde(payload), "token claims");
    const expires = claims.get("expires");
    if (typeof expires === "number" && Number.isSafeInteger(expires) && expires > 0) {
      return expires;
    }
    if (typeof expires === "bigint" && expires > 0n && expires <= BigInt(Number.MAX_SAFE_INTEGER)) {
      return Number(expires);
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function isOfflineFallbackError(code: string): boolean {
  return (
    code === "timeout" ||
    code === "not_found" ||
    code === "unreachable" ||
    code === "transport" ||
    code === "offline"
  );
}

function formatManageError(
  verb: string,
  outcome: Readonly<{ result: "error"; code: string; message?: string | undefined }>,
): Error {
  const detail = outcome.message !== undefined && outcome.message.length > 0 ? `: ${outcome.message}` : "";
  return new Error(`${verb} failed (${outcome.code})${detail}`);
}

async function resolveRuntimeDeps(deps: WireClientDeps = {}): Promise<{
  readonly storage: KeyValueStorage;
  readonly identity: IdentityPort;
  readonly transport: Transport;
  readonly sessionStore: SessionStore;
  readonly clock: Clock;
  readonly requestTimeoutMs: number;
  readonly mailboxIdleTimeoutMs: number;
}> {
  const storage = deps.storage ?? (await createIndexedDbStorage({ dbName: "gitiverse-web-viewer" }));
  const identity =
    deps.identity ??
    (await createPersistedWebCryptoIdentity(storage, {
      storageKey: "gitiverse/viewer/identity/es256",
    }));
  const transport =
    deps.transport ?? createDialTransport(createCertificateMemory(storage));
  const sessionStore = deps.sessionStore ?? createSessionStore(storage);
  const clock = deps.clock ?? createSystemClock();
  return {
    storage,
    identity,
    transport,
    sessionStore,
    clock,
    requestTimeoutMs: deps.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
    mailboxIdleTimeoutMs: deps.mailboxIdleTimeoutMs ?? DEFAULT_MAILBOX_IDLE_MS,
  };
}

async function fetchMailboxEntries(
  session: Readonly<MeshSession>,
  peerActor: DeviceId,
  idleTimeoutMs: number,
): Promise<Uint8Array[]> {
  const peerHex = bytesToHex(peerActor);
  const entries: Uint8Array[] = [];
  let fromSeq = 0;
  let resolveBatch: ((batch: readonly Uint8Array[] | null) => void) | undefined;
  const controller = new AbortController();

  void consumeEach(
    session.incomingDataFrames,
    (item) => {
      if (item.frame.type !== "data-entries") {
        return;
      }
      if (bytesToHex(item.frame.peer) !== peerHex) {
        return;
      }
      if (item.frame["from-seq"] !== fromSeq) {
        return;
      }
      resolveBatch?.(item.frame.entries);
    },
    { signal: controller.signal },
  );

  try {
    for (let page = 0; page < 32; page += 1) {
      const waitBatch = new Promise<readonly Uint8Array[] | null>((resolve) => {
        const timer = setTimeout(() => {
          resolveBatch = undefined;
          resolve(null);
        }, idleTimeoutMs);
        resolveBatch = (batch) => {
          clearTimeout(timer);
          resolveBatch = undefined;
          resolve(batch);
        };
      });

      await session.sendDataFrame({
        type: "data-request",
        peer: peerActor,
        "from-seq": fromSeq,
      });

      const batch = await waitBatch;
      if (batch === null || batch.length === 0) {
        break;
      }
      for (const entry of batch) {
        entries.push(entry);
      }
      fromSeq += batch.length;
    }
  } finally {
    controller.abort();
  }

  return entries;
}

function concatUint8Arrays(chunks: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function fetchPackViaSession(
  session: Readonly<MeshSession>,
  repoId: Uint8Array<ArrayBuffer>,
  scope: Readonly<CapabilityScope>,
  peerActor: DeviceId,
  token: CapabilityToken,
  wants: readonly string[],
  timeoutMs: number,
): Promise<{ readonly packBytes: Uint8Array<ArrayBuffer>; readonly refs?: Record<string, string> }> {
  if (wants.length === 0) {
    return { packBytes: new Uint8Array(0) };
  }

  const bulkStorage = createMemoryStorage();
  const receiver = createBulkReceiver({ storage: bulkStorage });
  const bulkConn = createSessionBulkConnection(session, peerActor);
  const transferId = new Uint8Array(TRANSFER_ID_BYTES);
  crypto.getRandomValues(transferId);
  const transferHex = bytesToHex(transferId);

  let settled = false;
  let resolveTransfer!: (bytes: Uint8Array<ArrayBuffer>) => void;
  let rejectTransfer!: (err: Error) => void;
  const transferDone = new Promise<Uint8Array<ArrayBuffer>>((resolve, reject) => {
    resolveTransfer = resolve;
    rejectTransfer = reject;
  });

  const controller = new AbortController();
  const openHandler = receiver.createOpenHandler(peerActor, bulkConn, (offer) => {
    const offeredHex = bytesToHex(offer.transferId);
    if (offeredHex !== transferHex) {
      void offer.decide({ kind: "reject", reason: "unexpected transfer-id" });
      return;
    }
    void offer.decide({
      kind: "accept",
      window: BULK_WINDOW,
      onComplete: (result) => {
        if (settled) {
          return;
        }
        settled = true;
        if (!result.ok) {
          rejectTransfer(new Error("bulk packfile SHA-256 verification failed"));
          return;
        }
        void (async () => {
          const source = storedTransferSource({ storage: bulkStorage, transferId });
          const chunks: Uint8Array[] = [];
          for await (const chunk of source(0)) {
            chunks.push(chunk);
          }
          resolveTransfer(concatUint8Arrays(chunks));
        })().catch((err: unknown) => {
          rejectTransfer(err instanceof Error ? err : new Error(String(err)));
        });
      },
    });
  });
  const cancelHandler = receiver.createCancelHandler();

  void consumeEach(
    session.incomingManageRequests,
    async (incoming) => {
      const params = incoming.command.params as Readonly<Record<string, unknown>>;
      if (params.verb === "bulk.open") {
        await openHandler(incoming);
      } else if (params.verb === "bulk.cancel") {
        await cancelHandler(incoming);
      }
    },
    { signal: controller.signal },
  );

  void consumeEach(
    session.incomingBulkFrames,
    async (item) => {
      await receiver.onFrame(bulkConn, item.frame);
    },
    { signal: controller.signal },
  );

  try {
    const outcome = await session.sendManageRequest(
      {
        verb: CAP_READ,
        params: {
          verb: "pack.fetch-bulk",
          "repo-id": repoId,
          "transfer-id": transferId,
          wants: [...wants],
          haves: [],
        },
      },
      scope,
      peerActor,
      token,
      timeoutMs,
    );

    if (outcome.result === "error") {
      if (outcome.code !== "malformed" && outcome.code !== "unsupported") {
        throw formatManageError("pack.fetch-bulk", outcome);
      }
      const inlineOutcome = await session.sendManageRequest(
        {
          verb: CAP_READ,
          params: {
            version: 1,
            verb: "pack.fetch",
            "repo-id": repoId,
            wants: [...wants],
            haves: [],
          },
        },
        scope,
        peerActor,
        token,
        timeoutMs,
      );
      if (inlineOutcome.result === "error") {
        throw formatManageError("pack.fetch", inlineOutcome);
      }
      const map = asOutcomeMap(inlineOutcome);
      const packBytes = optionalBytes(map, "pack-bytes", "pack.fetch") ?? new Uint8Array(0);
      return { packBytes };
    }

    const okMap = asOutcomeMap(outcome);
    const isBulk = okMap.get("bulk") === true;
    if (!isBulk) {
      return { packBytes: new Uint8Array(0) };
    }

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        rejectTransfer(new Error("timed out waiting for bulk packfile completion"));
      }
    }, timeoutMs * 2);

    try {
      const packBytes = await transferDone;
      return { packBytes };
    } finally {
      clearTimeout(timer);
    }
  } finally {
    controller.abort();
  }
}

async function fetchLiveWithToken(
  session: Readonly<MeshSession>,
  repoId: Uint8Array<ArrayBuffer>,
  repoIdHex: string,
  repoIdString: string,
  peerActor: DeviceId,
  token: CapabilityToken,
  capability: string,
  reusedSession: boolean,
  timeoutMs: number,
  onProgress?: (progress: ConnectProgress) => void,
): Promise<LoadedRepository> {
  const scope = repoScope(repoIdString);

  onProgress?.({ stage: "Fetching repository metadata..." });
  const infoOutcome = await session.sendManageRequest(
    {
      verb: CAP_READ,
      params: { version: 1, verb: "repo.info", "repo-id": repoId },
    },
    scope,
    peerActor,
    token,
    timeoutMs,
  );
  if (infoOutcome.result === "error") {
    throw formatManageError("repo.info", infoOutcome);
  }
  const repoInfo = parseRepoInfoOutcome(infoOutcome, repoIdString);

  onProgress?.({ stage: "Checking signed refs..." });
  const refsOutcome = await session.sendManageRequest(
    {
      verb: CAP_READ,
      params: { version: 1, verb: "refs.list", "repo-id": repoId },
    },
    scope,
    peerActor,
    token,
    timeoutMs,
  );
  if (refsOutcome.result === "error") {
    throw formatManageError("refs.list", refsOutcome);
  }
  const { refs, rawSignedRefs } = parseRefsListOutcome(refsOutcome);

  const authorities = new Set<string>([repoInfo.founderHex, ...repoInfo.maintainers]);
  let signedRefs: SignedRefMapView | undefined;
  if (rawSignedRefs !== undefined) {
    signedRefs = await verifySignedRefMapValue(rawSignedRefs, repoIdHex, authorities);
  }

  onProgress?.({ stage: "Fetching Git objects..." });
  const gitRefNames = Object.entries(refs)
    .filter(([name]) => name.startsWith("refs/heads/") || name.startsWith("refs/tags/"));
  const wants = Array.from(new Set(gitRefNames.map(([, oid]) => oid)));
  const branchAndTagRefs: Record<string, string> = Object.fromEntries(gitRefNames);
  const { packBytes } = await fetchPackViaSession(
    session,
    repoId,
    scope,
    peerActor,
    token,
    wants,
    timeoutMs,
  );
  const parsedPack = await parseGitPackfile(packBytes);

  onProgress?.({ stage: "Syncing issues, pull requests, and governance..." });
  const syncKind = async (kind: "issue" | "patch" | "governance"): Promise<Uint8Array[]> => {
    const out = await session.sendManageRequest(
      {
        verb: CAP_READ,
        params: {
          version: 1,
          verb: "cob.sync",
          "repo-id": repoId,
          kind,
          "have-tips": [],
          "ops-cbor": [],
        },
      },
      scope,
      peerActor,
      token,
      timeoutMs,
    );
    if (out.result === "error") {
      throw formatManageError(`cob.sync(${kind})`, out);
    }
    return requireBytesArray(asOutcomeMap(out), "ops-cbor", "cob.sync");
  };

  const [issueOps, patchOps, govOps] = await Promise.all([
    syncKind("issue"),
    syncKind("patch"),
    syncKind("governance"),
  ]);

  const governance = await verifyAndFoldGovernance(govOps, repoIdString);
  const maintainers = governance?.maintainers ?? repoInfo.maintainers;
  const mergePolicy = governance?.mergePolicy ?? repoInfo.mergePolicy;
  const issues = await verifyAndFoldIssues(issueOps, repoIdString);
  const patches = await verifyAndFoldPatches(
    patchOps,
    repoIdString,
    maintainers,
    mergePolicy.quorum,
  );

  onProgress?.({ stage: "Verifying CI check attestations..." });
  const commitsToCheck = new Set<string>();
  const defaultHead =
    branchAndTagRefs["refs/heads/main"] ??
    branchAndTagRefs["refs/heads/master"] ??
    Object.values(branchAndTagRefs)[0];
  if (defaultHead !== undefined) {
    commitsToCheck.add(defaultHead);
  }
  for (const patch of patches) {
    commitsToCheck.add(patch.headCommit);
  }

  const checksByCommit: Record<string, CheckAttestationView[]> = {};
  let attestationsVerified = 0;
  for (const commitOid of commitsToCheck) {
    const out = await session.sendManageRequest(
      {
        verb: CAP_READ,
        params: {
          version: 1,
          verb: "checks.list",
          "repo-id": repoId,
          "commit-oid": commitOid,
        },
      },
      scope,
      peerActor,
      token,
      timeoutMs,
    );
    if (out.result === "error") {
      throw formatManageError("checks.list", out);
    }
    const rawList = requireBytesArray(
      asOutcomeMap(out),
      "attestations-cbor",
      "checks.list",
    );
    const verifiedList: CheckAttestationView[] = [];
    for (const rawAtt of rawList) {
      verifiedList.push(await verifyCheckAttestationCbor(rawAtt, repoIdHex));
      attestationsVerified += 1;
    }
    if (verifiedList.length > 0) {
      checksByCommit[commitOid] = verifiedList;
    }
  }

  return {
    source: "live-peer",
    repo: {
      repoIdString,
      name: repoInfo.name,
      description: repoInfo.description,
      visibility: governance?.visibility ?? repoInfo.visibility,
      founderHex: governance?.founder ?? repoInfo.founderHex,
      mergePolicy,
      maintainers,
    },
    refs: branchAndTagRefs,
    ...(signedRefs !== undefined ? { signedRefs } : {}),
    pack: parsedPack.archive,
    issues,
    patches,
    ...(governance !== undefined ? { governance } : {}),
    checksByCommit,
    verification: {
      manifestVerified: false,
      signedRefsVerified: signedRefs !== undefined,
      ...(signedRefs !== undefined ? { signedRefsSeq: signedRefs.seq } : {}),
      cobOpsVerified: issueOps.length + patchOps.length + govOps.length,
      attestationsVerified,
      packChecksumVerified: parsedPack.checksumVerified,
    },
    capability,
    reusedSession,
  };
}

async function sendSyncAck(
  session: ReturnType<typeof createMeshSession>,
  repoId: Uint8Array<ArrayBuffer>,
  repoIdString: string,
  peerActor: Uint8Array<ArrayBuffer>,
  token: CapabilityToken,
  timeoutMs: number,
  inviteIdHex?: string,
): Promise<void> {
  try {
    await session.sendManageRequest(
      {
        verb: CAP_READ,
        params: {
          version: 1,
          verb: "sync.ack",
          "repo-id": repoId,
          ...(inviteIdHex !== undefined ? { "invite-id": inviteIdHex } : {}),
        },
      },
      repoScope(repoIdString),
      peerActor,
      token,
      Math.min(timeoutMs, 2_000),
    );
  } catch {
    // Older host peers return `unsupported` or close the ephemeral session immediately; treat as advisory.
  }
}

export async function inspectInviteRepository(
  invite: ParsedInvite,
  deps: WireClientDeps = {},
  onProgress?: (progress: ConnectProgress) => void,
): Promise<LoadedRepository> {
  const runtime = await resolveRuntimeDeps(deps);
  const existingSession = await runtime.sessionStore.get(invite.repoIdHex);
  const session = createMeshSession(runtime.transport, runtime.identity, runtime.clock, null, []);

  onProgress?.({ stage: `Connecting to ${invite.hubUrl}...` });
  await session.connect(toDialAddress(invite.hubUrl), [DOMAIN_ID]);

  try {
    let token: CapabilityToken | undefined;
    let capability = existingSession?.capability ?? invite.capability ?? CAP_READ;
    let reusedSession = false;

    if (existingSession !== undefined) {
      try {
        token = capabilityTokenSchema.parse(decodeCde(hexToBytes(existingSession.tokenCborHex)));
        reusedSession = true;
      } catch {
        await runtime.sessionStore.remove(invite.repoIdHex);
      }
    }

    if (token === undefined) {
      onProgress?.({ stage: "Redeeming invite capability with host peer..." });
      const redeemOutcome = await session.sendManageRequest(
        {
          verb: CAP_READ,
          params: {
            version: 1,
            verb: "invite.redeem",
            "repo-id": invite.repoId,
            "invite-code": invite.inviteCode,
          },
        },
        repoScope(invite.repoIdString),
        invite.peerActor,
        undefined,
        runtime.requestTimeoutMs,
      );

      if (redeemOutcome.result === "error") {
        if (!isOfflineFallbackError(redeemOutcome.code)) {
          throw formatManageError("invite.redeem", redeemOutcome);
        }
        onProgress?.({ stage: "Host peer offline; checking HubMailbox encrypted snapshot..." });
        const entries = await fetchMailboxEntries(
          session,
          invite.peerActor,
          runtime.mailboxIdleTimeoutMs,
        );
        const offline = await decryptAndLoadOfflineMailbox(entries, invite);
        if (offline === null) {
          throw new Error(
            "Host peer is offline and no encrypted mailbox snapshot matched this invite link.",
          );
        }
        return offline;
      }

      const redeemMap = asOutcomeMap(redeemOutcome);
      const tokenBytes = requireBytes(redeemMap, "granted-token-cbor", "invite.redeem");
      capability = requireText(redeemMap, "capability", "invite.redeem");
      token = capabilityTokenSchema.parse(decodeCde(tokenBytes));
      const expiresAtMs = decodeTokenExpiresMs(token);

      await runtime.sessionStore.save({
        repoIdHex: invite.repoIdHex,
        repoIdString: invite.repoIdString,
        ...(invite.repoName !== undefined ? { repoName: invite.repoName } : {}),
        peerActorHex: invite.peerActorHex,
        hubUrl: invite.hubUrl,
        capability,
        tokenCborHex: bytesToLowerHex(tokenBytes),
        ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
        savedAtMs: runtime.clock.now(),
      });
    }

    try {
      const loaded = await fetchLiveWithToken(
        session,
        invite.repoId,
        invite.repoIdHex,
        invite.repoIdString,
        invite.peerActor,
        token,
        capability,
        reusedSession,
        runtime.requestTimeoutMs,
        onProgress,
      );
      await sendSyncAck(
        session,
        invite.repoId,
        invite.repoIdString,
        invite.peerActor,
        token,
        runtime.requestTimeoutMs,
        invite.inviteIdHex,
      );
      const resolvedExpiresAtMs = existingSession?.expiresAtMs ?? decodeTokenExpiresMs(token);
      await runtime.sessionStore.save({
        repoIdHex: invite.repoIdHex,
        repoIdString: invite.repoIdString,
        repoName: loaded.repo.name,
        peerActorHex: invite.peerActorHex,
        hubUrl: invite.hubUrl,
        capability,
        tokenCborHex: bytesToLowerHex(encodeCde(token)),
        ...(resolvedExpiresAtMs !== undefined ? { expiresAtMs: resolvedExpiresAtMs } : {}),
        savedAtMs: runtime.clock.now(),
      });
      return loaded;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (
        message.includes("(timeout)") ||
        message.includes("(not_found)") ||
        message.includes("(unreachable)") ||
        message.includes("(transport)")
      ) {
        onProgress?.({ stage: "Host peer timed out; checking HubMailbox encrypted snapshot..." });
        const entries = await fetchMailboxEntries(
          session,
          invite.peerActor,
          runtime.mailboxIdleTimeoutMs,
        );
        const offline = await decryptAndLoadOfflineMailbox(entries, invite);
        if (offline !== null) {
          return offline;
        }
      }
      throw err;
    }
  } finally {
    await session.close();
  }
}

export async function openSavedSession(
  saved: SavedSession,
  deps: WireClientDeps = {},
  onProgress?: (progress: ConnectProgress) => void,
): Promise<LoadedRepository> {
  const runtime = await resolveRuntimeDeps(deps);
  const token = capabilityTokenSchema.parse(decodeCde(hexToBytes(saved.tokenCborHex)));
  const repoId = Uint8Array.from(hexToBytes(saved.repoIdHex));
  const peerActor = Uint8Array.from(hexToBytes(saved.peerActorHex));
  const session = createMeshSession(runtime.transport, runtime.identity, runtime.clock, null, []);

  onProgress?.({ stage: `Reconnecting to ${saved.hubUrl}...` });
  await session.connect(toDialAddress(saved.hubUrl), [DOMAIN_ID]);

  try {
    const loaded = await fetchLiveWithToken(
      session,
      repoId,
      saved.repoIdHex,
      saved.repoIdString,
      peerActor,
      token,
      saved.capability,
      true,
      runtime.requestTimeoutMs,
      onProgress,
    );
    await sendSyncAck(
      session,
      repoId,
      saved.repoIdString,
      peerActor,
      token,
      runtime.requestTimeoutMs,
    );
    return loaded;
  } finally {
    await session.close();
  }
}

export async function listSavedSessions(deps: WireClientDeps = {}): Promise<SavedSession[]> {
  const runtime = await resolveRuntimeDeps(deps);
  return runtime.sessionStore.list();
}

export async function forgetSavedSession(repoIdHex: string, deps: WireClientDeps = {}): Promise<void> {
  const runtime = await resolveRuntimeDeps(deps);
  await runtime.sessionStore.remove(repoIdHex);
}
