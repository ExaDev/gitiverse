import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { extname, resolve } from "node:path";
import { createMemoryStorage } from "wire-mesh-core/adapters/memory-storage";
import { decodeMessage, messageFromFrame } from "wire-mesh-core/adapters/frame-codec";
import { createNodeIdentity } from "wire-mesh-core/adapters/node-identity";
import { createSystemClock } from "wire-mesh-core/adapters/system-clock";
import { createBulkSender, createSessionBulkConnection } from "wire-mesh-core/domain/bulk";
import { consumeEach } from "wire-mesh-core/domain/consume-incoming";
import { appendOwnEntry } from "wire-mesh-core/domain/data-sync";
import { bytesToHex } from "wire-mesh-core/domain/device-id";
import { createMailbox } from "wire-mesh-core/domain/hub-mailbox";
import { createMeshSession } from "wire-mesh-core/domain/mesh-session";
import { createRelayHub } from "wire-mesh-core/domain/relay-hub";
import { mintCapabilityToken } from "wire-mesh-core/domain/tokens";
import type { CapabilityToken, DeviceId, Frame } from "wire-mesh-core/generated/protocol";
import type { IdentityPort } from "wire-mesh-core/ports/identity";
import type { Connection, Transport } from "wire-mesh-core/ports/transport";
import { WebSocketServer, type WebSocket } from "ws";
import {
  asCborTextMap,
  decodeCde,
  encodeCde,
  hexToBytes,
  hexToFixedBytes,
  requireText,
} from "../src/cbor.js";
import { encodeBase64UrlUnpadded, parseInviteInput } from "../src/invite.js";
import type { ParsedInvite } from "../src/types.js";

export interface GoldenFixtureFile {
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
  readonly pack_bytes_hex: string;
  readonly delta_pack_bytes_hex: string;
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
    readonly default_branch: string;
    readonly base_commit: string;
    readonly head_commit: string;
    readonly pr_head_commit: string;
    readonly open_issue_id: string;
    readonly open_issue_title: string;
    readonly closed_issue_id: string;
    readonly pr_id: string;
    readonly pr_title: string;
  };
}

export function loadGoldenFixture(): GoldenFixtureFile {
  const path = resolve(
    import.meta.dirname,
    "../../crates/gitiverse-node/tests/fixtures/web-viewer-golden-repo.json",
  );
  return JSON.parse(readFileSync(path, "utf8")) as GoldenFixtureFile;
}

export async function createEs256Identity(): Promise<IdentityPort> {
  const kp = await webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const rawPub = new Uint8Array(await webcrypto.subtle.exportKey("raw", kp.publicKey));
  return createNodeIdentity(kp.privateKey, rawPub, -7);
}

interface FrameQueue {
  push: (frame: Frame) => void;
  close: () => void;
  iterable: AsyncIterable<Frame>;
}

function createFrameQueue(): FrameQueue {
  const items: Frame[] = [];
  const waiters: Array<(result: IteratorResult<Frame>) => void> = [];
  let ended = false;

  return {
    push(frame) {
      if (ended) return;
      const waiter = waiters.shift();
      if (waiter !== undefined) {
        waiter({ value: frame, done: false });
      } else {
        items.push(frame);
      }
    },
    close() {
      if (ended) return;
      ended = true;
      while (waiters.length > 0) {
        waiters.shift()?.({ value: undefined, done: true });
      }
    },
    iterable: {
      [Symbol.asyncIterator]: () => ({
        next: async () => {
          const item = items.shift();
          if (item !== undefined) {
            return { value: item, done: false };
          }
          if (ended) {
            return { value: undefined, done: true };
          }
          return new Promise<IteratorResult<Frame>>((resolve) => {
            waiters.push(resolve);
          });
        },
      }),
    },
  };
}

export function createDuplexConnectionPair(): readonly [Connection, Connection] {
  const queueA = createFrameQueue();
  const queueB = createFrameQueue();
  let closed = false;

  const connA: Connection = {
    send: async (frame) => {
      if (closed) throw new Error("connection closed");
      const decoded = decodeMessage(Uint8Array.from(messageFromFrame(frame)).buffer);
      queueB.push(decoded);
      await Promise.resolve();
    },
    receive: () => queueA.iterable,
    close: async () => {
      closed = true;
      queueA.close();
      queueB.close();
      await Promise.resolve();
    },
  };

  const connB: Connection = {
    send: async (frame) => {
      if (closed) throw new Error("connection closed");
      const decoded = decodeMessage(Uint8Array.from(messageFromFrame(frame)).buffer);
      queueA.push(decoded);
      await Promise.resolve();
    },
    receive: () => queueB.iterable,
    close: async () => {
      closed = true;
      queueA.close();
      queueB.close();
      await Promise.resolve();
    },
  };

  return [connA, connB];
}

export function wrapWsAsConnection(ws: WebSocket): Connection {
  const queue = createFrameQueue();

  ws.on("message", (data: Buffer | ArrayBuffer | Buffer[]) => {
    const raw = Array.isArray(data)
      ? Buffer.concat(data)
      : data instanceof ArrayBuffer
        ? new Uint8Array(data)
        : data;
    const copy = Uint8Array.from(raw);
    try {
      const frame = decodeMessage(copy.buffer);
      queue.push(frame);
    } catch {
      queue.close();
    }
  });
  ws.on("close", () => {
    queue.close();
  });
  ws.on("error", () => {
    queue.close();
  });

  return {
    send: async (frame) => {
      if (ws.readyState !== 1) {
        throw new Error("websocket not open");
      }
      const bytes = messageFromFrame(frame);
      await new Promise<void>((resolve, reject) => {
        ws.send(bytes, (err: Error | null | undefined) => {
          if (err !== undefined && err !== null) reject(err);
          else resolve();
        });
      });
    },
    receive: () => queue.iterable,
    close: async () => {
      queue.close();
      ws.close();
      await Promise.resolve();
    },
  };
}

export interface TestMeshEnv {
  readonly hubUrl: string;
  readonly clientTransport: Transport;
  readonly peerIdentity: IdentityPort;
  readonly onlineInvite: ParsedInvite;
  readonly offlineInvite: ParsedInvite;
  readonly stats: {
    redeemCount: number;
    bulkFetchCount: number;
    inlineFetchCount: number;
    syncAckCount: number;
  };
  readonly close: () => Promise<void>;
}

export async function startGoldenWireMeshEnv(options: Readonly<{
  fixture: GoldenFixtureFile;
  hubUrl: string;
  useRealWebSocket?: boolean;
  peerOnline?: boolean;
  preferInlinePackFallback?: boolean;
  rejectSyncAck?: boolean;
}>): Promise<TestMeshEnv> {
  const {
    fixture,
    useRealWebSocket = false,
    peerOnline = true,
    preferInlinePackFallback = false,
    rejectSyncAck = false,
  } = options;
  const stats = { redeemCount: 0, bulkFetchCount: 0, inlineFetchCount: 0, syncAckCount: 0 };

  const hubIdentity = await createEs256Identity();
  const peerIdentity = await createEs256Identity();
  const mailboxStorage = createMemoryStorage();
  const mailbox = createMailbox({
    storage: mailboxStorage,
    limits: {
      maxLogs: 32,
      maxLogBytes: 8 * 1024 * 1024,
      maxEntryBytes: 4 * 1024 * 1024,
      readBatch: 32,
    },
  });

  // Seed offline HubMailbox under Rust fixture peer actor so decryptAndLoadOfflineMailbox exercises real Rust crypto.
  const rustPeerBytes = hexToFixedBytes(fixture.expected.peer_actor, 32, "expected.peer_actor");
  await appendOwnEntry(
    {
      identity: {
        ...hubIdentity,
        deviceId: rustPeerBytes,
      },
      storage: mailboxStorage,
    },
    Uint8Array.from(new TextEncoder().encode(fixture.encrypted_bundle_mailbox_entry_json)),
  );

  const hub = createRelayHub({ identity: hubIdentity, mailbox });

  let wss: WebSocketServer | undefined;
  let actualHubUrl = options.hubUrl;
  if (useRealWebSocket) {
    wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
    await new Promise<void>((resolve) => {
      wss?.once("listening", () => {
        resolve();
      });
    });
    const addr = wss.address();
    if (addr === null || typeof addr === "string") {
      throw new Error("expected numeric port from WebSocketServer");
    }
    actualHubUrl = `ws://127.0.0.1:${String(addr.port)}/`;
    wss.on("connection", (ws) => {
      void hub.handleConnection(wrapWsAsConnection(ws));
    });
  }

  const clientTransport: Transport = {
    connect: (_address) => {
      const [clientEnd, hubEnd] = createDuplexConnectionPair();
      void hub.handleConnection(hubEnd);
      return Promise.resolve(clientEnd);
    },
    listen: async () => Promise.reject(new Error("client only")),
  };

  let peerConn: Connection | undefined;
  const peerSessionController = new AbortController();
  let peerSessionClose: (() => Promise<void>) | undefined;

  if (peerOnline) {
    const [peerEnd, hubPeerEnd] = createDuplexConnectionPair();
    peerConn = peerEnd;
    void hub.handleConnection(hubPeerEnd);

    const peerTransport: Transport = {
      connect: async () => Promise.resolve(peerEnd),
      listen: async () => Promise.reject(new Error("peer outbound")),
    };
    const peerSession = createMeshSession(
      peerTransport,
      peerIdentity,
      createSystemClock(),
      null,
      [],
    );
    await peerSession.connect(actualHubUrl, ["exadev.io/gitiverse"]);
    peerSessionClose = () => peerSession.close();

    const clock = createSystemClock();
    const repoIdBytes = hexToFixedBytes(
      fixture.expected.repo_id.replace(/^gitiverse:/, ""),
      32,
      "expected.repo_id",
    );
    const packBytes = Uint8Array.from(hexToBytes(fixture.pack_bytes_hex));
    const signedRefsDecoded = decodeCde(hexToBytes(fixture.signed_refs_cbor_hex));

    const sender = createBulkSender({
      source: (fromSeq) => ({
        async *[Symbol.asyncIterator]() {
          await Promise.resolve();
          const chunkSize = 16_384;
          const startOffset = fromSeq * chunkSize;
          for (let off = startOffset; off < packBytes.byteLength; off += chunkSize) {
            yield Uint8Array.from(
              packBytes.subarray(off, Math.min(packBytes.byteLength, off + chunkSize)),
            );
          }
        },
      }),
    });
    const bulkConnections = new Map<string, Connection>();
    const getBulkConn = (device: DeviceId): Connection => {
      const hex = bytesToHex(device);
      const existing = bulkConnections.get(hex);
      if (existing !== undefined) return existing;
      const created = createSessionBulkConnection(peerSession, device);
      bulkConnections.set(hex, created);
      return created;
    };

    void consumeEach(
      peerSession.incomingBulkFrames,
      (item) => {
        if (item.fromDevice !== undefined) {
          sender.onFrame(getBulkConn(item.fromDevice), item.frame);
        }
      },
      { signal: peerSessionController.signal },
    );

    const encoder = new TextEncoder();
    let issuedToken: CapabilityToken | undefined;

    void consumeEach(
      peerSession.incomingManageRequests,
      async (incoming) => {
        const params = incoming.command.params as Readonly<Record<string, unknown>>;
        const verb = typeof params.verb === "string" ? params.verb : "";

        if (verb === "invite.redeem") {
          stats.redeemCount += 1;
          const caller = incoming.fromDevice;
          if (caller === undefined) {
            await incoming.respond({ result: "error", code: "unauthorized" });
            return;
          }
          const tokenId = new Uint8Array(16);
          webcrypto.getRandomValues(tokenId);
          const minted = await mintCapabilityToken({
            identity: peerIdentity,
            clock,
            tokenId,
            bearer: caller,
            capability: "exadev.io/gitiverse:read",
            scope: incoming.scope,
            expires: clock.now() + 3_600_000,
            delegationsRemaining: 0,
          });
          if (!minted.ok) {
            await incoming.respond({ result: "error", code: "internal" });
            return;
          }
          issuedToken = minted.token;
          await incoming.respond({
            result: "ok",
            "repo-id": repoIdBytes,
            "granted-token-cbor": encodeCde(minted.token),
            capability: "exadev.io/gitiverse:read",
          });
          return;
        }

        if (verb === "repo.info") {
          await incoming.respond({
            result: "ok",
            version: 1,
            "repo-id": repoIdBytes,
            name: fixture.repo_info.name,
            description: fixture.repo_info.description,
            visibility: fixture.repo_info.visibility,
            founder: hexToFixedBytes(fixture.repo_info.founder, 32, "founder"),
            "merge-policy": {
              quorum: fixture.repo_info.merge_policy.quorum,
              "required-checks": [...fixture.repo_info.merge_policy.required_checks],
              "require-signed-refs": fixture.repo_info.merge_policy.require_signed_refs,
            },
            maintainers: fixture.repo_info.maintainers.map((m) => hexToFixedBytes(m, 32, "maintainer")),
          });
          return;
        }

        if (verb === "refs.list") {
          await incoming.respond({
            result: "ok",
            version: 1,
            "repo-id": repoIdBytes,
            refs: { ...fixture.refs },
            "signed-refs": signedRefsDecoded,
          });
          return;
        }

        if (verb === "pack.fetch-bulk") {
          if (preferInlinePackFallback) {
            await incoming.respond({ result: "error", code: "unsupported" });
            return;
          }
          stats.bulkFetchCount += 1;
          const caller = incoming.fromDevice;
          const transferId = params["transfer-id"];
          if (caller === undefined || !(transferId instanceof Uint8Array)) {
            await incoming.respond({ result: "error", code: "malformed" });
            return;
          }
          const bulkConn = getBulkConn(caller);
          const tidCopy = Uint8Array.from(transferId);
          setTimeout(() => {
            void sender.open(bulkConn, peerSession, incoming.scope, {
              transferId: tidCopy,
              totalSize: packBytes.byteLength,
              contentType: "application/x-git-packfile",
              targetDevice: caller,
              ...(issuedToken !== undefined ? { token: issuedToken } : {}),
            });
          }, 10);
          await incoming.respond({
            result: "ok",
            version: 1,
            bulk: true,
            refs: { ...fixture.refs },
          });
          return;
        }

        if (verb === "pack.fetch") {
          stats.inlineFetchCount += 1;
          await incoming.respond({
            result: "ok",
            version: 1,
            "repo-id": repoIdBytes,
            "pack-bytes": packBytes,
            refs: { ...fixture.refs },
          });
          return;
        }

        if (verb === "cob.sync") {
          const kind = typeof params.kind === "string" ? params.kind : "";
          const rawOps =
            kind === "issue"
              ? fixture.issue_ops_json
              : kind === "patch"
                ? fixture.patch_ops_json
                : fixture.governance_ops_json;
          await incoming.respond({
            result: "ok",
            version: 1,
            "repo-id": repoIdBytes,
            kind,
            "ops-cbor": rawOps.map((s) => encoder.encode(s)),
            tips: [],
          });
          return;
        }

        if (verb === "checks.list") {
          const requestedCommit = typeof params["commit-oid"] === "string" ? params["commit-oid"] : "";
          const matching: Uint8Array[] = [];
          for (const hexAtt of fixture.attestations_cbor_hex) {
            const raw = Uint8Array.from(hexToBytes(hexAtt));
            const map = asCborTextMap(decodeCde(raw), "att");
            if (requireText(map, "commit-oid", "att") === requestedCommit) {
              matching.push(raw);
            }
          }
          await incoming.respond({
            result: "ok",
            version: 1,
            "repo-id": repoIdBytes,
            "commit-oid": requestedCommit,
            "attestations-cbor": matching,
          });
          return;
        }

        if (verb === "sync.ack") {
          stats.syncAckCount += 1;
          if (rejectSyncAck) {
            await incoming.respond({ result: "error", code: "unsupported" });
            return;
          }
          await incoming.respond({
            result: "ok",
            version: 1,
            "repo-id": repoIdBytes,
            acknowledged: true,
          });
          return;
        }

        await incoming.respond({ result: "error", code: "unsupported" });
      },
      { signal: peerSessionController.signal },
    );
  }

  // Construct online invite pointing at our live in-process/ws peerIdentity + actualHubUrl.
  const baseParsed = await parseInviteInput(fixture.invite_url);
  const onlineCbor = encodeCde(
    new Map<string, unknown>([
      ["version", 1],
      ["repo-id", baseParsed.repoId],
      ["peer-actor", peerIdentity.deviceId],
      ["invite-code", baseParsed.inviteCode],
      ["hub-url", actualHubUrl],
      ["repo-name", fixture.expected.repo_name],
      ["capability", "exadev.io/gitiverse:read"],
    ]),
  );
  const onlineInvite = await parseInviteInput(encodeBase64UrlUnpadded(onlineCbor));

  // Construct offline invite using Rust peer actor & Rust invite code, pointing to actualHubUrl.
  const offlineCbor = encodeCde(
    new Map<string, unknown>([
      ["version", 1],
      ["repo-id", baseParsed.repoId],
      ["peer-actor", baseParsed.peerActor],
      ["invite-code", baseParsed.inviteCode],
      ["hub-url", actualHubUrl],
      ["repo-name", fixture.expected.repo_name],
      ["capability", "exadev.io/gitiverse:read"],
    ]),
  );
  const offlineInvite = await parseInviteInput(encodeBase64UrlUnpadded(offlineCbor));

  return {
    hubUrl: actualHubUrl,
    clientTransport,
    peerIdentity,
    onlineInvite,
    offlineInvite,
    stats,
    close: async () => {
      peerSessionController.abort();
      await peerSessionClose?.();
      await peerConn?.close();
      if (wss !== undefined) {
        await new Promise<void>((resolve) => {
          wss.close(() => {
            resolve();
          });
        });
      }
    },
  };
}

export async function startStaticViewerServer(distDir: string): Promise<{
  readonly baseUrl: string;
  readonly close: () => Promise<void>;
}> {
  const mimeFor = (filePath: string): string => {
    switch (extname(filePath)) {
      case ".html":
        return "text/html; charset=utf-8";
      case ".js":
        return "application/javascript; charset=utf-8";
      case ".css":
        return "text/css; charset=utf-8";
      case ".json":
        return "application/json; charset=utf-8";
      case ".svg":
        return "image/svg+xml";
      default:
        return "application/octet-stream";
    }
  };

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const rawUrl = (req.url ?? "/").split("?")[0] ?? "/";
    const prefix = "/gitiverse/open/";
    if (!rawUrl.startsWith(prefix) && rawUrl !== "/gitiverse/open") {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    const rel = rawUrl === "/gitiverse/open" || rawUrl === prefix ? "index.html" : rawUrl.slice(prefix.length);
    const fullPath = resolve(distDir, rel);
    if (!fullPath.startsWith(resolve(distDir))) {
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }
    try {
      const content = readFileSync(fullPath);
      res.writeHead(200, { "Content-Type": mimeFor(fullPath) });
      res.end(content);
    } catch {
      res.writeHead(404);
      res.end("Not found");
    }
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, "127.0.0.1", () => {
      resolveListen();
    });
  });
  const addr = server.address();
  if (addr === null || typeof addr === "string") {
    throw new Error("expected numeric port from static HTTP server");
  }
  return {
    baseUrl: `http://127.0.0.1:${String(addr.port)}/gitiverse/open/`,
    close: async () => {
      await new Promise<void>((resolveClose) => {
        server.close(() => {
          resolveClose();
        });
      });
    },
  };
}
