import "fake-indexeddb/auto";
import { describe, expect, it } from "vitest";
import { createMemoryStorage } from "wire-mesh-core/adapters/memory-storage";
import { createSessionStore } from "../src/session-store.js";
import { inspectInviteRepository, openSavedSession } from "../src/wire-client.js";
import {
  createEs256Identity,
  loadGoldenFixture,
  startGoldenWireMeshEnv,
} from "./wire-harness.js";

describe("wire-client integration over paired wire-mesh transport", () => {
  it("redeems once via live peer + core/bulk, verifies artifacts, and reuses IndexedDB session", async () => {
    const fixture = loadGoldenFixture();
    const env = await startGoldenWireMeshEnv({
      fixture,
      hubUrl: "wss://mock.local/",
      peerOnline: true,
    });
    const clientStorage = createMemoryStorage();
    const clientIdentity = await createEs256Identity();
    const sessionStore = createSessionStore(clientStorage);

    try {
      const loaded = await inspectInviteRepository(env.onlineInvite, {
        transport: env.clientTransport,
        identity: clientIdentity,
        storage: clientStorage,
        sessionStore,
        requestTimeoutMs: 4_000,
      });

      expect(env.stats.redeemCount).toBe(1);
      expect(env.stats.bulkFetchCount).toBe(1);
      expect(env.stats.syncAckCount).toBe(1);
      expect(loaded.source).toBe("live-peer");
      expect(loaded.repo.name).toBe(fixture.expected.repo_name);
      expect(loaded.verification.signedRefsVerified).toBe(true);
      expect(loaded.verification.packChecksumVerified).toBe(true);
      expect(Object.keys(loaded.refs).sort()).toEqual([
        "refs/heads/feat/telemetry",
        "refs/heads/main",
        "refs/tags/v0.1.0",
      ]);
      expect(loaded.issues).toHaveLength(2);
      expect(loaded.patches[0]?.meetsQuorum).toBe(true);
      expect(loaded.checksByCommit[fixture.expected.pr_head_commit]?.[0]?.status).toBe("pass");

      // Second inspect uses cached IndexedDB token without calling invite.redeem again.
      const resumed = await inspectInviteRepository(env.onlineInvite, {
        transport: env.clientTransport,
        identity: clientIdentity,
        storage: clientStorage,
        sessionStore,
        requestTimeoutMs: 4_000,
      });
      expect(env.stats.redeemCount).toBe(1);
      expect(resumed.reusedSession).toBe(true);
      expect(env.stats.syncAckCount).toBe(2);

      const saved = await sessionStore.get(env.onlineInvite.repoIdHex);
      expect(saved).toBeDefined();
      if (saved !== undefined) {
        const reopened = await openSavedSession(saved, {
          transport: env.clientTransport,
          identity: clientIdentity,
          storage: clientStorage,
          sessionStore,
          requestTimeoutMs: 4_000,
        });
        expect(env.stats.redeemCount).toBe(1);
        expect(env.stats.syncAckCount).toBe(3);
        expect(reopened.repo.name).toBe(fixture.expected.repo_name);
      }
    } finally {
      await env.close();
    }
  });

  it("falls back to inline pack.fetch when peer reports pack.fetch-bulk unsupported", async () => {
    const fixture = loadGoldenFixture();
    const env = await startGoldenWireMeshEnv({
      fixture,
      hubUrl: "wss://mock-inline.local/",
      peerOnline: true,
      preferInlinePackFallback: true,
    });
    const clientStorage = createMemoryStorage();
    const clientIdentity = await createEs256Identity();

    try {
      const loaded = await inspectInviteRepository(env.onlineInvite, {
        transport: env.clientTransport,
        identity: clientIdentity,
        storage: clientStorage,
        requestTimeoutMs: 4_000,
      });
      expect(env.stats.bulkFetchCount).toBe(0);
      expect(env.stats.inlineFetchCount).toBe(1);
      expect(loaded.pack.hasObject(fixture.expected.head_commit)).toBe(true);
    } finally {
      await env.close();
    }
  });

  it("tolerates older host peers that return unsupported for sync.ack", async () => {
    const fixture = loadGoldenFixture();
    const env = await startGoldenWireMeshEnv({
      fixture,
      hubUrl: "wss://mock-legacy-ack.local/",
      peerOnline: true,
      rejectSyncAck: true,
    });
    const clientStorage = createMemoryStorage();
    const clientIdentity = await createEs256Identity();

    try {
      const loaded = await inspectInviteRepository(env.onlineInvite, {
        transport: env.clientTransport,
        identity: clientIdentity,
        storage: clientStorage,
        requestTimeoutMs: 4_000,
      });
      expect(env.stats.syncAckCount).toBe(1);
      expect(loaded.source).toBe("live-peer");
      expect(loaded.repo.name).toBe(fixture.expected.repo_name);
    } finally {
      await env.close();
    }
  });

  it("falls back to HubMailbox encrypted bundle when host peer is offline", async () => {
    const fixture = loadGoldenFixture();
    const env = await startGoldenWireMeshEnv({
      fixture,
      hubUrl: "wss://mock-offline.local/",
      peerOnline: false,
    });
    const clientStorage = createMemoryStorage();
    const clientIdentity = await createEs256Identity();

    try {
      const loaded = await inspectInviteRepository(env.offlineInvite, {
        transport: env.clientTransport,
        identity: clientIdentity,
        storage: clientStorage,
        requestTimeoutMs: 250,
        mailboxIdleTimeoutMs: 300,
      });
      expect(loaded.source).toBe("offline-mailbox");
      expect(loaded.repo.name).toBe(fixture.expected.repo_name);
      expect(loaded.verification.manifestVerified).toBe(true);
      expect(loaded.verification.signedRefsVerified).toBe(true);
      expect(loaded.issues).toHaveLength(2);
      expect(loaded.patches[0]?.meetsQuorum).toBe(true);
    } finally {
      await env.close();
    }
  });
});
