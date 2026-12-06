import "fake-indexeddb/auto";
import { describe, expect, it } from "vitest";
import { createIndexedDbStorage } from "wire-mesh-browser/adapters/indexeddb-storage";
import { createSessionStore } from "../src/session-store.js";
import type { SavedSession } from "../src/types.js";

describe("session store", () => {
  it("persists, lists, retrieves, and removes sessions via IndexedDB", async () => {
    const storage = await createIndexedDbStorage({
      dbName: `gitiverse-viewer-test-${String(Date.now())}-${String(Math.random())}`,
    });
    const store = createSessionStore(storage);

    expect(await store.list()).toEqual([]);

    const repoIdHex = "11".repeat(32);
    const session: SavedSession = {
      repoIdHex,
      repoIdString: `gitiverse:${repoIdHex}`,
      repoName: "beacon-core",
      peerActorHex: "22".repeat(32),
      hubUrl: "wss://mesh.exadev.io/",
      capability: "exadev.io/gitiverse:read",
      tokenCborHex: "8440a0f640",
      expiresAtMs: Date.now() + 60_000,
      savedAtMs: 1_000,
    };
    await store.save(session);

    expect(await store.get(repoIdHex)).toEqual(session);
    expect(await store.list()).toEqual([session]);

    await store.remove(repoIdHex);
    expect(await store.get(repoIdHex)).toBeUndefined();
    expect(await store.list()).toEqual([]);
  });

  it("evicts expired sessions on get", async () => {
    const storage = await createIndexedDbStorage({
      dbName: `gitiverse-viewer-expiry-${String(Date.now())}-${String(Math.random())}`,
    });
    const store = createSessionStore(storage);

    const repoIdHex = "33".repeat(32);
    await store.save({
      repoIdHex,
      repoIdString: `gitiverse:${repoIdHex}`,
      peerActorHex: "44".repeat(32),
      hubUrl: "wss://mesh.exadev.io/",
      capability: "exadev.io/gitiverse:read",
      tokenCborHex: "8440a0f640",
      expiresAtMs: Date.now() - 10,
      savedAtMs: 500,
    });

    expect(await store.get(repoIdHex)).toBeUndefined();
    expect(await store.list()).toEqual([]);
  });
});
