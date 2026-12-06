import type { KeyValueStorage } from "wire-mesh-core/ports/storage";
import type { SavedSession } from "./types.js";

const SESSIONS_INDEX_KEY = "gitiverse/viewer/sessions/index";
const SESSION_KEY_PREFIX = "gitiverse/viewer/sessions/item/";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function itemKey(repoIdHex: string): string {
  return `${SESSION_KEY_PREFIX}${repoIdHex}`;
}

export interface SessionStore {
  readonly list: () => Promise<SavedSession[]>;
  readonly get: (repoIdHex: string) => Promise<SavedSession | undefined>;
  readonly save: (session: SavedSession) => Promise<void>;
  readonly remove: (repoIdHex: string) => Promise<void>;
}

export function createSessionStore(storage: Readonly<KeyValueStorage>): SessionStore {
  const readIndex = async (): Promise<string[]> => {
    const raw = await storage.get(SESSIONS_INDEX_KEY);
    if (raw === undefined) {
      return [];
    }
    try {
      const parsed: unknown = JSON.parse(decoder.decode(raw));
      return Array.isArray(parsed)
        ? parsed.filter((item): item is string => typeof item === "string")
        : [];
    } catch {
      return [];
    }
  };

  const writeIndex = async (ids: readonly string[]): Promise<void> => {
    await storage.set(SESSIONS_INDEX_KEY, encoder.encode(JSON.stringify(ids)));
  };

  const readItem = async (repoIdHex: string): Promise<SavedSession | undefined> => {
    const raw = await storage.get(itemKey(repoIdHex));
    if (raw === undefined) {
      return undefined;
    }
    try {
      return JSON.parse(decoder.decode(raw)) as SavedSession;
    } catch {
      return undefined;
    }
  };

  return {
    async list(): Promise<SavedSession[]> {
      const ids = await readIndex();
      const sessions: SavedSession[] = [];
      for (const id of ids) {
        const entry = await readItem(id);
        if (entry !== undefined) {
          sessions.push(entry);
        }
      }
      return sessions.sort((a, b) => b.savedAtMs - a.savedAtMs);
    },
    async get(repoIdHex: string): Promise<SavedSession | undefined> {
      const entry = await readItem(repoIdHex);
      if (entry === undefined) {
        return undefined;
      }
      if (entry.expiresAtMs !== undefined && entry.expiresAtMs <= Date.now()) {
        await this.remove(repoIdHex);
        return undefined;
      }
      return entry;
    },
    async save(session: SavedSession): Promise<void> {
      await storage.set(itemKey(session.repoIdHex), encoder.encode(JSON.stringify(session)));
      const current = await readIndex();
      if (!current.includes(session.repoIdHex)) {
        await writeIndex([session.repoIdHex, ...current]);
      }
    },
    async remove(repoIdHex: string): Promise<void> {
      await storage.delete(itemKey(repoIdHex));
      const next = (await readIndex()).filter((id) => id !== repoIdHex);
      await writeIndex(next);
    },
  };
}
