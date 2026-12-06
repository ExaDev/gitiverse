import {
  asCborTextMap,
  assertOnlyKeys,
  bytesToLowerHex,
  decodeCde,
  optionalText,
  requireBytes,
  requireSafeUint,
  sha256,
} from "./cbor.js";
import type { ParsedInvite } from "./types.js";

export const DEFAULT_HUB_URL = "wss://mesh.exadev.io/";
export const DEFAULT_LAUNCHER_BASE = "https://exadev.github.io/gitiverse/open";
const INVITE_LINK_VERSION = 1;
const MIN_FRAGMENT_CHARS = 16;
const MAX_FRAGMENT_CHARS = 2048;
const VALID_FRAGMENT_RE = /^(?:invite=)?([A-Za-z0-9_-]{16,2048})$/;
const ALLOWED_INVITE_KEYS = [
  "version",
  "repo-id",
  "peer-actor",
  "invite-code",
  "direct-addr",
  "hub-url",
  "repo-name",
  "capability",
] as const;

export function decodeBase64UrlUnpadded(input: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error("invite fragment contains invalid base64url characters");
  }
  if (input.length % 4 === 1) {
    throw new Error("invite fragment has invalid base64url length");
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  // Reject non-canonical trailing bits by verifying strict re-encoding matches input.
  if (encodeBase64UrlUnpadded(out) !== input) {
    throw new Error("invite fragment is non-canonical unpadded base64url");
  }
  return out;
}

export function encodeBase64UrlUnpadded(bytes: Readonly<Uint8Array>): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function extractInviteFragment(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (trimmed.length === 0) {
    throw new Error("invite link is empty");
  }
  let candidate: string;
  if (trimmed.includes("#")) {
    const hashIdx = trimmed.indexOf("#");
    candidate = trimmed.slice(hashIdx + 1);
  } else {
    candidate = trimmed;
  }
  if (candidate.startsWith("invite=")) {
    candidate = candidate.slice("invite=".length);
  }
  const match = VALID_FRAGMENT_RE.exec(candidate);
  if (!match || match[1] === undefined) {
    throw new Error(
      `invite fragment must be ${String(MIN_FRAGMENT_CHARS)}..${String(MAX_FRAGMENT_CHARS)} base64url characters`,
    );
  }
  return match[1];
}

export async function parseInviteInput(
  rawInput: string,
  launcherBase: string = DEFAULT_LAUNCHER_BASE,
): Promise<ParsedInvite> {
  const fragment = extractInviteFragment(rawInput);
  const rawCbor = decodeBase64UrlUnpadded(fragment);
  const decoded = asCborTextMap(decodeCde(rawCbor), "invite payload");
  assertOnlyKeys(decoded, ALLOWED_INVITE_KEYS, "invite payload");

  const version = requireSafeUint(decoded, "version", "invite payload");
  if (version !== INVITE_LINK_VERSION) {
    throw new Error(`unsupported invite version ${String(version)}`);
  }

  const repoId = requireBytes(decoded, "repo-id", "invite payload", 32);
  const peerActor = requireBytes(decoded, "peer-actor", "invite payload", 32);
  const inviteCode = requireBytes(decoded, "invite-code", "invite payload", 16);
  const directAddr = optionalText(decoded, "direct-addr", "invite payload");
  const hubUrl = optionalText(decoded, "hub-url", "invite payload") ?? DEFAULT_HUB_URL;
  const repoName = optionalText(decoded, "repo-name", "invite payload");
  const capability = optionalText(decoded, "capability", "invite payload");

  const digest = await sha256(inviteCode);
  const inviteIdHex = bytesToLowerHex(digest.subarray(0, 16));
  const repoIdHex = bytesToLowerHex(repoId);
  const peerActorHex = bytesToLowerHex(peerActor);
  const repoIdString = `gitiverse:${repoIdHex}`;
  const cleanBase = launcherBase.replace(/\/+$/, "");

  return {
    version,
    fragment,
    repoId,
    repoIdHex,
    repoIdString,
    peerActor,
    peerActorHex,
    inviteCode,
    inviteIdHex,
    ...(directAddr !== undefined ? { directAddr } : {}),
    hubUrl,
    ...(repoName !== undefined ? { repoName } : {}),
    ...(capability !== undefined ? { capability } : {}),
    nativeUri: `gitiverse://invite#${fragment}`,
    cliJoinCommand: `gitiverse join '${cleanBase}#${fragment}'`,
  };
}
