import { describe, expect, it } from "vitest";
import { encodeCde } from "../src/cbor.js";
import {
  DEFAULT_HUB_URL,
  DEFAULT_LAUNCHER_BASE,
  encodeBase64UrlUnpadded,
  parseInviteInput,
} from "../src/invite.js";

describe("invite parser", () => {
  it("parses launcher HTTPS, native gitiverse://, local web #invite=, and bare fragments", async () => {
    const repoId = new Uint8Array(32).fill(0xab);
    const peerActor = new Uint8Array(32).fill(0xcd);
    const inviteCode = new Uint8Array(16).fill(0xef);
    const rawCbor = encodeCde(
      new Map<string, unknown>([
        ["version", 1],
        ["repo-id", repoId],
        ["peer-actor", peerActor],
        ["invite-code", inviteCode],
        ["repo-name", "beacon-core"],
        ["capability", "exadev.io/gitiverse:read"],
      ]),
    );
    const frag = encodeBase64UrlUnpadded(rawCbor);

    const forms = [
      `${DEFAULT_LAUNCHER_BASE}#${frag}`,
      `gitiverse://invite#${frag}`,
      `http://127.0.0.1:9420/#invite=${frag}`,
      frag,
    ];

    for (const form of forms) {
      const parsed = await parseInviteInput(form);
      expect(parsed.version).toBe(1);
      expect(parsed.fragment).toBe(frag);
      expect(parsed.repoIdHex).toBe("ab".repeat(32));
      expect(parsed.repoIdString).toBe(`gitiverse:${"ab".repeat(32)}`);
      expect(parsed.peerActorHex).toBe("cd".repeat(32));
      expect(parsed.hubUrl).toBe(DEFAULT_HUB_URL);
      expect(parsed.repoName).toBe("beacon-core");
      expect(parsed.capability).toBe("exadev.io/gitiverse:read");
      expect(parsed.nativeUri).toBe(`gitiverse://invite#${frag}`);
      expect(parsed.cliJoinCommand).toBe(`gitiverse join '${DEFAULT_LAUNCHER_BASE}#${frag}'`);
    }
  });

  it("rejects empty links, non-canonical base64url padding/bits, wrong version, and unexpected keys", async () => {
    await expect(parseInviteInput("")).rejects.toThrow(/empty/);
    await expect(parseInviteInput("https://exadev.github.io/gitiverse/open")).rejects.toThrow();

    const rawCbor = encodeCde(
      new Map<string, unknown>([
        ["version", 2],
        ["repo-id", new Uint8Array(32)],
        ["peer-actor", new Uint8Array(32)],
        ["invite-code", new Uint8Array(16)],
      ]),
    );
    await expect(parseInviteInput(encodeBase64UrlUnpadded(rawCbor))).rejects.toThrow(/version/);

    const extraKeyCbor = encodeCde(
      new Map<string, unknown>([
        ["version", 1],
        ["repo-id", new Uint8Array(32)],
        ["peer-actor", new Uint8Array(32)],
        ["invite-code", new Uint8Array(16)],
        ["unexpected", "boom"],
      ]),
    );
    await expect(parseInviteInput(encodeBase64UrlUnpadded(extraKeyCbor))).rejects.toThrow(/unexpected key/);
  });
});
