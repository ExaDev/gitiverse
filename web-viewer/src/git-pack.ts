import { createTwoFilesPatch } from "diff";
import { Inflate, Z_OK, type ZStream } from "pako";
import { bytesToLowerHex, sha1Hex } from "./cbor.js";
import type {
  GitBlobView,
  GitCommitView,
  GitDiffFileView,
  GitRepositoryArchive,
  GitTreeEntry,
} from "./types.js";

type GitObjectType = "commit" | "tree" | "blob" | "tag";

interface GitRawObject {
  readonly type: GitObjectType;
  readonly data: Uint8Array<ArrayBuffer>;
  readonly oid: string;
}

interface ParsedPackEntry {
  readonly offset: number;
  readonly rawType: number;
  readonly expectedSize: number;
  readonly data: Uint8Array<ArrayBuffer>;
  readonly ofsBaseOffset?: number;
  readonly refBaseOid?: string;
}

const MAX_DISPLAY_TEXT_BYTES = 512 * 1024;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

function typeNumberToName(num: number): GitObjectType {
  switch (num) {
    case 1:
      return "commit";
    case 2:
      return "tree";
    case 3:
      return "blob";
    case 4:
      return "tag";
    default:
      throw new Error(`unsupported git pack object type ${String(num)}`);
  }
}

async function computeGitObjectOid(
  type: GitObjectType,
  data: Readonly<Uint8Array>,
): Promise<string> {
  const header = textEncoder.encode(`${type} ${String(data.byteLength)}\0`);
  const combined = new Uint8Array(header.byteLength + data.byteLength);
  combined.set(header, 0);
  combined.set(data, header.byteLength);
  return sha1Hex(combined);
}

function readPackVarint(
  buf: Readonly<Uint8Array>,
  start: number,
): { value: number; next: number } {
  let pos = start;
  let value = 0;
  let shift = 0;
  while (pos < buf.byteLength) {
    const byte = buf[pos];
    if (byte === undefined) {
      throw new Error("unexpected EOF in git delta varint");
    }
    pos += 1;
    value += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) {
      return { value, next: pos };
    }
    shift += 7;
  }
  throw new Error("unterminated git delta varint");
}

function applyGitDelta(
  base: Readonly<Uint8Array>,
  delta: Readonly<Uint8Array>,
): Uint8Array<ArrayBuffer> {
  const srcHeader = readPackVarint(delta, 0);
  if (srcHeader.value !== base.byteLength) {
    throw new Error(
      `git delta base length mismatch: expected ${String(srcHeader.value)}, got ${String(base.byteLength)}`,
    );
  }
  const dstHeader = readPackVarint(delta, srcHeader.next);
  const out = new Uint8Array(dstHeader.value);
  let pos = dstHeader.next;
  let outPos = 0;

  while (pos < delta.byteLength) {
    const cmd = delta[pos];
    if (cmd === undefined) {
      break;
    }
    pos += 1;
    if ((cmd & 0x80) !== 0) {
      let cpOff = 0;
      let cpSize = 0;
      if ((cmd & 0x01) !== 0) cpOff |= delta[pos++] ?? 0;
      if ((cmd & 0x02) !== 0) cpOff |= (delta[pos++] ?? 0) << 8;
      if ((cmd & 0x04) !== 0) cpOff |= (delta[pos++] ?? 0) << 16;
      if ((cmd & 0x08) !== 0) cpOff |= ((delta[pos++] ?? 0) << 24) >>> 0;
      if ((cmd & 0x10) !== 0) cpSize |= delta[pos++] ?? 0;
      if ((cmd & 0x20) !== 0) cpSize |= (delta[pos++] ?? 0) << 8;
      if ((cmd & 0x40) !== 0) cpSize |= (delta[pos++] ?? 0) << 16;
      if (cpSize === 0) cpSize = 0x10000;
      if (cpOff + cpSize > base.byteLength || outPos + cpSize > out.byteLength) {
        throw new Error("git delta copy instruction exceeds bounds");
      }
      out.set(base.subarray(cpOff, cpOff + cpSize), outPos);
      outPos += cpSize;
    } else if (cmd > 0) {
      if (pos + cmd > delta.byteLength || outPos + cmd > out.byteLength) {
        throw new Error("git delta insert instruction exceeds bounds");
      }
      out.set(delta.subarray(pos, pos + cmd), outPos);
      pos += cmd;
      outPos += cmd;
    } else {
      throw new Error("reserved opcode 0 in git delta stream");
    }
  }

  if (outPos !== dstHeader.value) {
    throw new Error(
      `git delta output length mismatch: expected ${String(dstHeader.value)}, got ${String(outPos)}`,
    );
  }
  return out;
}

function inflatePackStream(
  slice: Readonly<Uint8Array>,
  expectedSize: number,
): { data: Uint8Array<ArrayBuffer>; consumed: number } {
  const inflator = new Inflate();
  let streamRef: ZStream | undefined;
  inflator.onStart = (strm) => {
    streamRef = strm;
  };
  inflator.push(slice, true);
  if (inflator.err !== Z_OK || !inflator.ended || streamRef === undefined) {
    throw new Error(`zlib inflate failed in git packfile: ${inflator.msg || String(inflator.err)}`);
  }
  const result = Uint8Array.from(inflator.result);
  if (result.byteLength !== expectedSize) {
    throw new Error(
      `git pack object size mismatch: header claimed ${String(expectedSize)}, inflated ${String(result.byteLength)}`,
    );
  }
  return { data: result, consumed: streamRef.total_in };
}

function parseCommit(oid: string, raw: Readonly<Uint8Array>): GitCommitView {
  const text = textDecoder.decode(raw);
  const blankIdx = text.indexOf("\n\n");
  const headerText = blankIdx === -1 ? text : text.slice(0, blankIdx);
  const message = blankIdx === -1 ? "" : text.slice(blankIdx + 2).replace(/\n+$/, "");

  let treeOid = "";
  const parents: string[] = [];
  let author = "";
  let committer = "";
  let timestampSeconds: number | undefined;

  for (const line of headerText.split("\n")) {
    if (line.startsWith("tree ")) {
      treeOid = line.slice(5).trim();
    } else if (line.startsWith("parent ")) {
      parents.push(line.slice(7).trim());
    } else if (line.startsWith("author ")) {
      author = line.slice(7).trim();
    } else if (line.startsWith("committer ")) {
      committer = line.slice(10).trim();
      const match = /\s(\d+)\s[+-]\d{4}$/.exec(committer);
      if (match?.[1] !== undefined) {
        const parsed = Number.parseInt(match[1], 10);
        if (Number.isSafeInteger(parsed)) {
          timestampSeconds = parsed;
        }
      }
    }
  }

  return {
    oid,
    treeOid,
    parents,
    author,
    committer,
    message,
    ...(timestampSeconds !== undefined ? { timestampSeconds } : {}),
  };
}

function parseTree(raw: Readonly<Uint8Array>): GitTreeEntry[] {
  const entries: GitTreeEntry[] = [];
  let pos = 0;
  while (pos < raw.byteLength) {
    const spaceIdx = raw.indexOf(0x20, pos);
    if (spaceIdx === -1) {
      throw new Error("malformed git tree entry (missing space)");
    }
    const mode = textDecoder.decode(raw.subarray(pos, spaceIdx));
    const nulIdx = raw.indexOf(0x00, spaceIdx + 1);
    if (nulIdx === -1 || nulIdx + 21 > raw.byteLength) {
      throw new Error("malformed git tree entry (missing NUL or OID)");
    }
    const name = textDecoder.decode(raw.subarray(spaceIdx + 1, nulIdx));
    const oid = bytesToLowerHex(raw.subarray(nulIdx + 1, nulIdx + 21));
    entries.push({
      mode,
      name,
      oid,
      isDir: mode === "40000" || mode === "040000",
    });
    pos = nulIdx + 21;
  }
  entries.sort((a, b) => {
    if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
    return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
  });
  return entries;
}

function makeBlobView(oid: string, raw: Readonly<Uint8Array>): GitBlobView {
  const isBinary = raw.subarray(0, 8192).includes(0);
  if (isBinary) {
    return { oid, size: raw.byteLength, isBinary: true, truncated: false };
  }
  const truncated = raw.byteLength > MAX_DISPLAY_TEXT_BYTES;
  const slice = truncated ? raw.subarray(0, MAX_DISPLAY_TEXT_BYTES) : raw;
  return {
    oid,
    size: raw.byteLength,
    isBinary: false,
    truncated,
    text: textDecoder.decode(slice),
  };
}

export async function parseGitPackfile(packBytes: Readonly<Uint8Array>): Promise<{
  readonly checksumVerified: boolean;
  readonly archive: GitRepositoryArchive;
}> {
  if (packBytes.byteLength === 0) {
    return {
      checksumVerified: true,
      archive: buildArchive(new Map()),
    };
  }
  if (packBytes.byteLength < 32) {
    throw new Error("git packfile shorter than header + trailing checksum");
  }
  const magic = textDecoder.decode(packBytes.subarray(0, 4));
  if (magic !== "PACK") {
    throw new Error(`invalid git pack magic: ${JSON.stringify(magic)}`);
  }
  const view = new DataView(packBytes.buffer, packBytes.byteOffset, packBytes.byteLength);
  const version = view.getUint32(4, false);
  if (version !== 2) {
    throw new Error(`unsupported git pack version ${String(version)}`);
  }
  const objectCount = view.getUint32(8, false);
  const bodyEnd = packBytes.byteLength - 20;
  const expectedChecksum = bytesToLowerHex(packBytes.subarray(bodyEnd));
  const computedChecksum = await sha1Hex(packBytes.subarray(0, bodyEnd));
  if (computedChecksum !== expectedChecksum) {
    throw new Error("git packfile SHA-1 checksum mismatch");
  }

  let cursor = 12;
  const entries: ParsedPackEntry[] = [];

  for (let i = 0; i < objectCount; i += 1) {
    const offset = cursor;
    let first = packBytes[cursor];
    if (first === undefined) {
      throw new Error("unexpected EOF reading pack object header");
    }
    cursor += 1;
    const rawType = (first >> 4) & 0x07;
    let expectedSize = first & 0x0f;
    let shift = 4;
    while ((first & 0x80) !== 0) {
      const nextByte = packBytes[cursor];
      if (nextByte === undefined) {
        throw new Error("unexpected EOF in pack object size varint");
      }
      cursor += 1;
      first = nextByte;
      expectedSize += (first & 0x7f) * 2 ** shift;
      shift += 7;
    }

    let ofsBaseOffset: number | undefined;
    let refBaseOid: string | undefined;
    if (rawType === 6) {
      let b = packBytes[cursor];
      if (b === undefined) {
        throw new Error("unexpected EOF in OFS_DELTA offset");
      }
      cursor += 1;
      let rel = b & 0x7f;
      while ((b & 0x80) !== 0) {
        rel += 1;
        b = packBytes[cursor];
        if (b === undefined) {
          throw new Error("unexpected EOF in OFS_DELTA continuation");
        }
        cursor += 1;
        rel = rel * 128 + (b & 0x7f);
      }
      ofsBaseOffset = offset - rel;
    } else if (rawType === 7) {
      if (cursor + 20 > bodyEnd) {
        throw new Error("unexpected EOF reading REF_DELTA base OID");
      }
      refBaseOid = bytesToLowerHex(packBytes.subarray(cursor, cursor + 20));
      cursor += 20;
    }

    const { data, consumed } = inflatePackStream(packBytes.subarray(cursor, bodyEnd), expectedSize);
    cursor += consumed;
    entries.push({
      offset,
      rawType,
      expectedSize,
      data,
      ...(ofsBaseOffset !== undefined ? { ofsBaseOffset } : {}),
      ...(refBaseOid !== undefined ? { refBaseOid } : {}),
    });
  }

  if (cursor !== bodyEnd) {
    throw new Error(`unexpected trailing bytes in packfile body (${String(bodyEnd - cursor)} bytes)`);
  }

  const objectsByOid = new Map<string, GitRawObject>();
  const resolvedByOffset = new Map<number, GitRawObject>();
  const unresolved: ParsedPackEntry[] = [];

  for (const entry of entries) {
    if (entry.rawType >= 1 && entry.rawType <= 4) {
      const type = typeNumberToName(entry.rawType);
      const oid = await computeGitObjectOid(type, entry.data);
      const obj: GitRawObject = { type, data: entry.data, oid };
      objectsByOid.set(oid, obj);
      resolvedByOffset.set(entry.offset, obj);
    } else if (entry.rawType === 6 || entry.rawType === 7) {
      unresolved.push(entry);
    } else {
      throw new Error(`unsupported git pack object type ${String(entry.rawType)}`);
    }
  }

  let pending = unresolved;
  while (pending.length > 0) {
    const nextRound: ParsedPackEntry[] = [];
    let progressed = 0;
    for (const entry of pending) {
      const base =
        entry.ofsBaseOffset !== undefined
          ? resolvedByOffset.get(entry.ofsBaseOffset)
          : entry.refBaseOid !== undefined
            ? objectsByOid.get(entry.refBaseOid)
            : undefined;
      if (base === undefined) {
        nextRound.push(entry);
        continue;
      }
      const inflatedData = applyGitDelta(base.data, entry.data);
      const oid = await computeGitObjectOid(base.type, inflatedData);
      const obj: GitRawObject = { type: base.type, data: inflatedData, oid };
      objectsByOid.set(oid, obj);
      resolvedByOffset.set(entry.offset, obj);
      progressed += 1;
    }
    if (progressed === 0) {
      throw new Error(
        `unable to resolve ${String(nextRound.length)} delta object(s) in git packfile`,
      );
    }
    pending = nextRound;
  }

  return {
    checksumVerified: true,
    archive: buildArchive(objectsByOid),
  };
}

function buildArchive(objects: ReadonlyMap<string, GitRawObject>): GitRepositoryArchive {
  const requireObject = (oid: string, expectedType?: GitObjectType): GitRawObject => {
    const obj = objects.get(oid);
    if (obj === undefined) {
      throw new Error(`missing git object ${oid}`);
    }
    if (expectedType !== undefined && obj.type !== expectedType) {
      throw new Error(`expected git ${expectedType} for ${oid}, got ${obj.type}`);
    }
    return obj;
  };

  const readCommit = (oid: string): GitCommitView => parseCommit(oid, requireObject(oid, "commit").data);
  const readTree = (treeOid: string): GitTreeEntry[] => parseTree(requireObject(treeOid, "tree").data);

  const resolveTreeAtPath = (
    treeOid: string,
    pathSegments: readonly string[],
  ): GitTreeEntry[] => {
    let current = treeOid;
    for (const segment of pathSegments) {
      const entries = readTree(current);
      const child = entries.find((entry) => entry.name === segment && entry.isDir);
      if (child === undefined) {
        throw new Error(`directory "${segment}" not found in tree ${current}`);
      }
      current = child.oid;
    }
    return readTree(current);
  };

  const readFileAtPath = (treeOid: string, pathSegments: readonly string[]): GitBlobView => {
    if (pathSegments.length === 0) {
      throw new Error("cannot read blob at empty path");
    }
    const dirSegments = pathSegments.slice(0, -1);
    const fileName = pathSegments[pathSegments.length - 1];
    const entries = resolveTreeAtPath(treeOid, dirSegments);
    const target = entries.find((entry) => entry.name === fileName && !entry.isDir);
    if (target === undefined) {
      throw new Error(`file "${pathSegments.join("/")}" not found`);
    }
    return makeBlobView(target.oid, requireObject(target.oid, "blob").data);
  };

  const collectFiles = (
    treeOid: string,
    prefix: string,
    acc: Map<string, string>,
  ): void => {
    for (const entry of readTree(treeOid)) {
      const fullPath = prefix.length > 0 ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDir) {
        collectFiles(entry.oid, fullPath, acc);
      } else {
        acc.set(fullPath, entry.oid);
      }
    }
  };

  return {
    hasObject: (oid) => objects.has(oid),
    readCommit,
    readTree,
    resolveTreeAtPath,
    readFileAtPath,
    listCommits: (headOid, limit = 60) => {
      const out: GitCommitView[] = [];
      const seen = new Set<string>();
      const queue: string[] = [headOid];
      while (queue.length > 0 && out.length < limit) {
        const nextOid = queue.shift();
        if (nextOid === undefined || seen.has(nextOid) || !objects.has(nextOid)) {
          continue;
        }
        seen.add(nextOid);
        const commit = readCommit(nextOid);
        out.push(commit);
        for (const parent of commit.parents) {
          if (!seen.has(parent) && objects.has(parent)) {
            queue.push(parent);
          }
        }
      }
      return out;
    },
    diffCommits: (baseOid, headOid) => {
      const baseFiles = new Map<string, string>();
      const headFiles = new Map<string, string>();
      if (objects.has(baseOid)) {
        collectFiles(readCommit(baseOid).treeOid, "", baseFiles);
      }
      if (objects.has(headOid)) {
        collectFiles(readCommit(headOid).treeOid, "", headFiles);
      }
      const allPaths = Array.from(new Set([...baseFiles.keys(), ...headFiles.keys()])).sort();
      const diffs: GitDiffFileView[] = [];
      for (const path of allPaths) {
        const oldOid = baseFiles.get(path);
        const newOid = headFiles.get(path);
        if (oldOid === newOid) {
          continue;
        }
        const status: GitDiffFileView["status"] =
          oldOid === undefined ? "added" : newOid === undefined ? "deleted" : "modified";
        const oldBlob = oldOid !== undefined ? makeBlobView(oldOid, requireObject(oldOid, "blob").data) : undefined;
        const newBlob = newOid !== undefined ? makeBlobView(newOid, requireObject(newOid, "blob").data) : undefined;
        const isBinary = (oldBlob?.isBinary ?? false) || (newBlob?.isBinary ?? false);
        const patch = isBinary
          ? undefined
          : createTwoFilesPatch(
              `a/${path}`,
              `b/${path}`,
              oldBlob?.text ?? "",
              newBlob?.text ?? "",
              "",
              "",
              { context: 3 },
            );
        diffs.push({
          path,
          status,
          ...(oldOid !== undefined ? { oldOid } : {}),
          ...(newOid !== undefined ? { newOid } : {}),
          ...(patch !== undefined ? { patch } : {}),
          isBinary,
        });
      }
      return diffs;
    },
  };
}
