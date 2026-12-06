import { cdeDecodeOptions, cdeEncodeOptions, decode, encode } from "cbor2";

export function encodeCde(value: unknown): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(encode(value, cdeEncodeOptions));
}

export function decodeCde(bytes: Readonly<Uint8Array>): unknown {
  const view = bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
    ? bytes
    : Uint8Array.from(bytes);
  return decode(view, cdeDecodeOptions);
}

export function asCborMap(value: unknown, label: string): Map<unknown, unknown> {
  if (value instanceof Map) {
    return value;
  }
  if (typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof Uint8Array)) {
    return new Map(Object.entries(value));
  }
  throw new Error(`expected CBOR map for ${label}`);
}

export function asCborTextMap(value: unknown, label: string): Map<string, unknown> {
  const raw = asCborMap(value, label);
  const out = new Map<string, unknown>();
  for (const [k, v] of raw.entries()) {
    if (typeof k !== "string") {
      throw new Error(`expected string key in ${label}`);
    }
    out.set(k, v);
  }
  return out;
}

export function assertOnlyKeys(map: ReadonlyMap<string, unknown>, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  for (const key of map.keys()) {
    if (!allowedSet.has(key)) {
      throw new Error(`unexpected key "${key}" in ${label}`);
    }
  }
}

export function requireText(map: ReadonlyMap<string, unknown>, key: string, label: string): string {
  const value = map.get(key);
  if (typeof value !== "string") {
    throw new Error(`expected string field "${key}" in ${label}`);
  }
  return value;
}

export function optionalText(map: ReadonlyMap<string, unknown>, key: string, label: string): string | undefined {
  const value = map.get(key);
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new Error(`expected string field "${key}" in ${label}`);
  }
  return value;
}

export function requireBytes(
  map: ReadonlyMap<string, unknown>,
  key: string,
  label: string,
  expectedLength?: number,
): Uint8Array<ArrayBuffer> {
  const value = map.get(key);
  if (!(value instanceof Uint8Array)) {
    throw new Error(`expected byte string field "${key}" in ${label}`);
  }
  if (expectedLength !== undefined && value.byteLength !== expectedLength) {
    throw new Error(
      `expected ${String(expectedLength)} bytes for "${key}" in ${label}, got ${String(value.byteLength)}`,
    );
  }
  return Uint8Array.from(value);
}

export function optionalBytes(
  map: ReadonlyMap<string, unknown>,
  key: string,
  label: string,
): Uint8Array<ArrayBuffer> | undefined {
  const value = map.get(key);
  if (value === undefined) {
    return undefined;
  }
  if (!(value instanceof Uint8Array)) {
    throw new Error(`expected byte string field "${key}" in ${label}`);
  }
  return Uint8Array.from(value);
}

export function requireSafeUint(map: ReadonlyMap<string, unknown>, key: string, label: string): number {
  const value = map.get(key);
  if (typeof value === "bigint") {
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error(`out-of-range integer "${key}" in ${label}`);
    }
    return Number(value);
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`expected non-negative safe integer "${key}" in ${label}`);
  }
  return value;
}

export function requireInt(map: ReadonlyMap<string, unknown>, key: string, label: string): number {
  const value = map.get(key);
  if (typeof value === "bigint") {
    const min = BigInt(Number.MIN_SAFE_INTEGER);
    const max = BigInt(Number.MAX_SAFE_INTEGER);
    if (value < min || value > max) {
      throw new Error(`out-of-range integer "${key}" in ${label}`);
    }
    return Number(value);
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new Error(`expected safe integer "${key}" in ${label}`);
  }
  return value;
}

export function requireBool(map: ReadonlyMap<string, unknown>, key: string, label: string): boolean {
  const value = map.get(key);
  if (typeof value !== "boolean") {
    throw new Error(`expected boolean field "${key}" in ${label}`);
  }
  return value;
}

export function requireTextArray(map: ReadonlyMap<string, unknown>, key: string, label: string): string[] {
  const value = map.get(key);
  if (!Array.isArray(value)) {
    throw new Error(`expected array field "${key}" in ${label}`);
  }
  return value.map((item, idx) => {
    if (typeof item !== "string") {
      throw new Error(`expected string at "${key}[${String(idx)}]" in ${label}`);
    }
    return item;
  });
}

export function requireBytesArray(
  map: ReadonlyMap<string, unknown>,
  key: string,
  label: string,
  expectedItemLength?: number,
): Uint8Array<ArrayBuffer>[] {
  const value = map.get(key);
  if (!Array.isArray(value)) {
    throw new Error(`expected array field "${key}" in ${label}`);
  }
  return value.map((item, idx) => {
    if (!(item instanceof Uint8Array)) {
      throw new Error(`expected byte string at "${key}[${String(idx)}]" in ${label}`);
    }
    if (expectedItemLength !== undefined && item.byteLength !== expectedItemLength) {
      throw new Error(
        `expected ${String(expectedItemLength)} bytes at "${key}[${String(idx)}]" in ${label}, got ${String(item.byteLength)}`,
      );
    }
    return Uint8Array.from(item);
  });
}

function canonicaliseJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicaliseJsonValue(item));
  }
  if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const sorted: Record<string, unknown> = {};
    for (const [k, v] of entries) {
      sorted[k] = canonicaliseJsonValue(v);
    }
    return sorted;
  }
  return value;
}

export function canonicalJsonBytes(value: unknown): Uint8Array<ArrayBuffer> {
  const text = JSON.stringify(canonicaliseJsonValue(value));
  return new TextEncoder().encode(text);
}

export async function sha256(bytes: Readonly<Uint8Array>): Promise<Uint8Array<ArrayBuffer>> {
  const buf = await crypto.subtle.digest("SHA-256", Uint8Array.from(bytes));
  return new Uint8Array(buf);
}

export async function sha1Hex(bytes: Readonly<Uint8Array>): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-1", Uint8Array.from(bytes));
  return bytesToLowerHex(new Uint8Array(buf));
}

export function bytesToLowerHex(bytes: Readonly<Uint8Array>): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToFixedBytes(hex: string, expectedLength: number, label: string): Uint8Array<ArrayBuffer> {
  if (hex.length !== expectedLength * 2 || !/^([0-9a-f]{2})*$/.test(hex)) {
    throw new Error(
      `expected ${String(expectedLength * 2)}-char lowercase hex for ${label}, got length ${String(hex.length)}`,
    );
  }
  return hexToBytes(hex, label);
}

export function hexToBytes(hex: string, label = "hex"): Uint8Array<ArrayBuffer> {
  if (hex.length % 2 !== 0 || !/^([0-9a-f]{2})*$/.test(hex)) {
    throw new Error(`expected even-length lowercase hex string for ${label}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, (i + 1) * 2), 16);
  }
  return out;
}
