// SPDX-License-Identifier: Apache-2.0
// Grundlagen des Prüfers: base64url, ES256, JWK-Thumbprint, SD-JWT, Token Status List.
// Port von src/deputize/{jose,sdjwt,statuslist}.py – gleiche Codes, gleiche Reihenfolge.

import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { inflateSync } from "node:zlib";

export class MandateError extends Error {
  code: string;
  constructor(code: string, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
  }
}

export class StatusUnavailable extends Error {}

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
export type Obj = { [k: string]: Json };
export type Jwk = { kty: string; crv: string; x: string; y: string; [k: string]: Json };

const B64URL = /^[A-Za-z0-9_-]*$/;
const UTF8 = new TextDecoder("utf-8", { fatal: true });

export function b64d(s: unknown): Buffer {
  if (typeof s !== "string" || !B64URL.test(s) || s.length % 4 === 1) {
    throw new MandateError("malformed", "kein base64url");
  }
  return Buffer.from(s, "base64url");
}

export function sha256b64(s: string): string {
  return createHash("sha256").update(Buffer.from(s, "ascii")).digest("base64url");
}

// Wie jose.MAX_TIEFE: tiefer verschachtelt ist kein Mandat, sondern ein Angriff auf den Stapel.
export const MAX_TIEFE = 32;

function zuTief(wurzel: unknown): boolean {
  const offen: [unknown, number][] = [[wurzel, 1]];
  while (offen.length) {
    const [o, t] = offen.pop() as [unknown, number];
    if (t > MAX_TIEFE) return true;
    if (typeof o === "object" && o !== null) {
      for (const v of Object.values(o)) offen.push([v, t + 1]);
    }
  }
  return false;
}

export function jsonAus(b: Buffer): Json {
  const obj = JSON.parse(UTF8.decode(b)) as Json;
  if (zuTief(obj)) throw new MandateError("malformed", `tiefer als ${MAX_TIEFE} Ebenen`);
  return obj;
}

function jsonB64(s: string): Json {
  const roh = b64d(s);
  try {
    return jsonAus(roh);
  } catch {
    throw new MandateError("malformed", "kein JSON");
  }
}

export function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// --- Schlüssel ------------------------------------------------------------------------------

export function importJwk(jwk: Json): KeyObject {
  if (!isObj(jwk) || jwk.kty !== "EC" || jwk.crv !== "P-256") {
    throw new MandateError("malformed", "nur EC P-256");
  }
  try {
    return createPublicKey({
      key: { kty: "EC", crv: "P-256", x: String(jwk.x), y: String(jwk.y) },
      format: "jwk",
    });
  } catch {
    throw new MandateError("malformed", "JWK unlesbar");
  }
}

export function verifyEs256(key: KeyObject, data: string, sig: Buffer): boolean {
  if (sig.length !== 64) return false;
  return cryptoVerify("sha256", Buffer.from(data, "ascii"), { key, dsaEncoding: "ieee-p1363" }, sig);
}

export function thumbprint(jwk: Json): string {
  if (!isObj(jwk)) throw new MandateError("malformed", "JWK");
  const kanon = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return sha256b64(kanon);
}

// --- JWS --------------------------------------------------------------------------------------

export type Jws = { header: Obj; payload: Obj; signingInput: string; signature: Buffer };

export function parseJws(token: unknown): Jws {
  if (typeof token !== "string") throw new MandateError("malformed", "JWS fehlt");
  const teile = token.split(".");
  if (teile.length !== 3) throw new MandateError("malformed", "JWS braucht drei Teile");
  const header = jsonB64(teile[0]);
  const payload = jsonB64(teile[1]);
  if (!isObj(header) || !isObj(payload)) throw new MandateError("malformed", "keine Objekte");
  if (header.alg !== "ES256") throw new MandateError("alg_unsupported", String(header.alg));
  if ("crit" in header) throw new MandateError("malformed", "crit");
  return { header, payload, signingInput: `${teile[0]}.${teile[1]}`, signature: b64d(teile[2]) };
}

export function signedByAny(jws: Jws, keys: KeyObject[]): boolean {
  return keys.some((k) => verifyEs256(k, jws.signingInput, jws.signature));
}

// --- SD-JWT -------------------------------------------------------------------------------------

export const NIE_OFFENLEGBAR = new Set([
  "iss", "iat", "nbf", "exp", "vct", "cnf", "status", "parent", "kind",
]);
const RESERVIERT = new Set(["_sd", "_sd_alg", "..."]);

export type SdJwt = { issuerJwt: string; disclosures: string[]; kbJwt: string | null };

export function mandateId(issuerJwt: string): string {
  return "am:sha256:" + sha256b64(issuerJwt);
}

export function withoutKb(sd: SdJwt): string {
  return [sd.issuerJwt, ...sd.disclosures].join("~") + "~";
}

export function parseSdJwt(text: unknown): SdJwt {
  if (typeof text !== "string" || !text.includes("~")) {
    throw new MandateError("malformed", "kein SD-JWT");
  }
  const teile = text.split("~");
  const jwt = teile[0];
  const mitte = teile.slice(1, -1);
  const letzt = teile[teile.length - 1];
  if (!jwt || mitte.some((d) => !d)) throw new MandateError("malformed", "leere Teile");
  return { issuerJwt: jwt, disclosures: mitte, kbJwt: letzt || null };
}

export function issuerPayload(sd: SdJwt): Obj {
  const jws = parseJws(sd.issuerJwt);
  if (jws.header.typ !== "dc+sd-jwt") throw new MandateError("typ_invalid", String(jws.header.typ));
  return jws.payload;
}

export function resolve(payload: Obj, disclosures: string[]): Obj {
  const alg = payload._sd_alg ?? "sha-256";
  if (alg !== "sha-256") throw new MandateError("sd_alg_unsupported", String(alg));
  const digests = payload._sd ?? [];
  if (!Array.isArray(digests) || new Set(digests).size !== digests.length) {
    throw new MandateError("disclosure_invalid", "_sd ungültig");
  }
  const claims: Obj = {};
  for (const [k, v] of Object.entries(payload)) {
    if (k !== "_sd" && k !== "_sd_alg") {
      Object.defineProperty(claims, k, { value: v, enumerable: true, writable: true, configurable: true });
    }
  }
  const gesehen = new Set<string>();
  for (const d of disclosures) {
    const digest = sha256b64(d);
    if (gesehen.has(digest)) throw new MandateError("disclosure_duplicate");
    gesehen.add(digest);
    if (!digests.includes(digest)) throw new MandateError("disclosure_unreferenced");
    let inhalt: Json;
    try {
      inhalt = jsonAus(b64d(d));
    } catch {
      throw new MandateError("disclosure_invalid", "kein JSON");
    }
    if (!Array.isArray(inhalt) || inhalt.length !== 3 || typeof inhalt[1] !== "string") {
      throw new MandateError("disclosure_invalid", "erwartet [salt, name, wert]");
    }
    const name = inhalt[1];
    if (RESERVIERT.has(name) || NIE_OFFENLEGBAR.has(name) || Object.hasOwn(claims, name)) {
      throw new MandateError("disclosure_invalid", `Name ${name}`);
    }
    // defineProperty statt Zuweisung: auch «__proto__» wird ein gewöhnlicher Claim.
    Object.defineProperty(claims, name, { value: inhalt[2], enumerable: true, writable: true, configurable: true });
  }
  return claims;
}

export function verifyKb(
  sd: SdJwt, holder: KeyObject, o: { aud: string; nonce: string; now: number; maxAge: number; skew: number },
): void {
  if (sd.kbJwt === null) throw new MandateError("holder_binding_missing");
  let jws: Jws;
  try {
    jws = parseJws(sd.kbJwt);
  } catch {
    throw new MandateError("holder_binding_invalid");
  }
  if (jws.header.typ !== "kb+jwt") throw new MandateError("holder_binding_invalid", "typ");
  if (!verifyEs256(holder, jws.signingInput, jws.signature)) {
    throw new MandateError("holder_binding_invalid", "Signatur");
  }
  const p = jws.payload;
  if (p.aud !== o.aud) throw new MandateError("kb_aud_mismatch");
  if (p.nonce !== o.nonce) throw new MandateError("kb_nonce_mismatch");
  const iat = p.iat;
  if (!Number.isInteger(iat) || (iat as number) > o.now + o.skew || o.now - (iat as number) > o.maxAge) {
    throw new MandateError("kb_stale");
  }
  if (p.sd_hash !== sha256b64(withoutKb(sd))) throw new MandateError("sd_hash_mismatch");
}

// --- Status ---------------------------------------------------------------------------------

export const STATUS_NAMEN = ["valid", "revoked", "suspended", "extinguished"] as const;
const MAX_ROH = 16 * 1024 * 1024;

export class StatusList {
  data: Buffer;
  bits: number;
  constructor(data: Buffer, bits: number) {
    this.data = data;
    this.bits = bits;
  }
  get size(): number {
    return (this.data.length * 8) / this.bits;
  }
  get(idx: number): number {
    if (!Number.isInteger(idx) || idx < 0 || idx >= this.size) throw new RangeError(String(idx));
    const bitpos = idx * this.bits;
    return (this.data[bitpos >> 3] >> (bitpos & 7)) & ((1 << this.bits) - 1);
  }
  static decode(obj: Json): StatusList {
    if (!isObj(obj) || ![1, 2, 4, 8].includes(obj.bits as number)) {
      throw new MandateError("malformed", "status_list.bits");
    }
    try {
      return new StatusList(inflateSync(b64d(obj.lst ?? ""), { maxOutputLength: MAX_ROH }), obj.bits as number);
    } catch (e) {
      if (e instanceof MandateError) throw e;
      throw new MandateError("malformed", "status_list.lst");
    }
  }
}

function gegenSchluessel(token: string, keys: KeyObject[], typ: string): Obj {
  const jws = parseJws(token);
  if (jws.header.typ !== typ) throw new MandateError("typ_invalid", typ);
  if (!signedByAny(jws, keys)) throw new MandateError("signature_invalid", typ);
  return jws.payload;
}

export function readListToken(token: string, keys: KeyObject[], uri: string, now: number): StatusList {
  const p = gegenSchluessel(token, keys, "statuslist+jwt");
  if (p.sub !== uri) throw new MandateError("malformed", "sub ≠ uri");
  if (Number.isInteger(p.exp) && (p.exp as number) <= now) throw new MandateError("status_stale");
  return StatusList.decode(p.status_list ?? null);
}

export function readPointToken(
  token: string, keys: KeyObject[], mid: string, now: number, maxAge: number,
): Obj {
  const p = gegenSchluessel(token, keys, "mandate-status+jwt");
  if (p.mandate_id !== mid || typeof p.status !== "string" || !STATUS_NAMEN.includes(p.status as never)) {
    throw new MandateError("malformed", "Punktantwort: status");
  }
  const puls = p.pulse ?? {};
  if (typeof puls !== "object" || puls === null || Array.isArray(puls)) {
    throw new MandateError("malformed", "Punktantwort: pulse");
  }
  const kap = (puls as Obj).capacity;
  if (kap !== undefined && kap !== null && !["full", "guardianship", "succession"].includes(kap as string)) {
    throw new MandateError("malformed", "Punktantwort: pulse");
  }
  const iat = p.iat;
  const exp = p.exp;
  if (!Number.isInteger(iat) || now - (iat as number) > maxAge || (Number.isInteger(exp) && (exp as number) <= now)) {
    throw new MandateError("status_stale");
  }
  return p;
}

export interface StatusResolver {
  statusList(uri: string): string;
  point(base: string, mid: string): string;
}

export class DictResolver implements StatusResolver {
  lists: Record<string, string>;
  points: Record<string, string>;
  constructor(lists: Record<string, string> = {}, points: Record<string, string> = {}) {
    this.lists = lists;
    this.points = points;
  }
  statusList(uri: string): string {
    const t = this.lists[uri];
    if (t === undefined) throw new StatusUnavailable(uri);
    return t;
  }
  point(base: string, mid: string): string {
    const t = this.points[`${base.replace(/\/+$/, "")}/${mid}`];
    if (t === undefined) throw new StatusUnavailable(mid);
    return t;
  }
}
