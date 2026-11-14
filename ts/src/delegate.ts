// SPDX-License-Identifier: Apache-2.0
// Ketten als Delegate SD-JWT (spec § 11) – Port von src/deputize/delegate.py, nur Prüfen.

import { MandateError, b64d, isObj, jsonAus, parseJws, resolve, sha256b64, withoutKb } from "./core.ts";
import type { Json, Obj, SdJwt } from "./core.ts";

export const TYP_KB_SD = "kb-sd-jwt+kb";

export function istDelegiert(text: unknown): boolean {
  return typeof text === "string" && text.includes("~~");
}

export function zerlegen(text: string): SdJwt[] {
  const teile = text.split("~");
  const letzt = teile[teile.length - 1];
  const gruppen: string[][] = [[]];
  for (const t of teile.slice(0, -1)) {
    if (t) gruppen[gruppen.length - 1].push(t);
    else gruppen.push([]);
  }
  if (gruppen.length < 2 || gruppen.some((g) => !g.length)) {
    throw new MandateError("malformed", "dSD-JWT: leeres Glied");
  }
  const glieder: SdJwt[] = gruppen.map((g) => ({ issuerJwt: g[0], disclosures: g.slice(1), kbJwt: null }));
  glieder[glieder.length - 1].kbJwt = letzt || null;
  return glieder;
}

function eigen(o: Obj, k: string, v: Json): void {
  Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
}

export function gliedClaims(glied: SdJwt, vorher: SdJwt): Obj {
  const jws = parseJws(glied.issuerJwt);
  if (jws.header.typ !== TYP_KB_SD) throw new MandateError("typ_invalid", String(jws.header.typ));
  const p = jws.payload;
  if (!Number.isInteger(p.iat) || typeof p.aud !== "string") {
    throw new MandateError("malformed", "KB-SD-JWT ohne iat oder aud");
  }
  if (typeof p.nonce !== "string") throw new MandateError("malformed", "KB-SD-JWT ohne nonce");
  const gebunden = Object.hasOwn(p, "sd_hash")
    ? p.sd_hash === sha256b64(withoutKb(vorher))
    : p.issuer_jwt_hash === sha256b64(vorher.issuerJwt);
  if (!gebunden) throw new MandateError("chain_parent_mismatch", "Bindung an das vorige Glied");
  const plaetze = p.delegate_payload;
  if (!Array.isArray(plaetze) || !plaetze.length) throw new MandateError("malformed", "delegate_payload fehlt");
  const digests: Json[] = [];
  for (const platz of plaetze) {
    if (!isObj(platz) || Object.keys(platz).length !== 1 || !Object.hasOwn(platz, "...")) {
      throw new MandateError("disclosure_invalid", "delegate_payload nur als Digest");
    }
    digests.push(platz["..."]);
  }
  const nutzlast = glied.disclosures.filter((d) => digests.includes(sha256b64(d)));
  if (nutzlast.length !== 1) throw new MandateError("disclosure_invalid", `${nutzlast.length} Delegate Payloads`);
  const inhalt = jsonAus(b64d(nutzlast[0]));
  if (!Array.isArray(inhalt) || inhalt.length !== 2 || !isObj(inhalt[1])) {
    throw new MandateError("disclosure_invalid", "Delegate Payload: erwartet [salt, objekt]");
  }
  const objekt: Obj = {};
  for (const [k, v] of Object.entries(inhalt[1])) eigen(objekt, k, v);
  if (Object.hasOwn(objekt, "_sd_alg")) throw new MandateError("disclosure_invalid", "_sd_alg");
  eigen(objekt, "_sd_alg", p._sd_alg ?? "sha-256");
  return resolve(objekt, glied.disclosures.filter((d) => d !== nutzlast[0]));
}

export function setzeWennFehlt(o: Obj, k: string, v: Json): void {
  if (!Object.hasOwn(o, k)) eigen(o, k, v);
}
