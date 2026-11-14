// SPDX-License-Identifier: Apache-2.0
// Schema-Port gegen die Beispiele der Spezifikation: gültige bestehen, jede Regel greift am selben Pfad.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { validateClaims } from "../src/schema.ts";
import { importJwk, issuerPayload, parseJws, parseSdJwt, resolve, signedByAny } from "../src/core.ts";

const BEISPIELE = join(import.meta.dirname, "..", "..", "spec", "examples");
const lesen = (p: string) => JSON.parse(readFileSync(join(BEISPIELE, p), "utf-8"));
const namen = readdirSync(join(BEISPIELE, "gueltig")).sort();
const gueltig = namen.map((n) => ({ ...lesen(`gueltig/${n}`), nummer: n.slice(0, 2) }));
const keys = lesen("testschluessel.json").keys;

for (const b of gueltig) {
  test(`gültig: ${b.beschreibung}`, () => {
    assert.deepEqual(validateClaims(b.claims), []);
    const sd = parseSdJwt(b.sd_jwt);
    assert.deepEqual(resolve(issuerPayload(sd), sd.disclosures), b.claims);
    const aussteller = b.claims.iss.startsWith("urn:jkt:") ? keys["agent-einkauf"] : keys.mandatsstelle;
    assert.ok(signedByAny(parseJws(sd.issuerJwt), [importJwk(aussteller)]));
  });
}

function aendern(claims: any, schritte: any[]): any {
  const neu = structuredClone(claims);
  for (const [op, pfad, wert] of schritte) {
    const teile = pfad.replace(/^\//, "").split("/").map((t: string) => (/^\d+$/.test(t) ? Number(t) : t));
    const letzt = teile.pop();
    let ziel = neu;
    for (const t of teile) ziel = ziel[t];
    if (op === "del") delete ziel[letzt];
    else ziel[letzt] = wert;
  }
  return neu;
}

for (const regel of lesen("ungueltig.json")) {
  test(`Regel ${regel.regel}`, () => {
    const basis = gueltig.find((b) => b.nummer === regel.basis).claims;
    const fehler = validateClaims(aendern(basis, regel.aenderung));
    const gefunden = fehler.map((f) => `${f.code} ${f.pfad}`);
    assert.ok(gefunden.includes(`${regel.erwartet.code} ${regel.erwartet.pfad}`), gefunden.join(", "));
  });
}
