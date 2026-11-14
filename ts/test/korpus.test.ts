// SPDX-License-Identifier: Apache-2.0
// Der TypeScript-Prüfer muss dasselbe Korpus bestehen wie der Python-Prüfer.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pruefe, REASONS } from "../src/verify.ts";

const KORPUS = join(import.meta.dirname, "..", "..", "corpus", "agent-mandate-verify", "faelle");
const faelle = readdirSync(KORPUS)
  .filter((n) => n.endsWith(".json"))
  .sort()
  .map((n) => JSON.parse(readFileSync(join(KORPUS, n), "utf-8")));

test("mindestens 60 Fälle", () => {
  assert.ok(faelle.length >= 60, String(faelle.length));
});

for (const fall of faelle) {
  test(`${fall.id} ${fall.titel}`, () => {
    const ist = pruefe(fall.eingabe);
    assert.equal(ist.decision, fall.erwartet.decision.exakt);
    assert.deepEqual([...ist.reasons].sort(), fall.erwartet.reasons.menge);
    assert.deepEqual([...ist.notes].sort(), fall.erwartet.notes.menge);
  });
}

test("nimmt auch die Anfrage des Runners {eingabe}", () => {
  assert.deepEqual(pruefe({ eingabe: faelle[0].eingabe }), pruefe(faelle[0].eingabe));
});

test("gleiche Gründe und Entscheidungen wie die Spezifikation (über Python-Liste im Korpus)", () => {
  const imKorpus = new Set(faelle.flatMap((f) => f.erwartet.reasons.menge));
  for (const g of imKorpus) assert.ok(g in REASONS, g);
  assert.equal(Object.keys(REASONS).length, imKorpus.size);
});
