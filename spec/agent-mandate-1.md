<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Agent Mandate – Profil v1 (Entwurf, Stand 12.11.2026)

Status: Arbeitsentwurf. Lizenz CC-BY-4.0 (`spec/LICENSE`). Referenzimplementierung: irot Deputize.
Englische Fassung: `agent-mandate-1.en.md` (Übersetzung; bei Abweichung gilt der deutsche Text).

Die Schlüsselwörter MUSS, DARF NICHT, SOLL, KANN sind wie RFC 2119 zu lesen.

## 1. Zweck

Ein **Agent Mandate** (AM) beantwortet einer Gegenpartei: *Was hat dieser Mandant diesem Agenten
erlaubt, mit welchen Grenzen, bis wann – und gilt es jetzt noch?* Es ist eine Vollmacht im Sinne von
§§ 164 ff. BGB in maschinenlesbarer Form, keine Zahlung, keine Signatur eines Dokuments und kein
Nachweis, dass eine Handlung stattgefunden hat.

Nicht Teil des Profils: Zahlungs- oder Transaktionsabwicklung, Signaturdienste, Register von
Rechtsnormen, Protokolle von Handlungen. Das Handlungsvokabular (`action`) wird referenziert, nicht
definiert (eigenes Vokabular, nicht Teil dieses Profils).

## 2. Format

- SD-JWT VC (RFC 9901, `draft-ietf-oauth-sd-jwt-vc`), Kopf `typ: dc+sd-jwt`, `alg: ES256` (P-256).
  Andere Algorithmen MÜSSEN abgelehnt werden.
- `vct` = `urn:agent-mandate:1` (vorläufig; endgültiger Name braucht eine Domain).
- Offenlegbar (`_sd`) DÜRFEN nur Claims der obersten Ebene sein, nie `iss`, `iat`, `nbf`, `exp`, `vct`,
  `cnf`, `status`, `parent`, `kind`. Empfohlen offenlegbar: `principal`, `liability`.
  Gegenüber der prüfenden Gegenpartei MUSS `principal` offengelegt werden (sonst `schema_invalid`);
  die Offenlegbarkeit erlaubt, das Mandat Dritten ohne Mandantendaten zu zeigen (z. B. der eigenen
  PDP des Betreibers).
- **Mandatskennung** `mandate_id` = `am:sha256:` + base64url(SHA-256(Aussteller-JWT in ASCII)), ohne
  Disclosures und ohne KB-JWT. Sie ist unfälschbar an den Inhalt gebunden.
- **Grenzen für Prüfer:** JSON in Kopf, Nutzlast, Disclosures und KB-JWT DARF höchstens 32 Ebenen
  tief verschachtelt sein (Wurzel = 1); tiefer MUSS als `malformed` abgelehnt werden (Disclosure:
  `disclosure_invalid`), bevor eine Signatur oder ein Schema geprüft wird. Ein Prüfer DARF Vorlagen
  über 256 KiB und Ketten mit mehr als 8 Elternmandaten ablehnen. Untermandate signiert ein Agent,
  nicht die Mandatsstelle: Prüfer MÜSSEN ihren Inhalt wie fremde Eingabe behandeln.

## 3. Claims

Maßgeblich ist das JSON Schema `src/deputize/schema/agent-mandate-1.schema.json` (2020-12); es gilt für
die Claims **nach** Auflösung der Disclosures.

| Claim | Pflicht | Inhalt |
|---|---|---|
| `iss` | ja | Aussteller. Wurzel: URI einer vertrauenswürdigen Stelle. Untermandat: `urn:jkt:<jkt>`, `<jkt>` = RFC-7638-Thumbprint des Elternschlüssels. |
| `iat`, `exp`, `nbf` | `iat`, `exp` | Sekunden seit 1970 (UTC). `exp` > `iat`. Jedes Mandat läuft ab. |
| `kind` | ja | `mandate` (Agent handelt) oder `meta` (Vertreter darf Mandate für den Mandanten ausstellen; § 6). |
| `principal` | ja | `{kind: person\|organisation, id_ref, lvl}`. `id_ref` ist eine Referenz (`pid:`, `lei:`, `ebw:`, `eid:`, `key:`), nie Klardaten. `lvl` = Vertrauensniveau der Identifizierung. |
| `agent` | bei `mandate` | `{operator, ans?, model_decl?}`: wer den Agenten betreibt. |
| `holder` | bei `meta` | `{role: parent\|guardian\|heir\|executor}`. |
| `mode` | bei `meta` | `minor`, `guardianship`, `succession`. |
| `cnf.jwk` | ja | Öffentlicher P-256-Schlüssel des Inhabers (Agent bzw. Vertreter); ohne `d`. |
| `scope[]` | ja | Einträge `{action, counterparty, limit?, channel?, valid_until?, description?}`. |
| `constraints` | nein | `{max_actions?, requires_fresh_pulse_s?, escalate_to_human?[]}`. |
| `parent` | bei Untermandat | `mandate_id` des Elternmandats. |
| `depth_max` | ja | Wie viele Weitergaben unterhalb noch erlaubt sind (0 = keine). |
| `liability` | nein | `{text, jurisdiction}`: Haftungsklausel in Kurzform, kein Vertrag. |
| `status` | Wurzel: ja | `{status_list: {idx, uri}, point?}` (§ 7). |

**`scope[].action`**: Kennung aus einem Handlungsvokabular, Muster `verb.object[.qualifier]` (Verb, Objekt, genauer), klein,
mit Bindestrich; `x-` für Handlungen außerhalb des Vokabulars; ein abschließendes `.*` deckt alle
Unterhandlungen. Ein reines `*` ist verboten: ein Mandat MUSS die Handlungen nennen.

**`counterparty`**: genau eines von `{any: true}`, `{ids: [...]}`, `{classes: [...]}`. Klassen
bestätigt die prüfende Gegenpartei über sich selbst (z. B. `de-gemeinde`, `lieferantenliste:<x>`).

**`limit`**: `{amount, currency, per}`; `amount` als Dezimalzeichenkette (höchstens 2 Nachkommastellen),
`per` ∈ `action`, `day`, `month`, `total`. Ein Betrag ist eine **Bedingung** des Mandats; das Profil
bewegt, autorisiert oder leitet kein Geld.

**`escalate_to_human`**: `{when: amount_over, amount, currency}`, `{when: action, action}`,
`{when: counterparty_new}`. Trifft eine Bedingung zu, ist das Ergebnis `escalate` (§ 8).

## 4. Inhaberbindung

Die Vorlage MUSS ein KB-JWT tragen (`typ: kb+jwt`, signiert mit `cnf.jwk` des untersten Mandats),
mit `aud` (Kennung der Gegenpartei), `nonce` (von ihr vergeben), `iat` und
`sd_hash` = base64url(SHA-256(`<JWT>~<Disclosures>~`)). Standard-Höchstalter: 300 s.

## 5. Ketten (Untermandate)

Eine Kette wird als `presentation` (unterstes Mandat mit KB-JWT) plus `chain[]` (Elternmandate
ohne KB-JWT, direktes Elternteil zuerst, Wurzel zuletzt) vorgelegt. Regeln:

1. Die Wurzel hat kein `parent`; ihr `iss` steht in der Vertrauensliste der Gegenpartei, ihre
   Signatur passt zu einem dort genannten Schlüssel.
2. Für jedes Glied: `parent` = `mandate_id` des nächsten Elternteils; Signatur mit dessen `cnf.jwk`;
   `iss` = `urn:jkt:<jkt>` dieses Schlüssels.
3. Ein Untermandat **verengt nur**: jeder Scope-Eintrag ist von einem Eintrag des Elternteils gedeckt
   (Handlung gleich oder unter dessen `.*`; Gegenparteien Teilmenge; Grenze gleiche Währung, gleiche
   Periode, Betrag ≤; Kanäle Teilmenge; `valid_until` ≤); `exp` ≤ Eltern-`exp`; `depth_max` ≤
   Eltern-`depth_max` − 1; `max_actions` und `requires_fresh_pulse_s` ≤; alle Eskalationen des
   Elternteils bleiben (Betragsschwelle darf sinken); `principal` unverändert.
4. Die Kettenlänge unter der Wurzel ist ≤ `depth_max` der Wurzel.
5. Untermandate ohne eigenen `status` sterben mit ihrer Wurzel; ihre Laufzeit SOLL ≤ 31 Tage sein
   (Prüfer-Vorgabe).

## 6. Meta-Mandate (Vormundschaft, Minderjährige, Nachlass)

`kind: meta` gibt dem Inhaber (`holder`) das Recht, für `principal` Untermandate auszustellen, nicht
selbst zu handeln (`meta_cannot_act`). Ein Meta-Mandat ist immer Wurzel. `mode`:

- `minor`: `exp` ist spätestens der 18. Geburtstag; danach erlischt alles darunter von selbst.
- `guardianship`: ausgestellt auf Nachweis (`evidence_ref`); die eigenen Mandate des Mandanten werden
  im Statusdienst auf `suspended` gesetzt.
- `succession`: auf Nachweis des Todes; die Mandate des Verstorbenen werden `extinguished`.

## 7. Status und Widerruf

- **Statusliste**: Token Status List (`draft-ietf-oauth-status-list`), `bits: 2`, JWT
  `typ: statuslist+jwt`, signiert von der Stelle, die das Wurzelmandat ausgestellt hat (Schlüssel dieses
  `iss` in der Vertrauensliste; eine andere vertrauenswürdige Stelle genügt nicht), `sub` = `uri`.
  Werte: `0` gültig, `1` widerrufen, `2` ausgesetzt, `3` erloschen (anwendungsspezifisch: Tod oder
  Auflösung). Zwischenspeichern höchstens bis `exp` bzw. `ttl`.
- **Punktabfrage**: `GET <point>/<mandate_id>` → JWT `typ: mandate-status+jwt`
  `{mandate_id, status, iat, exp, pulse: {last_confirmed, capacity}}`; `capacity` ∈ `full`,
  `guardianship`, `succession`. Ohne Anmeldung, ohne Protokoll der Fragenden.
- **Puls**: letzte Bestätigung des Mandanten. Verlangt ein Glied `requires_fresh_pulse_s`, MUSS die
  Prüfung die Punktabfrage nutzen; ist der Puls älter, lautet das Ergebnis `escalate`.
- Widerruf, Aussetzen und Fortsetzen durch den Mandanten mit einer signierten Steuernachricht
  (`typ: mandate-control+jwt`); Sammelaussetzen und Erlöschen durch die Stelle auf Nachweis.

## 8. Prüfung und Ergebnis

Eingang: Vorlage, Kette, `aud`, `nonce`, angefragte Handlung
`{name, amount?, currency?, counterparty: {id?, classes?}, channel?}` und Kontext der Gegenpartei
`{actions_used?, spent_in_period?, counterparty_known?}`.

Ergebnis `decision`: `deny` vor `indeterminate` vor `escalate` vor `allow`. Dazu `reasons[]`
(Gründe der Entscheidung) und `notes[]` (Hinweise, ändern die Entscheidung nicht).

Gründe (stabil, für Korpus und Gegenparteien):

| Code | Entscheidung | Bedeutung |
|---|---|---|
| `malformed` | deny | Vorlage nicht lesbar. |
| `alg_unsupported` | deny | Anderer Algorithmus als ES256. |
| `typ_invalid` | deny | Falscher `typ` im Kopf. |
| `disclosure_invalid`, `disclosure_unreferenced`, `disclosure_duplicate` | deny | Disclosure fehlerhaft, nicht im `_sd`, doppelt. |
| `schema_invalid` | deny | Claims verletzen das Schema oder § 3. |
| `issuer_untrusted` | deny | Wurzel-`iss` nicht in der Vertrauensliste. |
| `signature_invalid` | deny | Signatur passt nicht. |
| `holder_binding_missing`, `holder_binding_invalid` | deny | KB-JWT fehlt bzw. Signatur passt nicht zu `cnf`. |
| `kb_aud_mismatch`, `kb_nonce_mismatch`, `kb_stale`, `sd_hash_mismatch` | deny | KB-JWT für andere Gegenpartei, alte Nonce, zu alt, andere Disclosures. |
| `not_yet_valid`, `expired` | deny | Außerhalb `nbf`/`iat` … `exp`. |
| `lifetime_exceeds_policy` | deny | Laufzeit länger als die Vorgabe der Gegenpartei. |
| `chain_parent_missing`, `chain_parent_mismatch`, `chain_issuer_mismatch` | deny | Kette unvollständig, `parent` passt nicht, `iss` des Glieds passt nicht. |
| `chain_broadens` | deny | Ein Glied erweitert statt zu verengen. |
| `chain_too_deep` | deny | Mehr Glieder als `depth_max` erlaubt. |
| `chain_principal_mismatch` | deny | Mandant wechselt in der Kette. |
| `chain_child_lifetime_exceeds_policy` | deny | Untermandat ohne Status läuft zu lange. |
| `meta_cannot_act` | deny | Meta-Mandat als unterstes Glied. |
| `status_missing` | deny | Wurzel ohne `status`. |
| `status_revoked`, `status_suspended`, `status_extinguished` | deny | Statuswert 1, 2, 3. |
| `status_unavailable`, `status_stale` | indeterminate | Status nicht abrufbar bzw. abgelaufen. |
| `action_not_in_scope` | deny | Handlung nicht im Scope. |
| `counterparty_not_allowed`, `channel_not_allowed`, `scope_expired` | deny | Eintrag passt, aber Gegenpartei, Kanal oder Frist nicht. |
| `currency_mismatch`, `limit_exceeded` | deny | Andere Währung, Betrag über der Grenze. |
| `max_actions_exceeded` | deny | Zahl der Handlungen erreicht. |
| `pulse_stale` | escalate | Bestätigung des Mandanten zu alt. |
| `escalation_required` | escalate | Eine Bedingung aus `escalate_to_human` trifft zu. |

Hinweise: `limit_period_unchecked`, `limit_amount_missing`, `max_actions_unchecked`, `counterparty_known_unspecified`.
`limit_amount_missing`: das Mandat hat eine Grenze, die Anfrage nennt keinen Betrag.

## 9. Abbildung auf OpenID AuthZEN

Der Prüfer gibt zusätzlich eine Auswertungsanfrage im Aufbau der AuthZEN Authorization API 1.0
zurück, damit eine vorhandene PDP entscheiden kann: `subject` = `{type: agent, id: <jkt>}`,
`action` = `{name}`, `resource` = `{type: counterparty, id}`, `context.mandate` = Ergebnis dieser
Prüfung. Das Profil ersetzt keine PDP.

## 10. Datenschutz

Die Stelle speichert je Mandat nur Kennung, Statusplatz, `id_ref`, Art und Ablauf; keine Handlungen,
keine IP-Adressen, keine Fragenden. Gegenparteien prüfen offline mit der Statusliste oder per
Punktabfrage ohne Anmeldung.

## 11. Ketten als Delegate SD-JWT; Verhältnis zu anderen Arbeiten

**Delegate SD-JWT** (`draft-ietf-oauth-delegate-sd-jwt-00`, OAuth WG, 26.10.2026) kodiert eine
Kette in einer einzigen kompakten Zeichenkette: `<SD-JWT>~~<KB-SD-JWT 1>~~…~<KB-JWT>`. Ein Prüfer
dieses Profils SOLL Ketten auch in dieser Form annehmen. Dann gilt:

1. Die Wurzel ist das SD-JWT VC aus § 2. Jedes weitere Glied ist eine KB-SD-JWT mit
   `typ: kb-sd-jwt+kb` (sonst `typ_invalid`), signiert mit `cnf.jwk` des vorigen Glieds (sonst
   `signature_invalid`), mit `iat`, `aud`, `nonce` und genau einer offengelegten Delegate Payload
   (sonst `disclosure_invalid`). Die Delegate Payload trägt die Claims des Untermandats aus § 3.
2. Bindung: `sd_hash` über das vorige Glied allein (`<JWT>~<Disclosures>~`) oder, wenn er fehlt,
   `issuer_jwt_hash` über dessen JWT. Passt sie nicht: `chain_parent_mismatch`.
3. `iss` und `parent` KÖNNEN in der Delegate Payload fehlen; sie gelten dann als
   `urn:jkt:<jkt>` des vorigen Schlüssels bzw. dessen `mandate_id`. Stehen sie da, MÜSSEN sie
   passen (`chain_issuer_mismatch`, `chain_parent_mismatch`).
4. `mandate_id` eines Glieds = `am:sha256:` + base64url(SHA-256(JWT der KB-SD-JWT)), wie in § 2.
5. Das KB-JWT des letzten Inhabers folgt § 4; sein `sd_hash` läuft über das letzte Glied allein.
6. Die Regeln aus § 5 bis § 7 gelten unverändert. Eine dSD-JWT zusammen mit `chain[]` ist
   `malformed`.

Der Entwurf lässt Delegationsgrenzen (dort § 8.2) und Widerruf (dort § 8.3) offen; beides regelt
dieses Profil. Die Lesart in Nr. 2 und 5 ist vorläufig, bis der Entwurf sie festlegt.

**AP2** (v0.2.0, «Agent Authorization Framework», informativ) erlaubt eigene Mandatstypen mit
kollisionsfreiem `vct`. Ein Agent Mandate ist ein solcher Typ. Quittungen, die der Prüfer
signiert (AP2 *Mandate Receipt*), sind nicht Teil dieses Profils.
