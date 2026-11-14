<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Agent Mandate – Profile v1 (draft, 12.11.2026)

Status: working draft. Licence CC-BY-4.0 (`spec/LICENSE`). Reference implementation: irot Deputize.
English translation of `agent-mandate-1.md`; where the two differ, the German text prevails.
`tests/test_spec.py` checks that both versions name the same codes, fields and section numbers.

The key words MUST, MUST NOT, SHOULD, MAY are to be read as in RFC 2119.

## 1. Purpose

An **Agent Mandate** (AM) answers one question for a counterparty: *what has this principal allowed
this agent to do, within which limits, until when – and does it still hold right now?* It is a power
of representation (in German law: §§ 164 ff. BGB) in machine-readable form. It is not a payment, not
the signature of a document and not evidence that an action took place.

Out of scope: payment or transaction processing, signature services, registers of legal norms, logs
of actions. The action vocabulary (`action`) is referenced, not defined (a separate vocabulary, not part of this profile).

## 2. Format

- SD-JWT VC (RFC 9901, `draft-ietf-oauth-sd-jwt-vc`), header `typ: dc+sd-jwt`, `alg: ES256` (P-256).
  Other algorithms MUST be rejected.
- `vct` = `urn:agent-mandate:1` (provisional; a final name needs a domain).
- Only top-level claims MAY be selectively disclosable (`_sd`), never `iss`, `iat`, `nbf`, `exp`,
  `vct`, `cnf`, `status`, `parent`, `kind`. Recommended as disclosable: `principal`, `liability`.
  `principal` MUST be disclosed to the verifying counterparty (otherwise `schema_invalid`);
  disclosability lets the mandate be shown to third parties without principal data (e.g. the
  operator's own PDP).
- **Mandate identifier** `mandate_id` = `am:sha256:` + base64url(SHA-256(issuer JWT in ASCII)),
  without disclosures and without the KB-JWT. It is bound to the content and cannot be forged.
- **Limits for verifiers:** JSON in header, payload, disclosures and KB-JWT MAY be nested at most
  32 levels deep (root = 1); deeper input MUST be rejected as `malformed` (disclosure:
  `disclosure_invalid`) before any signature or schema is checked. A verifier MAY reject
  presentations over 256 KiB and chains with more than 8 parent mandates. Sub-mandates are signed by
  an agent, not by the mandate authority: verifiers MUST treat their content as untrusted input.

## 3. Claims

The JSON Schema `src/deputize/schema/agent-mandate-1.schema.json` (2020-12) is authoritative; it
applies to the claims **after** the disclosures are resolved.

| Claim | Required | Content |
|---|---|---|
| `iss` | yes | Issuer. Root: URI of a trusted authority. Sub-mandate: `urn:jkt:<jkt>`, `<jkt>` = RFC 7638 thumbprint of the parent key. |
| `iat`, `exp`, `nbf` | `iat`, `exp` | Seconds since 1970 (UTC). `exp` > `iat`. Every mandate expires. |
| `kind` | yes | `mandate` (the agent acts) or `meta` (the representative may issue mandates for the principal; § 6). |
| `principal` | yes | `{kind: person\|organisation, id_ref, lvl}`. `id_ref` is a reference (`pid:`, `lei:`, `ebw:`, `eid:`, `key:`), never clear data. `lvl` = assurance level of the identification. |
| `agent` | with `mandate` | `{operator, ans?, model_decl?}`: who operates the agent. |
| `holder` | with `meta` | `{role: parent\|guardian\|heir\|executor}`. |
| `mode` | with `meta` | `minor`, `guardianship`, `succession`. |
| `cnf.jwk` | yes | Public P-256 key of the holder (agent or representative); without `d`. |
| `scope[]` | yes | Entries `{action, counterparty, limit?, channel?, valid_until?, description?}`. |
| `constraints` | no | `{max_actions?, requires_fresh_pulse_s?, escalate_to_human?[]}`. |
| `parent` | with sub-mandate | `mandate_id` of the parent mandate. |
| `depth_max` | yes | How many further delegations below are still allowed (0 = none). |
| `liability` | no | `{text, jurisdiction}`: liability clause in short form, not a contract. |
| `status` | root: yes | `{status_list: {idx, uri}, point?}` (§ 7). |

**`scope[].action`**: identifier from an action vocabulary, pattern `verb.object[.qualifier]`, lower
case, with hyphens; `x-` for actions outside the vocabulary; a trailing `.*` covers all
sub-actions. A bare `*` is forbidden: a mandate MUST name its actions.

**`counterparty`**: exactly one of `{any: true}`, `{ids: [...]}`, `{classes: [...]}`. Classes are
asserted by the verifying counterparty about itself (e.g. `de-gemeinde`, `lieferantenliste:<x>`).

**`limit`**: `{amount, currency, per}`; `amount` as a decimal string (at most 2 decimal places),
`per` ∈ `action`, `day`, `month`, `total`. An amount is a **condition** of the mandate; the profile
does not move, authorise or route money.

**`escalate_to_human`**: `{when: amount_over, amount, currency}`, `{when: action, action}`,
`{when: counterparty_new}`. If a condition applies, the result is `escalate` (§ 8).

## 4. Holder binding

The presentation MUST carry a KB-JWT (`typ: kb+jwt`, signed with the `cnf.jwk` of the lowest
mandate), with `aud` (identifier of the counterparty), `nonce` (issued by it), `iat` and
`sd_hash` = base64url(SHA-256(`<JWT>~<Disclosures>~`)). Default maximum age: 300 s.

## 5. Chains (sub-mandates)

A chain is presented as `presentation` (lowest mandate with KB-JWT) plus `chain[]` (parent mandates
without KB-JWT, direct parent first, root last). Rules:

1. The root has no `parent`; its `iss` is on the counterparty's trust list and its signature
   matches a key listed there.
2. For each link: `parent` = `mandate_id` of the next parent; signature with that parent's
   `cnf.jwk`; `iss` = `urn:jkt:<jkt>` of that key.
3. A sub-mandate **only narrows**: every scope entry is covered by an entry of the parent (same
   action or under its `.*`; counterparties a subset; limit with the same currency, same period,
   amount ≤; channels a subset; `valid_until` ≤); `exp` ≤ parent `exp`; `depth_max` ≤ parent
   `depth_max` − 1; `max_actions` and `requires_fresh_pulse_s` ≤; all escalations of the parent
   remain (the amount threshold may go down); `principal` unchanged.
4. The chain length below the root is ≤ the root's `depth_max`.
5. Sub-mandates without their own `status` die with their root; their lifetime SHOULD be ≤ 31 days
   (verifier default).

## 6. Meta-mandates (guardianship, minors, succession)

`kind: meta` gives the `holder` the right to issue sub-mandates for the `principal`, not to act
itself (`meta_cannot_act`). A meta-mandate is always a root. `mode`:

- `minor`: `exp` is at the latest the 18th birthday; after that everything below expires by itself.
- `guardianship`: issued on evidence (`evidence_ref`); the principal's own mandates are set to
  `suspended` in the status service.
- `succession`: on evidence of death; the deceased's mandates become `extinguished`.

## 7. Status and revocation

- **Status list**: Token Status List (`draft-ietf-oauth-status-list`), `bits: 2`, JWT
  `typ: statuslist+jwt`, signed by the authority that issued the root mandate (a key of that `iss`
  on the trust list; another trusted authority is not enough), `sub` = `uri`.
  Values: `0` valid, `1` revoked, `2` suspended, `3` extinguished (application-specific: death or
  dissolution). Cache at most until `exp` or `ttl`.
- **Point query**: `GET <point>/<mandate_id>` → JWT `typ: mandate-status+jwt`
  `{mandate_id, status, iat, exp, pulse: {last_confirmed, capacity}}`; `capacity` ∈ `full`,
  `guardianship`, `succession`. No login, no log of who asks.
- **Pulse**: the principal's last confirmation. If a link requires `requires_fresh_pulse_s`, the
  verification MUST use the point query; if the pulse is older, the result is `escalate`.
- Revocation, suspension and resumption by the principal with a signed control message
  (`typ: mandate-control+jwt`); bulk suspension and extinction by the authority on evidence.

## 8. Verification and result

Input: presentation, chain, `aud`, `nonce`, requested action
`{name, amount?, currency?, counterparty: {id?, classes?}, channel?}` and the counterparty's context
`{actions_used?, spent_in_period?, counterparty_known?}`.

Result `decision`: `deny` before `indeterminate` before `escalate` before `allow`. In addition
`reasons[]` (grounds of the decision) and `notes[]` (hints; they do not change the decision).

Reasons (stable, for corpus and counterparties):

| Code | Decision | Meaning |
|---|---|---|
| `malformed` | deny | Presentation cannot be read. |
| `alg_unsupported` | deny | Algorithm other than ES256. |
| `typ_invalid` | deny | Wrong `typ` in the header. |
| `disclosure_invalid`, `disclosure_unreferenced`, `disclosure_duplicate` | deny | Disclosure broken, not in `_sd`, duplicated. |
| `schema_invalid` | deny | Claims violate the schema or § 3. |
| `issuer_untrusted` | deny | Root `iss` not on the trust list. |
| `signature_invalid` | deny | Signature does not match. |
| `holder_binding_missing`, `holder_binding_invalid` | deny | KB-JWT missing, or its signature does not match `cnf`. |
| `kb_aud_mismatch`, `kb_nonce_mismatch`, `kb_stale`, `sd_hash_mismatch` | deny | KB-JWT for another counterparty, old nonce, too old, other disclosures. |
| `not_yet_valid`, `expired` | deny | Outside `nbf`/`iat` … `exp`. |
| `lifetime_exceeds_policy` | deny | Lifetime longer than the counterparty's policy. |
| `chain_parent_missing`, `chain_parent_mismatch`, `chain_issuer_mismatch` | deny | Chain incomplete, `parent` does not match, `iss` of the link does not match. |
| `chain_broadens` | deny | A link broadens instead of narrowing. |
| `chain_too_deep` | deny | More links than `depth_max` allows. |
| `chain_principal_mismatch` | deny | Principal changes within the chain. |
| `chain_child_lifetime_exceeds_policy` | deny | Sub-mandate without status runs too long. |
| `meta_cannot_act` | deny | Meta-mandate as the lowest link. |
| `status_missing` | deny | Root without `status`. |
| `status_revoked`, `status_suspended`, `status_extinguished` | deny | Status value 1, 2, 3. |
| `status_unavailable`, `status_stale` | indeterminate | Status cannot be fetched, or has expired. |
| `action_not_in_scope` | deny | Action not in scope. |
| `counterparty_not_allowed`, `channel_not_allowed`, `scope_expired` | deny | An entry matches, but not the counterparty, channel or deadline. |
| `currency_mismatch`, `limit_exceeded` | deny | Other currency, amount above the limit. |
| `max_actions_exceeded` | deny | Number of actions reached. |
| `pulse_stale` | escalate | The principal's confirmation is too old. |
| `escalation_required` | escalate | A condition from `escalate_to_human` applies. |

Notes: `limit_period_unchecked`, `limit_amount_missing`, `max_actions_unchecked`, `counterparty_known_unspecified`.
`limit_amount_missing`: the mandate has a limit, the request names no amount.

## 9. Mapping to OpenID AuthZEN

The verifier also returns an evaluation request shaped like the AuthZEN Authorization API 1.0, so
that an existing PDP can decide: `subject` = `{type: agent, id: <jkt>}`, `action` = `{name}`,
`resource` = `{type: counterparty, id}`, `context.mandate` = the result of this verification. The
profile does not replace a PDP.

## 10. Data protection

Per mandate the authority stores only identifier, status slot, `id_ref`, kind and expiry; no
actions, no IP addresses, no record of who asks. Counterparties verify offline with the status list
or by point query without login.

## 11. Chains as Delegate SD-JWT; relation to other work

**Delegate SD-JWT** (`draft-ietf-oauth-delegate-sd-jwt-00`, OAuth WG, 26.10.2026) encodes a chain
in a single compact string: `<SD-JWT>~~<KB-SD-JWT 1>~~…~<KB-JWT>`. A verifier of this profile
SHOULD also accept chains in that form. Then:

1. The root is the SD-JWT VC of § 2. Every further link is a KB-SD-JWT with
   `typ: kb-sd-jwt+kb` (otherwise `typ_invalid`), signed with the `cnf.jwk` of the previous link
   (otherwise `signature_invalid`), with `iat`, `aud`, `nonce` and exactly one disclosed Delegate
   Payload (otherwise `disclosure_invalid`). The Delegate Payload carries the sub-mandate's claims
   from § 3.
2. Binding: `sd_hash` over the previous link alone (`<JWT>~<Disclosures>~`) or, if absent,
   `issuer_jwt_hash` over its JWT. If it does not match: `chain_parent_mismatch`.
3. `iss` and `parent` MAY be absent from the Delegate Payload; they are then taken as
   `urn:jkt:<jkt>` of the previous key and its `mandate_id`. If present, they MUST match
   (`chain_issuer_mismatch`, `chain_parent_mismatch`).
4. `mandate_id` of a link = `am:sha256:` + base64url(SHA-256(JWT of the KB-SD-JWT)), as in § 2.
5. The last holder's KB-JWT follows § 4; its `sd_hash` covers the last link alone.
6. The rules of § 5 to § 7 apply unchanged. A dSD-JWT together with `chain[]` is `malformed`.

The draft leaves delegation limits (its § 8.2) and revocation (its § 8.3) open; this profile
settles both. The reading in items 2 and 5 is provisional until the draft settles it.

**AP2** (v0.2.0, "Agent Authorization Framework", informative) allows further mandate types with
a collision-resistant `vct`. An Agent Mandate is such a type. Receipts signed by the verifier (AP2
*Mandate Receipt*) are not part of this profile.
