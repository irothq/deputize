// SPDX-License-Identifier: Apache-2.0
// Referenz-Prüfer – Port von src/deputize/verify.py (gleiche Gründe, gleiche Reihenfolge).

import {
  DictResolver,
  MandateError,
  STATUS_NAMEN,
  StatusUnavailable,
  importJwk,
  isObj,
  issuerPayload,
  mandateId,
  parseJws,
  parseSdJwt,
  readListToken,
  readPointToken,
  resolve,
  signedByAny,
  thumbprint,
  verifyKb,
  withoutKb,
} from "./core.ts";
import type { Json, Obj, SdJwt, StatusResolver } from "./core.ts";
import type { KeyObject } from "node:crypto";
import { gliedClaims, istDelegiert, setzeWennFehlt, zerlegen } from "./delegate.ts";
import { validateClaims } from "./schema.ts";
import { actionFromJson, checkAction, checkRequest, contextFromJson, escalations, narrowingProblems } from "./scope.ts";
import type { Action, Context } from "./scope.ts";

export type Decision = "allow" | "escalate" | "indeterminate" | "deny";
const DENY_GRUENDE = [
  "malformed", "alg_unsupported", "typ_invalid", "disclosure_invalid", "disclosure_unreferenced",
  "disclosure_duplicate", "schema_invalid", "issuer_untrusted", "signature_invalid",
  "holder_binding_missing", "holder_binding_invalid", "kb_aud_mismatch", "kb_nonce_mismatch",
  "kb_stale", "sd_hash_mismatch", "not_yet_valid", "expired", "lifetime_exceeds_policy",
  "chain_parent_missing", "chain_parent_mismatch", "chain_issuer_mismatch", "chain_broadens",
  "chain_too_deep", "chain_principal_mismatch", "chain_child_lifetime_exceeds_policy",
  "meta_cannot_act", "status_missing", "status_revoked", "status_suspended",
  "status_extinguished", "action_not_in_scope", "counterparty_not_allowed",
  "channel_not_allowed", "scope_expired", "currency_mismatch", "limit_exceeded",
  "max_actions_exceeded",
];
export const REASONS: Record<string, Decision> = {
  ...Object.fromEntries(DENY_GRUENDE.map((g) => [g, "deny" as Decision])),
  status_unavailable: "indeterminate",
  status_stale: "indeterminate",
  pulse_stale: "escalate",
  escalation_required: "escalate",
};
const RANG: Record<Decision, number> = { deny: 3, indeterminate: 2, escalate: 1, allow: 0 };
const STATUS_GRUND: Record<number, string> = { 1: "status_revoked", 2: "status_suspended", 3: "status_extinguished" };

export type Policy = {
  trust: Record<string, KeyObject[]>;
  kb_max_age_s: number;
  skew_s: number;
  max_lifetime_s: number | null;
  max_unstatused_child_lifetime_s: number;
  point_max_age_s: number;
  require_root_status: boolean;
};

export function policy(trust: Record<string, Json[]>, ueber: Partial<Policy> = {}): Policy {
  const keys: Record<string, KeyObject[]> = {};
  for (const [iss, jwks] of Object.entries(trust)) keys[iss] = jwks.map(importJwk);
  return {
    trust: keys, kb_max_age_s: 300, skew_s: 60, max_lifetime_s: null,
    max_unstatused_child_lifetime_s: 31 * 86400, point_max_age_s: 120, require_root_status: true,
    ...ueber,
  };
}

export type Result = { decision: Decision; reasons: string[]; notes: string[]; mandate_id: string | null };

type Link = { sd: SdJwt; claims: Obj; id: string };

class Abbruch extends Error {
  code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

function laden(text: string): Link {
  let sd: SdJwt;
  let claims: Obj;
  try {
    sd = parseSdJwt(text);
    claims = resolve(issuerPayload(sd), sd.disclosures);
  } catch (e) {
    if (e instanceof MandateError) throw new Abbruch(e.code in REASONS ? e.code : "malformed");
    throw e;
  }
  if (validateClaims(claims).length) throw new Abbruch("schema_invalid");
  return { sd, claims, id: mandateId(sd.issuerJwt) };
}

// dSD-JWT+KB (spec § 11) → Glieder wie bei chain[], unterstes zuerst.
function ladenDelegiert(text: string): Link[] {
  let teile: SdJwt[];
  try {
    teile = zerlegen(text);
  } catch (e) {
    if (e instanceof MandateError) throw new Abbruch(e.code);
    throw e;
  }
  const links = [laden(withoutKb(teile[0]))];
  for (let i = 1; i < teile.length; i++) {
    let claims: Obj;
    try {
      claims = gliedClaims(teile[i], teile[i - 1]);
    } catch (e) {
      if (e instanceof MandateError) throw new Abbruch(e.code in REASONS ? e.code : "malformed");
      throw e;
    }
    const eltern = links[links.length - 1];
    setzeWennFehlt(claims, "iss", "urn:jkt:" + thumbprint((eltern.claims.cnf as Obj).jwk as Json));
    setzeWennFehlt(claims, "parent", eltern.id);
    if (validateClaims(claims).length) throw new Abbruch("schema_invalid");
    links.push({ sd: teile[i], claims, id: mandateId(teile[i].issuerJwt) });
  }
  return links.reverse();
}

function signatur(link: Link, keys: KeyObject[]): void {
  if (!signedByAny(parseJws(link.sd.issuerJwt), keys)) throw new Abbruch("signature_invalid");
}

function struktur(links: Link[], p: Policy): void {
  links.forEach((link, i) => {
    if (i === links.length - 1) {
      if (Object.hasOwn(link.claims, "parent")) throw new Abbruch("chain_parent_missing");
      const keys = p.trust[link.claims.iss as string] ?? [];
      if (!keys.length) throw new Abbruch("issuer_untrusted");
      signatur(link, keys);
      return;
    }
    const eltern = links[i + 1];
    if (link.claims.parent !== eltern.id) throw new Abbruch("chain_parent_mismatch");
    const jwk = (eltern.claims.cnf as Obj).jwk as Json;
    if (link.claims.iss !== "urn:jkt:" + thumbprint(jwk)) throw new Abbruch("chain_issuer_mismatch");
    signatur(link, [importJwk(jwk)]);
  });
}

function gleich(a: Json, b: Json): boolean {
  if (isObj(a) && isObj(b)) {
    const ka = Object.keys(a);
    return ka.length === Object.keys(b).length && ka.every((k) => Object.hasOwn(b, k) && gleich(a[k], b[k]));
  }
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => gleich(x, b[i]));
  return a === b;
}

class Sammler {
  reasons: string[] = [];
  notes: string[] = [];
  grund(code: string): void {
    if (!this.reasons.includes(code)) this.reasons.push(code);
  }
  hinweis(code: string): void {
    if (!this.notes.includes(code)) this.notes.push(code);
  }
}

function zeit(links: Link[], p: Policy, now: number, s: Sammler): void {
  for (const { claims: c } of links) {
    if (Math.max(c.iat as number, (c.nbf as number) ?? 0) > now + p.skew_s) s.grund("not_yet_valid");
    if ((c.exp as number) <= now) s.grund("expired");
    if (p.max_lifetime_s !== null && (c.exp as number) - (c.iat as number) > p.max_lifetime_s) {
      s.grund("lifetime_exceeds_policy");
    }
  }
}

function kette(links: Link[], p: Policy, s: Sammler): void {
  const wurzel = links[links.length - 1].claims;
  if (links.length - 1 > (wurzel.depth_max as number)) s.grund("chain_too_deep");
  for (let i = 0; i < links.length - 1; i++) {
    const kind = links[i].claims;
    const eltern = links[i + 1].claims;
    if (narrowingProblems(eltern, kind).length) s.grund("chain_broadens");
    if (!gleich(kind.principal, eltern.principal)) s.grund("chain_principal_mismatch");
    const laufzeit = (kind.exp as number) - (kind.iat as number);
    if (!Object.hasOwn(kind, "status") && laufzeit > p.max_unstatused_child_lifetime_s) {
      s.grund("chain_child_lifetime_exceeds_policy");
    }
  }
}

// Status zählt nur, wenn ihn die Stelle signiert, die die Wurzel ausgestellt hat (spec § 6).
function statusSchluessel(p: Policy, wurzel: Link): KeyObject[] {
  return p.trust[wurzel.claims.iss as string] ?? [];
}

function statusPruefen(links: Link[], p: Policy, resolver: StatusResolver, now: number, s: Sammler): void {
  const wurzel = links[links.length - 1];
  if (!Object.hasOwn(wurzel.claims, "status") && p.require_root_status) s.grund("status_missing");
  const keys = statusSchluessel(p, wurzel);
  for (const link of links) {
    const st = link.claims.status as Obj | undefined;
    if (!st) continue;
    const ref = st.status_list as Obj;
    let wert: number;
    try {
      const liste = readListToken(resolver.statusList(ref.uri as string), keys, ref.uri as string, now);
      wert = liste.get(ref.idx as number);
    } catch (e) {
      if (e instanceof MandateError && e.code === "status_stale") s.grund("status_stale");
      else if (e instanceof StatusUnavailable || e instanceof MandateError || e instanceof RangeError) {
        s.grund("status_unavailable");
      } else throw e;
      continue;
    }
    if (STATUS_GRUND[wert]) s.grund(STATUS_GRUND[wert]);
  }
  const fristen = links
    .map((l) => (l.claims.constraints as Obj | undefined)?.requires_fresh_pulse_s)
    .filter((v): v is number => typeof v === "number");
  if (!fristen.length) return;
  const punkt = (wurzel.claims.status as Obj | undefined)?.point as string | undefined;
  if (!punkt) {
    s.grund("status_unavailable");
    return;
  }
  let antwort: Obj;
  try {
    antwort = readPointToken(resolver.point(punkt, wurzel.id), keys, wurzel.id, now, p.point_max_age_s);
  } catch (e) {
    if (e instanceof MandateError && e.code === "status_stale") s.grund("status_stale");
    else if (e instanceof StatusUnavailable || e instanceof MandateError) s.grund("status_unavailable");
    else throw e;
    return;
  }
  const wert = STATUS_NAMEN.indexOf(antwort.status as (typeof STATUS_NAMEN)[number]);
  if (STATUS_GRUND[wert]) s.grund(STATUS_GRUND[wert]);
  const zuletzt = (antwort.pulse as Obj | undefined)?.last_confirmed;
  if (!Number.isInteger(zuletzt) || now - (zuletzt as number) > Math.min(...fristen)) s.grund("pulse_stale");
}

function entscheidung(reasons: string[]): Decision {
  let best: Decision = "allow";
  for (const g of reasons) if (RANG[REASONS[g]] > RANG[best]) best = REASONS[g];
  return best;
}

export function verify(o: {
  presentation: string;
  chain?: string[];
  aud: string;
  nonce: string;
  action: Action;
  context?: Context;
  policy: Policy;
  resolver: StatusResolver;
  now: number;
}): Result {
  const ctx: Context = o.context ?? { actions_used: null, spent_in_period: null, counterparty_known: null };
  const r: Result = { decision: "deny", reasons: [], notes: [], mandate_id: null };
  let links: Link[];
  try {
    checkAction(o.action);
    if (istDelegiert(o.presentation)) {
      if ((o.chain ?? []).length) throw new Abbruch("malformed");
      links = ladenDelegiert(o.presentation);
    } else {
      links = [laden(o.presentation), ...(o.chain ?? []).map(laden)];
    }
    r.mandate_id = links[0].id;
    if (links.slice(1).some((l) => l.sd.kbJwt)) throw new Abbruch("malformed");
    struktur(links, o.policy);
    const holder = importJwk(((links[0].claims.cnf as Obj).jwk) as Json);
    try {
      verifyKb(links[0].sd, holder, {
        aud: o.aud, nonce: o.nonce, now: o.now, maxAge: o.policy.kb_max_age_s, skew: o.policy.skew_s,
      });
    } catch (e) {
      if (e instanceof MandateError) throw new Abbruch(e.code);
      throw e;
    }
  } catch (e) {
    if (e instanceof Abbruch) r.reasons = [e.code];
    else if (e instanceof MandateError || e instanceof RangeError) r.reasons = ["malformed"];
    else throw e;
    return r;
  }

  const s = new Sammler();
  const blatt = links[0].claims;
  if (blatt.kind === "meta") s.grund("meta_cannot_act");
  zeit(links, o.policy, o.now, s);
  kette(links, o.policy, s);
  statusPruefen(links, o.policy, o.resolver, o.now, s);
  const [gruende, hinweise] = checkRequest(blatt.scope as Obj[], o.action, ctx, o.now);
  gruende.forEach((g) => s.grund(g));
  hinweise.forEach((h) => s.hinweis(h));
  const grenzen = links
    .map((l) => (l.claims.constraints as Obj | undefined)?.max_actions)
    .filter((v): v is number => typeof v === "number");
  if (grenzen.length) {
    if (ctx.actions_used === null) s.hinweis("max_actions_unchecked");
    else if (ctx.actions_used >= Math.min(...grenzen)) s.grund("max_actions_exceeded");
  }
  const [treffer, eskHinweise] = escalations(links.map((l) => l.claims), o.action, ctx);
  if (treffer) s.grund("escalation_required");
  eskHinweise.forEach((h) => s.hinweis(h));
  r.reasons = s.reasons;
  r.notes = s.notes;
  r.decision = entscheidung(r.reasons);
  return r;
}

// Adapter für das Prüfstand-Korpus: dieselbe Eingabe wie deputize.pruefstand_adapter.pruefe.
// Nimmt auch die Anfrage des Runners, `{eingabe, dateien?}`.
export function pruefe(roh: Obj): { decision: Decision; reasons: string[]; notes: string[] } {
  const eingabe =
    !("anfrage" in roh) && typeof roh.eingabe === "object" && roh.eingabe !== null
      ? (roh.eingabe as Obj)
      : roh;
  const a = eingabe.anfrage as Obj;
  const v = eingabe.vertrauen as Obj;
  const st = (eingabe.status ?? {}) as Obj;
  const r = verify({
    presentation: a.presentation as string,
    chain: (a.chain ?? []) as string[],
    aud: a.aud as string,
    nonce: a.nonce as string,
    action: actionFromJson(a.action as Obj),
    context: contextFromJson(a.context as Obj | undefined),
    policy: policy(v.issuers as Record<string, Json[]>, (eingabe.policy ?? {}) as Partial<Policy>),
    resolver: new DictResolver((st.lists ?? {}) as Record<string, string>, (st.points ?? {}) as Record<string, string>),
    now: eingabe.jetzt as number,
  });
  return { decision: r.decision, reasons: r.reasons, notes: r.notes };
}
