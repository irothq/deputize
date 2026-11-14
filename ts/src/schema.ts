// SPDX-License-Identifier: Apache-2.0
// Prüfung der Claims nach src/deputize/schema/agent-mandate-1.schema.json, von Hand portiert.
// Pfade wie jsonschema (Python): Fehler an Pflicht-/Zusatzfeldern am Objekt, sonst am Wert.

import { isObj } from "./core.ts";
import type { Json, Obj } from "./core.ts";

export type Fehler = { code: string; pfad: string };

const ID_REF = /^(pid|lei|ebw|eid|key):[A-Za-z0-9._:-]{4,128}$/;
const MANDATE_ID = /^am:sha256:[A-Za-z0-9_-]{43}$/;
const BETRAG = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,2})?$/;
const WAEHRUNG = /^[A-Z]{3}$/;
const AKTION = /^(x-)?[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)*(\.\*)?$/;
const B43 = /^[A-Za-z0-9_-]{43}$/;
const KANAELE = ["api", "email", "web", "phone", "letter", "mcp", "a2a"];

class Pruefer {
  fehler: Fehler[] = [];
  f(pfad: string): void {
    this.fehler.push({ code: "schema_invalid", pfad: pfad || "/" });
  }
  objekt(v: Json, pfad: string, pflicht: string[], erlaubt: string[] | null): v is Obj {
    if (!isObj(v)) {
      this.f(pfad);
      return false;
    }
    for (const p of pflicht) if (!Object.hasOwn(v, p)) this.f(pfad);
    if (erlaubt) for (const k of Object.keys(v)) if (!erlaubt.includes(k)) this.f(pfad);
    return true;
  }
  ganz(v: Json | undefined, pfad: string, min = 0, max = Infinity): void {
    if (v === undefined) return;
    if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) this.f(pfad);
  }
  text(v: Json | undefined, pfad: string, min = 0, max = Infinity, muster?: RegExp): void {
    if (v === undefined) return;
    if (typeof v !== "string" || [...v].length < min || [...v].length > max || (muster && !muster.test(v))) {
      this.f(pfad);
    }
  }
  wahl(v: Json | undefined, pfad: string, werte: string[]): void {
    if (v === undefined) return;
    if (typeof v !== "string" || !werte.includes(v)) this.f(pfad);
  }
  liste(v: Json | undefined, pfad: string, min: number, max: number, eindeutig: boolean): v is Json[] {
    if (v === undefined) return false;
    if (!Array.isArray(v)) {
      this.f(pfad);
      return false;
    }
    if (v.length < min || v.length > max) this.f(pfad);
    if (eindeutig && new Set(v.map((x) => JSON.stringify(x))).size !== v.length) this.f(pfad);
    return true;
  }
}

function eintrag(p: Pruefer, e: Json, pfad: string): void {
  if (!p.objekt(e, pfad, ["action", "counterparty"], ["action", "description", "counterparty", "limit", "channel", "valid_until"])) return;
  p.text(e.action, `${pfad}/action`, 0, 128, AKTION);
  p.text(e.description, `${pfad}/description`, 0, 500);
  const cp = e.counterparty;
  if (cp !== undefined && p.objekt(cp, `${pfad}/counterparty`, [], ["any", "ids", "classes"])) {
    const n = Object.keys(cp).length;
    if (n < 1 || n > 1) p.f(`${pfad}/counterparty`);
    if (cp.any !== undefined && cp.any !== true) p.f(`${pfad}/counterparty/any`);
    for (const art of ["ids", "classes"]) {
      const l = cp[art];
      if (p.liste(l, `${pfad}/counterparty/${art}`, 1, Infinity, true)) {
        l.forEach((x, i) => p.text(x, `${pfad}/counterparty/${art}/${i}`, 1));
      }
    }
  }
  if (e.limit !== undefined && p.objekt(e.limit, `${pfad}/limit`, ["amount", "currency", "per"], ["amount", "currency", "per"])) {
    p.text(e.limit.amount, `${pfad}/limit/amount`, 0, Infinity, BETRAG);
    p.text(e.limit.currency, `${pfad}/limit/currency`, 0, Infinity, WAEHRUNG);
    p.wahl(e.limit.per, `${pfad}/limit/per`, ["action", "day", "month", "total"]);
  }
  if (p.liste(e.channel, `${pfad}/channel`, 1, Infinity, true)) {
    e.channel.forEach((k, i) => p.wahl(k, `${pfad}/channel/${i}`, KANAELE));
  }
  p.ganz(e.valid_until, `${pfad}/valid_until`);
}

function eskalation(p: Pruefer, e: Json, pfad: string): void {
  // oneOf über drei Formen: genau eine muss passen, sonst ein Fehler am Element.
  const formen: [string, string[]][] = [
    ["amount_over", ["when", "amount", "currency"]],
    ["action", ["when", "action"]],
    ["counterparty_new", ["when"]],
  ];
  const passt = isObj(e) && formen.some(([when, felder]) => {
    if (e.when !== when) return false;
    const keys = Object.keys(e);
    if (keys.length !== felder.length || !felder.every((f) => Object.hasOwn(e, f))) return false;
    if (when === "amount_over") {
      return typeof e.amount === "string" && BETRAG.test(e.amount) && typeof e.currency === "string" && WAEHRUNG.test(e.currency);
    }
    if (when === "action") return typeof e.action === "string" && AKTION.test(e.action) && e.action.length <= 128;
    return true;
  });
  if (!passt) p.f(pfad);
}

export function validateClaims(c: Json): Fehler[] {
  const p = new Pruefer();
  const pflicht = ["iss", "iat", "exp", "vct", "kind", "principal", "cnf", "scope", "depth_max"];
  if (!p.objekt(c, "", pflicht, null)) return p.fehler;
  p.text(c.iss, "/iss", 1);
  p.ganz(c.iat, "/iat");
  p.ganz(c.nbf, "/nbf");
  p.ganz(c.exp, "/exp");
  if (c.vct !== undefined && c.vct !== "urn:agent-mandate:1") p.f("/vct");
  p.wahl(c.kind, "/kind", ["mandate", "meta"]);
  if (c.principal !== undefined && p.objekt(c.principal, "/principal", ["kind", "id_ref", "lvl"], ["kind", "id_ref", "lvl"])) {
    p.wahl(c.principal.kind, "/principal/kind", ["person", "organisation"]);
    p.text(c.principal.id_ref, "/principal/id_ref", 0, Infinity, ID_REF);
    p.wahl(c.principal.lvl, "/principal/lvl", ["low", "substantial", "high"]);
  }
  if (c.agent !== undefined && p.objekt(c.agent, "/agent", ["operator"], ["operator", "ans", "model_decl"])) {
    p.text(c.agent.operator, "/agent/operator", 1, 200);
    p.text(c.agent.ans, "/agent/ans", 0, 253);
    p.text(c.agent.model_decl, "/agent/model_decl", 0, 200);
  }
  if (c.holder !== undefined && p.objekt(c.holder, "/holder", ["role"], ["role"])) {
    p.wahl(c.holder.role, "/holder/role", ["parent", "guardian", "heir", "executor"]);
  }
  p.wahl(c.mode, "/mode", ["minor", "guardianship", "succession"]);
  p.text(c.evidence_ref, "/evidence_ref", 0, 200);
  if (c.cnf !== undefined && p.objekt(c.cnf, "/cnf", ["jwk"], ["jwk"])) {
    const j = c.cnf.jwk;
    if (j !== undefined && p.objekt(j, "/cnf/jwk", ["kty", "crv", "x", "y"], null)) {
      if (j.kty !== undefined && j.kty !== "EC") p.f("/cnf/jwk/kty");
      if (j.crv !== undefined && j.crv !== "P-256") p.f("/cnf/jwk/crv");
      p.text(j.x, "/cnf/jwk/x", 0, Infinity, B43);
      p.text(j.y, "/cnf/jwk/y", 0, Infinity, B43);
      if (Object.hasOwn(j, "d")) p.f("/cnf/jwk");
    }
  }
  if (p.liste(c.scope, "/scope", 1, 64, false)) c.scope.forEach((e, i) => eintrag(p, e, `/scope/${i}`));
  if (c.constraints !== undefined && p.objekt(c.constraints, "/constraints", [], ["max_actions", "requires_fresh_pulse_s", "escalate_to_human"])) {
    p.ganz(c.constraints.max_actions, "/constraints/max_actions", 1);
    p.ganz(c.constraints.requires_fresh_pulse_s, "/constraints/requires_fresh_pulse_s", 60);
    const esk = c.constraints.escalate_to_human;
    if (p.liste(esk, "/constraints/escalate_to_human", 0, Infinity, false)) {
      esk.forEach((e, i) => eskalation(p, e, `/constraints/escalate_to_human/${i}`));
    }
  }
  p.text(c.parent, "/parent", 0, Infinity, MANDATE_ID);
  p.ganz(c.depth_max, "/depth_max", 0, 8);
  if (c.liability !== undefined && p.objekt(c.liability, "/liability", ["text", "jurisdiction"], ["text", "jurisdiction"])) {
    p.text(c.liability.text, "/liability/text", 1, 1000);
    p.text(c.liability.jurisdiction, "/liability/jurisdiction", 0, Infinity, /^[A-Z]{2}$/);
  }
  if (c.status !== undefined && p.objekt(c.status, "/status", ["status_list"], null)) {
    const sl = c.status.status_list;
    if (sl !== undefined && p.objekt(sl, "/status/status_list", ["idx", "uri"], null)) {
      p.ganz(sl.idx, "/status/status_list/idx");
      p.text(sl.uri, "/status/status_list/uri", 1);
    }
    p.text(c.status.point, "/status/point", 1);
  }
  if (c.kind === "mandate") {
    if (!Object.hasOwn(c, "agent") || Object.hasOwn(c, "mode") || Object.hasOwn(c, "holder")) p.f("");
  } else if (c.kind === "meta") {
    if (!Object.hasOwn(c, "mode") || !Object.hasOwn(c, "holder") || Object.hasOwn(c, "agent")) p.f("");
    if (typeof c.depth_max === "number" && c.depth_max < 1) p.f("/depth_max");
  }
  if (p.fehler.length) return p.fehler;

  const sem: Fehler[] = [];
  const iat = c.iat as number;
  const exp = c.exp as number;
  if (exp <= iat) sem.push({ code: "exp_not_after_iat", pfad: "/exp" });
  if (typeof c.nbf === "number" && c.nbf >= exp) sem.push({ code: "nbf_not_before_exp", pfad: "/nbf" });
  (c.scope as Obj[]).forEach((e, i) => {
    const bis = e.valid_until;
    if (typeof bis === "number" && !(iat < bis && bis <= exp)) {
      sem.push({ code: "valid_until_outside_lifetime", pfad: `/scope/${i}/valid_until` });
    }
  });
  if (c.kind === "meta" && Object.hasOwn(c, "parent")) sem.push({ code: "meta_must_be_root", pfad: "/parent" });
  return sem;
}
