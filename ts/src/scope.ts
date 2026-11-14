// SPDX-License-Identifier: Apache-2.0
// Umfang und Verengung – Port von src/deputize/scope.py. Beträge als ganze Cent (BigInt).

import type { Json, Obj } from "./core.ts";

const AKTION = /^(x-)?[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)*$/;
const BETRAG = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,2})?$/;
const WAEHRUNG = /^[A-Z]{3}$/;
const UNENDLICH = 2 ** 63;

export type Action = {
  name: string;
  amount: string | null;
  currency: string | null;
  counterparty: { id?: string; classes?: string[] };
  channel: string | null;
};

export type Context = {
  actions_used: number | null;
  spent_in_period: string | null;
  counterparty_known: boolean | null;
};

export function cent(betrag: string): bigint {
  const [ganz, rest = ""] = betrag.split(".");
  return BigInt(ganz) * 100n + BigInt((rest + "00").slice(0, 2));
}

export function actionFromJson(d: Obj): Action {
  const a: Action = {
    name: d.name as string,
    amount: (d.amount ?? null) as string | null,
    currency: (d.currency ?? null) as string | null,
    counterparty: (d.counterparty ?? {}) as Action["counterparty"],
    channel: (d.channel ?? null) as string | null,
  };
  checkAction(a);
  return a;
}

export function checkAction(a: Action): void {
  if (typeof a.name !== "string" || !AKTION.test(a.name)) throw new RangeError("action.name");
  if (a.amount !== null && (typeof a.amount !== "string" || !BETRAG.test(a.amount))) {
    throw new RangeError("action.amount");
  }
  if ((a.amount === null) !== (a.currency === null)) throw new RangeError("amount/currency");
  if (a.currency !== null && !WAEHRUNG.test(a.currency)) throw new RangeError("action.currency");
  const k = a.counterparty.classes ?? [];
  if (!Array.isArray(k) || !k.every((x) => typeof x === "string")) throw new RangeError("classes");
  if (typeof (a.counterparty.id ?? "") !== "string") throw new RangeError("action.counterparty.id");
  if (a.channel !== null && typeof a.channel !== "string") throw new RangeError("action.channel");
}

export function contextFromJson(d: Obj | undefined | null): Context {
  const c: Context = {
    actions_used: (d?.actions_used ?? null) as number | null,
    spent_in_period: (d?.spent_in_period ?? null) as string | null,
    counterparty_known: (d?.counterparty_known ?? null) as boolean | null,
  };
  const n = c.actions_used;
  if (n !== null && (!Number.isInteger(n) || n < 0)) throw new RangeError("context.actions_used");
  if (c.counterparty_known !== null && typeof c.counterparty_known !== "boolean") {
    throw new RangeError("context.counterparty_known");
  }
  if (c.spent_in_period !== null && (typeof c.spent_in_period !== "string" || !BETRAG.test(c.spent_in_period))) {
    throw new RangeError("context.spent_in_period");
  }
  return c;
}

export function actionMatches(pattern: string, name: string): boolean {
  return pattern.endsWith(".*") ? name.startsWith(pattern.slice(0, -1)) : pattern === name;
}

export function actionCovers(parent: string, child: string): boolean {
  if (parent === child) return true;
  if (!parent.endsWith(".*")) return false;
  const basis = child.endsWith(".*") ? child.slice(0, -2) : child;
  return basis.startsWith(parent.slice(0, -1));
}

function teilmenge(a: Json[], b: Json[]): boolean {
  return a.every((x) => b.includes(x));
}

function gegenparteiDeckt(p: Obj, c: Obj): boolean {
  if (p.any) return true;
  for (const art of ["ids", "classes"]) {
    if (Object.hasOwn(p, art)) return Object.hasOwn(c, art) && teilmenge(c[art] as Json[], p[art] as Json[]);
  }
  return false;
}

export function entryCovers(p: Obj, c: Obj): boolean {
  if (!actionCovers(p.action as string, c.action as string)) return false;
  if (!gegenparteiDeckt(p.counterparty as Obj, c.counterparty as Obj)) return false;
  if (Object.hasOwn(p, "limit")) {
    const pl = p.limit as Obj;
    const cl = c.limit as Obj | undefined;
    if (!cl || cl.currency !== pl.currency || cl.per !== pl.per) return false;
    if (cent(cl.amount as string) > cent(pl.amount as string)) return false;
  }
  if (Object.hasOwn(p, "channel") && !teilmenge((c.channel as Json[]) ?? ["*"], p.channel as Json[])) return false;
  return !(Object.hasOwn(p, "valid_until") && ((c.valid_until as number) ?? UNENDLICH) > (p.valid_until as number));
}

function eskalationGedeckt(pe: Obj, kinder: Obj[]): boolean {
  for (const ce of kinder) {
    if (ce.when !== pe.when) continue;
    if (pe.when === "amount_over") {
      if (ce.currency === pe.currency && cent(ce.amount as string) <= cent(pe.amount as string)) return true;
    } else if (pe.when === "action") {
      if (actionCovers(ce.action as string, pe.action as string)) return true;
    } else {
      return true;
    }
  }
  return false;
}

export function narrowingProblems(parent: Obj, child: Obj): string[] {
  const probleme: string[] = [];
  (child.scope as Obj[]).forEach((c, i) => {
    if (!(parent.scope as Obj[]).some((p) => entryCovers(p, c))) probleme.push(`scope/${i}`);
  });
  if ((child.exp as number) > (parent.exp as number)) probleme.push("exp");
  if ((child.depth_max as number) > (parent.depth_max as number) - 1) probleme.push("depth_max");
  const pc = (parent.constraints ?? {}) as Obj;
  const cc = (child.constraints ?? {}) as Obj;
  for (const name of ["max_actions", "requires_fresh_pulse_s"]) {
    if (Object.hasOwn(pc, name) && ((cc[name] as number) ?? UNENDLICH) > (pc[name] as number)) {
      probleme.push(`constraints/${name}`);
    }
  }
  const kinder = (cc.escalate_to_human ?? []) as Obj[];
  ((pc.escalate_to_human ?? []) as Obj[]).forEach((pe, i) => {
    if (!eskalationGedeckt(pe, kinder)) probleme.push(`constraints/escalate_to_human/${i}`);
  });
  return probleme;
}

function eintragFehler(e: Obj, a: Action, ctx: Context, now: number): [string[], string[]] {
  const gruende: string[] = [];
  const hinweise: string[] = [];
  if (typeof e.valid_until === "number" && e.valid_until <= now) gruende.push("scope_expired");
  const cp = e.counterparty as Obj;
  if (!cp.any) {
    const erlaubt = Object.hasOwn(cp, "ids")
      ? (cp.ids as Json[]).includes(a.counterparty.id ?? null)
      : (a.counterparty.classes ?? []).some((k) => (cp.classes as Json[]).includes(k));
    if (!erlaubt) gruende.push("counterparty_not_allowed");
  }
  if (Object.hasOwn(e, "channel") && !(e.channel as Json[]).includes(a.channel)) gruende.push("channel_not_allowed");
  const lim = e.limit as Obj | undefined;
  // Grenze nicht prüfbar, weil die Anfrage keinen Betrag nennt: Hinweis statt still erlauben.
  if (lim && a.amount === null) hinweise.push("limit_amount_missing");
  if (lim && a.amount !== null) {
    if (a.currency !== lim.currency) {
      gruende.push("currency_mismatch");
    } else {
      const betrag = cent(a.amount);
      const grenze = cent(lim.amount as string);
      if (betrag > grenze) {
        gruende.push("limit_exceeded");
      } else if (lim.per !== "action") {
        if (ctx.spent_in_period === null) hinweise.push("limit_period_unchecked");
        else if (cent(String(ctx.spent_in_period)) + betrag > grenze) gruende.push("limit_exceeded");
      }
    }
  }
  return [gruende, hinweise];
}

export function checkRequest(scope: Obj[], a: Action, ctx: Context, now: number): [string[], string[]] {
  const kandidaten = scope.filter((e) => actionMatches(e.action as string, a.name));
  if (!kandidaten.length) return [["action_not_in_scope"], []];
  let bestes: [string[], string[]] | null = null;
  for (const e of kandidaten) {
    const r = eintragFehler(e, a, ctx, now);
    if (bestes === null || r[0].length < bestes[0].length) bestes = r;
  }
  return bestes as [string[], string[]];
}

export function escalations(links: Obj[], a: Action, ctx: Context): [boolean, string[]] {
  const hinweise: string[] = [];
  let treffer = false;
  for (const claims of links) {
    for (const esc of ((claims.constraints as Obj | undefined)?.escalate_to_human ?? []) as Obj[]) {
      if (esc.when === "amount_over") {
        if (a.amount !== null && (a.currency !== esc.currency || cent(a.amount) > cent(esc.amount as string))) {
          treffer = true;
        }
      } else if (esc.when === "action") {
        if (actionMatches(esc.action as string, a.name)) treffer = true;
      } else if (ctx.counterparty_known === null) {
        treffer = true;
        if (!hinweise.includes("counterparty_known_unspecified")) hinweise.push("counterparty_known_unspecified");
      } else if (ctx.counterparty_known === false) {
        treffer = true;
      }
    }
  }
  return [treffer, hinweise];
}
