# SPDX-License-Identifier: Apache-2.0
"""Umfang: passt eine angefragte Handlung, und verengt ein Untermandat sein Elternmandat?"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

AKTION = re.compile(r"^(x-)?[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)*$")
BETRAG = re.compile(r"^(0|[1-9][0-9]{0,11})(\.[0-9]{1,2})?$")
WAEHRUNG = re.compile(r"^[A-Z]{3}$")


@dataclass(frozen=True)
class Action:
    """Angefragte Handlung, wie die Gegenpartei sie sieht."""

    name: str
    amount: str | None = None
    currency: str | None = None
    counterparty: dict[str, Any] = field(default_factory=dict)  # {id?, classes?}
    channel: str | None = None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Action:
        a = cls(
            name=d["name"],
            amount=d.get("amount"),
            currency=d.get("currency"),
            counterparty=dict(d.get("counterparty") or {}),
            channel=d.get("channel"),
        )
        a.check()
        return a

    def check(self) -> None:
        if not isinstance(self.name, str) or not AKTION.match(self.name):
            raise ValueError("action.name")
        if self.amount is not None and (
            not isinstance(self.amount, str) or not BETRAG.match(self.amount)
        ):
            raise ValueError("action.amount")
        if (self.amount is None) != (self.currency is None):
            raise ValueError("amount und currency nur zusammen")
        if self.currency is not None and not WAEHRUNG.match(self.currency):
            raise ValueError("action.currency")
        klassen = self.counterparty.get("classes", [])
        if not isinstance(klassen, list) or not all(isinstance(k, str) for k in klassen):
            raise ValueError("action.counterparty.classes")
        if not isinstance(self.counterparty.get("id", ""), str):
            raise ValueError("action.counterparty.id")
        if self.channel is not None and not isinstance(self.channel, str):
            raise ValueError("action.channel")


@dataclass(frozen=True)
class Context:
    """Was nur die Gegenpartei weiß: Zähler und Bekanntheit."""

    actions_used: int | None = None
    spent_in_period: str | None = None
    counterparty_known: bool | None = None

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> Context:
        d = d or {}
        c = cls(d.get("actions_used"), d.get("spent_in_period"), d.get("counterparty_known"))
        n = c.actions_used
        if n is not None and (not isinstance(n, int) or isinstance(n, bool) or n < 0):
            raise ValueError("context.actions_used")
        if c.counterparty_known is not None and not isinstance(c.counterparty_known, bool):
            raise ValueError("context.counterparty_known")
        s = c.spent_in_period
        if s is not None and (not isinstance(s, str) or not BETRAG.match(s)):
            raise ValueError("context.spent_in_period")
        return c


def action_matches(pattern: str, name: str) -> bool:
    if pattern.endswith(".*"):
        return name.startswith(pattern[:-1])
    return pattern == name


def action_covers(parent: str, child: str) -> bool:
    if parent == child:
        return True
    if not parent.endswith(".*"):
        return False
    basis = child[:-2] if child.endswith(".*") else child
    return basis.startswith(parent[:-1])


def _gegenpartei_deckt(p: dict, c: dict) -> bool:
    if p.get("any"):
        return True
    for art in ("ids", "classes"):
        if art in p:
            return art in c and set(c[art]) <= set(p[art])
    return False


def entry_covers(p: dict, c: dict) -> bool:
    if not action_covers(p["action"], c["action"]):
        return False
    if not _gegenpartei_deckt(p["counterparty"], c["counterparty"]):
        return False
    if "limit" in p:
        pl, cl = p["limit"], c.get("limit")
        if cl is None or cl["currency"] != pl["currency"] or cl["per"] != pl["per"]:
            return False
        if Decimal(cl["amount"]) > Decimal(pl["amount"]):
            return False
    if "channel" in p and not set(c.get("channel", ["*"])) <= set(p["channel"]):
        return False
    return not ("valid_until" in p and c.get("valid_until", 2**63) > p["valid_until"])


def _eskalation_gedeckt(pe: dict, kinder: list[dict]) -> bool:
    for ce in kinder:
        if ce["when"] != pe["when"]:
            continue
        if pe["when"] == "amount_over":
            if ce["currency"] == pe["currency"] and Decimal(ce["amount"]) <= Decimal(pe["amount"]):
                return True
        elif pe["when"] == "action":
            if action_covers(ce["action"], pe["action"]):
                return True
        else:
            return True
    return False


def narrowing_problems(parent: dict, child: dict) -> list[str]:
    """Leere Liste = das Kind verengt nur. Sonst Hinweise, wo es erweitert."""
    probleme = [
        f"scope/{i}"
        for i, c in enumerate(child["scope"])
        if not any(entry_covers(p, c) for p in parent["scope"])
    ]
    if child["exp"] > parent["exp"]:
        probleme.append("exp")
    if child["depth_max"] > parent["depth_max"] - 1:
        probleme.append("depth_max")
    pc, cc = parent.get("constraints", {}), child.get("constraints", {})
    for name in ("max_actions", "requires_fresh_pulse_s"):
        if name in pc and cc.get(name, 2**63) > pc[name]:
            probleme.append(f"constraints/{name}")
    kinder = cc.get("escalate_to_human", [])
    for i, pe in enumerate(pc.get("escalate_to_human", [])):
        if not _eskalation_gedeckt(pe, kinder):
            probleme.append(f"constraints/escalate_to_human/{i}")
    return probleme


def _eintrag_fehler(e: dict, a: Action, ctx: Context, now: int) -> tuple[list[str], list[str]]:
    gruende: list[str] = []
    hinweise: list[str] = []
    if "valid_until" in e and e["valid_until"] <= now:
        gruende.append("scope_expired")
    cp = e["counterparty"]
    if not cp.get("any"):
        if "ids" in cp:
            erlaubt = a.counterparty.get("id") in cp["ids"]
        else:
            erlaubt = bool(set(a.counterparty.get("classes", [])) & set(cp["classes"]))
        if not erlaubt:
            gruende.append("counterparty_not_allowed")
    if "channel" in e and a.channel not in e["channel"]:
        gruende.append("channel_not_allowed")
    lim = e.get("limit")
    if lim is not None and a.amount is None:
        hinweise.append(
            "limit_amount_missing"
        )  # Grenze nicht prüfbar: die Anfrage nennt keinen Betrag
    if lim is not None and a.amount is not None:
        if a.currency != lim["currency"]:
            gruende.append("currency_mismatch")
        else:
            betrag, grenze = Decimal(a.amount), Decimal(lim["amount"])
            if betrag > grenze:
                gruende.append("limit_exceeded")
            elif lim["per"] != "action":
                if ctx.spent_in_period is None:
                    hinweise.append("limit_period_unchecked")
                elif Decimal(ctx.spent_in_period) + betrag > grenze:
                    gruende.append("limit_exceeded")
    return gruende, hinweise


def check_request(
    scope: list[dict], a: Action, ctx: Context, now: int
) -> tuple[list[str], list[str]]:
    """(Gründe, Hinweise). Keine Gründe = ein Eintrag erlaubt die Handlung."""
    kandidaten = [e for e in scope if action_matches(e["action"], a.name)]
    if not kandidaten:
        return ["action_not_in_scope"], []
    ergebnisse = [_eintrag_fehler(e, a, ctx, now) for e in kandidaten]
    return min(ergebnisse, key=lambda r: len(r[0]))


def escalations(links_claims: list[dict], a: Action, ctx: Context) -> tuple[bool, list[str]]:
    """Trifft eine Eskalationsbedingung irgendeines Glieds zu? (ja/nein, Hinweise)"""
    hinweise: list[str] = []
    treffer = False
    for claims in links_claims:
        for esc in claims.get("constraints", {}).get("escalate_to_human", []):
            if esc["when"] == "amount_over":
                if a.amount is not None and (
                    a.currency != esc["currency"] or Decimal(a.amount) > Decimal(esc["amount"])
                ):
                    treffer = True
            elif esc["when"] == "action":
                if action_matches(esc["action"], a.name):
                    treffer = True
            elif ctx.counterparty_known is None:
                treffer = True
                if "counterparty_known_unspecified" not in hinweise:
                    hinweise.append("counterparty_known_unspecified")
            elif ctx.counterparty_known is False:
                treffer = True
    return treffer, hinweise
