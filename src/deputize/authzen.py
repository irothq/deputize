# SPDX-License-Identifier: Apache-2.0
"""Prüfergebnis als Auswertungsanfrage im Aufbau der OpenID AuthZEN Authorization API 1.0.

So kann eine vorhandene PDP entscheiden; das Profil ersetzt keine PDP (spec § 9).
"""

from __future__ import annotations

from typing import Any

from .verify import Result


def evaluation_request(result: Result) -> dict[str, Any]:
    a = result.action
    if a is None:
        raise ValueError("Ergebnis ohne Handlung")
    eigenschaften = {
        k: v
        for k, v in (("amount", a.amount), ("currency", a.currency), ("channel", a.channel))
        if v is not None
    }
    ressource: dict[str, Any] = {"type": "counterparty", "id": a.counterparty.get("id", "")}
    if a.counterparty.get("classes"):
        ressource["properties"] = {"classes": list(a.counterparty["classes"])}
    subjekt: dict[str, Any] = {"type": "agent", "id": result.agent_jkt or ""}
    if result.principal:
        subjekt["properties"] = {"principal": result.principal}
    aktion: dict[str, Any] = {"name": a.name}
    if eigenschaften:
        aktion["properties"] = eigenschaften
    return {
        "subject": subjekt,
        "action": aktion,
        "resource": ressource,
        "context": {"mandate": result.to_dict()},
    }
