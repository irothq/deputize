# SPDX-License-Identifier: Apache-2.0
"""Beispiel: Einkaufsagent der Pyme ↔ Lieferant, ganz ohne Netz.

1. Die Mandatsstelle stellt dem Einkaufsagenten ein Mandat aus (≤ 5.000 € je Lieferung, ab 2.000 €
   eskalieren, nur Lieferanten der Liste).
2. Der Lieferant prüft drei Anfragen: Angebot (allow), Lieferung 3.000 € (escalate),
   Auftrag stornieren (deny).
3. Der Inhaber drückt den roten Knopf (revoke); dieselbe Anfrage wird abgelehnt.

Das ERP (irot Order) ist hier nur ein Name: angebunden wird es in diesem Beispiel nicht.
Aufruf: .venv/bin/python beispiele/einkauf_lieferant.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from deputize.jose import Key
from deputize.scope import Action
from deputize.sdjwt import parse, present
from deputize.service import LocalResolver, Mandatsstelle, control_token
from deputize.trust import TrustList
from deputize.verify import Policy, verify

STELLE_URL = "https://mandatsstelle.example"
LIEFERANT = "https://lieferant.example"
REF = "key:muster-drehteile"
T0 = 1793955600  # 06.11.2026 09:00 UTC


def ablauf(db: str) -> list[str]:
    uhr = [T0]
    stelle_key, inhaber, agent = (
        Key.test_key("mandatsstelle"),
        Key.test_key("inhaber"),
        Key.test_key("agent-einkauf"),
    )
    stelle = Mandatsstelle(
        db, stelle_key, iss=STELLE_URL, base_url=STELLE_URL, clock=lambda: uhr[0]
    )
    stelle.register_principal(REF, inhaber)
    liste = {"classes": ["lieferantenliste:muster"]}
    sd = stelle.issue(
        {
            "kind": "mandate",
            "exp": T0 + 90 * 86400,
            "principal": {"kind": "organisation", "id_ref": REF, "lvl": "substantial"},
            "agent": {"operator": "irot Order (Einkaufsagent)"},
            "cnf": {"jwk": agent.public_jwk()},
            "scope": [
                {"action": "procure.request-quote", "counterparty": liste},
                {
                    "action": "procure.confirm-delivery",
                    "counterparty": liste,
                    "limit": {"amount": "5000", "currency": "EUR", "per": "action"},
                },
            ],
            "constraints": {
                "escalate_to_human": [{"when": "amount_over", "amount": "2000", "currency": "EUR"}]
            },
            "depth_max": 0,
        }
    )

    # Der Lieferant kennt nur die Mandatsstelle (Vertrauensliste) und sich selbst (Klasse).
    vertrauen = TrustList()
    vertrauen.add(STELLE_URL, stelle_key)
    beim_lieferanten = {"id": "lieferant-acme", "classes": ["lieferantenliste:muster"]}

    def anfrage(name: str, betrag: str | None = None, nonce: str = "n1") -> str:
        uhr[0] += 30
        vorlage = present(sd, holder_key=agent, aud=LIEFERANT, nonce=nonce, iat=uhr[0])
        a = Action(name, betrag, "EUR" if betrag else None, beim_lieferanten, "email")
        r = verify(
            vorlage,
            aud=LIEFERANT,
            nonce=nonce,
            action=a,
            policy=Policy(vertrauen),
            resolver=LocalResolver(stelle),
            now=uhr[0],
        )
        text = f"{name}{' ' + betrag + ' EUR' if betrag else ''}: {r.decision}"
        return text + (f" ({', '.join(r.reasons)})" if r.reasons else "")

    zeilen = [
        anfrage("procure.request-quote"),
        anfrage("procure.confirm-delivery", "3000", "n2"),
        anfrage("procure.cancel-order", nonce="n3"),
    ]
    stelle.control(control_token("revoke", inhaber, iat=uhr[0], mandate_id=parse(sd).mandate_id))
    zeilen.append("— Inhaber widerruft —")
    zeilen.append(anfrage("procure.request-quote", nonce="n4"))
    return zeilen


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        for z in ablauf(str(Path(d) / "stelle.sqlite3")):
            print(z)
    return 0


if __name__ == "__main__":
    sys.exit(main())
