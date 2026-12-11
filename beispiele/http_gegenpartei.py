# SPDX-License-Identifier: Apache-2.0
"""Beispiel: eine Gegenpartei ohne Python prüft per HTTP (`POST /verify`) und liest AuthZEN.

Eine Mandatsstelle läuft lokal auf einem freien Port. Der Agent schickt seine Vorlage; die Antwort
enthält die Entscheidung und eine Auswertungsanfrage im Aufbau der OpenID-AuthZEN-API,
die eine vorhandene Entscheidungsstelle (PDP) weiterverwenden kann. Dasselbe geht aus jeder Sprache:

    curl -s -X POST http://127.0.0.1:<port>/verify \\
         -H 'Content-Type: application/json' -d @anfrage.json

    .venv/bin/python beispiele/http_gegenpartei.py
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path

from deputize.jose import Key
from deputize.sdjwt import present
from deputize.server import make_server
from deputize.service import LocalResolver, Mandatsstelle
from deputize.trust import TrustList
from deputize.verify import Policy

STELLE_URL = "https://mandatsstelle.example"
LIEFERANT = "https://lieferant.example"
REF = "key:muster-drehteile"
T0 = 1793955600  # 06.11.2026 09:00 UTC


def ablauf(db: str) -> list[str]:
    stelle_key, agent, inhaber = (
        Key.test_key("mandatsstelle"),
        Key.test_key("agent-versand"),
        Key.test_key("inhaber"),
    )
    stelle = Mandatsstelle(db, stelle_key, iss=STELLE_URL, base_url=STELLE_URL, clock=lambda: T0)
    stelle.register_principal(REF, inhaber)
    sd = stelle.issue(
        {
            "kind": "mandate",
            "exp": T0 + 60 * 86400,
            "principal": {"kind": "organisation", "id_ref": REF, "lvl": "substantial"},
            "agent": {"operator": "irot Order (Versandagent)"},
            "cnf": {"jwk": agent.public_jwk()},
            "scope": [
                {
                    "action": "logistics.book-pickup",
                    "counterparty": {"ids": ["spedition-nord"]},
                    "limit": {"amount": "150", "currency": "EUR", "per": "action"},
                    "channel": ["api"],
                }
            ],
            "depth_max": 0,
        }
    )
    trust = TrustList()
    trust.add(STELLE_URL, stelle_key)
    srv = make_server(
        policy=Policy(trust), resolver=LocalResolver(stelle), stelle=stelle, clock=lambda: T0 + 30
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/verify"
    zeilen: list[str] = []
    try:
        for i, (spedition, betrag) in enumerate(
            [("spedition-nord", "120"), ("spedition-nord", "200"), ("andere-spedition", "120")]
        ):
            nonce = f"n{i}"
            anfrage = {
                "presentation": present(
                    sd, holder_key=agent, aud=LIEFERANT, nonce=nonce, iat=T0 + 20
                ),
                "aud": LIEFERANT,
                "nonce": nonce,
                "action": {
                    "name": "logistics.book-pickup",
                    "amount": betrag,
                    "currency": "EUR",
                    "channel": "api",
                    "counterparty": {"id": spedition},
                },
            }
            req = urllib.request.Request(
                url, json.dumps(anfrage).encode(), {"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=10) as antwort:
                d = json.loads(antwort.read())
            grund = f" ({', '.join(d['reasons'])})" if d["reasons"] else ""
            az = d["authzen"]
            kette = f"{az['subject']['type']} → {az['action']['name']} → {az['resource']['id']}"
            zeilen.append(f"{spedition} {betrag} EUR: {d['decision']}{grund} · AuthZEN: {kette}")
    finally:
        srv.shutdown()
        srv.server_close()
    return zeilen


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        for z in ablauf(str(Path(d) / "stelle.sqlite3")):
            print(z)
    return 0


if __name__ == "__main__":
    sys.exit(main())
