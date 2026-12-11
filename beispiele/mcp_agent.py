# SPDX-License-Identifier: Apache-2.0
"""Beispiel: ein Einkaufsagent ruft per MCP den Lieferanten-Server aus `mcp_lieferant.py` auf.

Der Agent hält sein Mandat (≤ 5.000 € je Lieferung, ab 2.000 € Mensch fragen). Vor jedem Aufruf
holt er eine Nonce (`deputize_challenge`), baut daraus die Vorlage und hängt sie an den Aufruf.
Gezeigt werden: erlaubt, eskaliert, abgelehnt, wiederholte Vorlage, widerrufenes Mandat.
Alles lokal, ohne Netz; der Server läuft als Kindprozess und spricht echtes JSON-RPC über stdio.

    .venv/bin/python beispiele/mcp_agent.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from deputize.issuer import issue_mandate
from deputize.jose import Key
from deputize.sdjwt import present
from deputize.statuslist import StatusList, make_list_token
from deputize.trust import TrustList

HIER = Path(__file__).resolve().parent
STELLE = "https://mandatsstelle.example"
LISTE = f"{STELLE}/statuslists/1"
LIEFERANT = "https://lieferant.example"
REF = "key:muster-drehteile"
T0 = 1793955600  # 06.11.2026 09:00 UTC
META = "com.irot.deputize/mandate"


class Sitzung:
    """Der Teil eines MCP-Clients, den das Beispiel braucht: Zeilen schicken, Antworten lesen."""

    def __init__(self, befehl: list[str]):
        self.p = subprocess.Popen(
            befehl, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8"
        )
        self.n = 0

    def anfrage(self, methode: str, params: dict | None = None) -> dict:
        self.n += 1
        zeile = {"jsonrpc": "2.0", "id": self.n, "method": methode, "params": params or {}}
        assert self.p.stdin and self.p.stdout
        self.p.stdin.write(json.dumps(zeile) + "\n")
        self.p.stdin.flush()
        antwort = json.loads(self.p.stdout.readline())
        assert antwort["id"] == self.n, antwort
        return antwort

    def meldung(self, methode: str) -> None:
        assert self.p.stdin
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": methode}) + "\n")
        self.p.stdin.flush()

    def schliessen(self) -> None:
        if self.p.stdin:
            self.p.stdin.close()
        self.p.wait(timeout=10)


def ablauf(arbeit: Path) -> list[str]:
    stelle, agent = Key.test_key("mandatsstelle"), Key.test_key("agent-einkauf")
    liste = {"classes": ["lieferantenliste:muster"]}
    sd = issue_mandate(
        {
            "iss": STELLE,
            "iat": T0,
            "exp": T0 + 90 * 86400,
            "vct": "urn:agent-mandate:1",
            "kind": "mandate",
            "principal": {"kind": "organisation", "id_ref": REF, "lvl": "substantial"},
            "agent": {"operator": "irot Order (Einkaufsagent)"},
            "cnf": {"jwk": agent.public_jwk()},
            "scope": [
                {"action": "procure.request-quote", "counterparty": liste, "channel": ["api"]},
                {
                    "action": "procure.confirm-delivery",
                    "counterparty": liste,
                    "limit": {"amount": "5000", "currency": "EUR", "per": "action"},
                    "channel": ["api"],
                },
            ],
            "constraints": {
                "escalate_to_human": [{"when": "amount_over", "amount": "2000", "currency": "EUR"}]
            },
            "depth_max": 0,
            "status": {"status_list": {"idx": 0, "uri": LISTE}},
        },
        stelle,
    )
    trust = TrustList()
    trust.add(STELLE, stelle)
    (arbeit / "trust.json").write_text(json.dumps(trust.to_dict()), "utf-8")
    status = arbeit / "status.json"

    def status_schreiben(wert: int) -> None:
        sl = StatusList.empty(16)
        sl.set(0, wert)
        token = make_list_token(sl, LISTE, stelle, iat=T0 + 5)
        status.write_text(json.dumps({"lists": {LISTE: token}}), "utf-8")

    status_schreiben(0)
    server = Sitzung(
        [
            sys.executable, str(HIER / "mcp_lieferant.py"),
            "--trust", str(arbeit / "trust.json"), "--status-file", str(status),
            "--aud", LIEFERANT, "--klasse", "lieferantenliste:muster", "--now", str(T0 + 60),
        ]
    )  # fmt: skip
    zeilen: list[str] = []
    try:
        zeilen.append(f"initialize: {server.anfrage('initialize')['result']['serverInfo']['name']}")
        server.meldung("notifications/initialized")
        namen = [t["name"] for t in server.anfrage("tools/list")["result"]["tools"]]
        zeilen.append("Werkzeuge: " + ", ".join(namen))

        def rufen(werkzeug: str, argumente: dict, vorlage: str | None = None) -> dict[str, Any]:
            if vorlage is None:  # frische Nonce, frische Vorlage
                h = server.anfrage("tools/call", {"name": "deputize_challenge"})
                h = h["result"]["structuredContent"]
                vorlage = present(sd, holder_key=agent, aud=h["aud"], nonce=h["nonce"], iat=T0 + 55)
                rufen.nonce = h["nonce"]
            meta = {META: {"presentation": vorlage, "nonce": rufen.nonce}}
            rufen.vorlage = vorlage
            antwort = server.anfrage(
                "tools/call", {"name": werkzeug, "arguments": argumente, "_meta": meta}
            )
            return antwort["result"]

        def zeile(titel: str, r: dict) -> str:
            kurz = r.get("structuredContent", {})
            return f"{titel}: {kurz.get('decision', 'Fehler')}" + (
                f" ({', '.join(kurz['reasons'])})" if kurz.get("reasons") else ""
            )

        zeilen.append(zeile("request_quote", rufen("request_quote", {"item": "Welle 20 mm"})))
        zeilen.append(
            zeile(
                "confirm_delivery 1500",
                rufen("confirm_delivery", {"order_id": "A1", "amount": "1500"}),
            )
        )
        zeilen.append(
            zeile(
                "confirm_delivery 3000",
                rufen("confirm_delivery", {"order_id": "A2", "amount": "3000"}),
            )
        )
        zeilen.append(zeile("cancel_order", rufen("cancel_order", {"order_id": "A3"})))
        # Dieselbe Vorlage mit derselben (verbrauchten) Nonce noch einmal.
        zeilen.append(
            zeile(
                "Wiederholung",
                rufen("request_quote", {"item": "Welle 20 mm"}, vorlage=rufen.vorlage),
            )
        )
        status_schreiben(1)  # Inhaber widerruft
        zeilen.append("— Inhaber widerruft —")
        zeilen.append(zeile("request_quote", rufen("request_quote", {"item": "Welle 20 mm"})))
    finally:
        server.schliessen()
    return zeilen


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        for z in ablauf(Path(d)):
            print(z)
    return 0


if __name__ == "__main__":
    sys.exit(main())
