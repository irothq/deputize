# SPDX-License-Identifier: Apache-2.0
"""MCP-Server eines Lieferanten, der jedes Werkzeug nur mit gültigem Mandat ausführt.

Spricht das Model Context Protocol (JSON-RPC 2.0, eine Nachricht je Zeile über stdin/stdout;
Methoden initialize, ping, tools/list, tools/call) und braucht kein SDK. Ein Agent holt zuerst
mit `deputize_challenge` eine Nonce und legt dann bei jedem Aufruf sein Mandat in `params._meta`:

    "_meta": {"com.irot.deputize/mandate": {"presentation": "<SD-JWT+KB>", "nonce": "<Nonce>",
                                            "chain": ["<Elternmandat>", …]}}

Jede Nonce gilt für genau einen Aufruf (`deputize.wache`). Entscheidung `allow` führt das Werkzeug
aus; `escalate` und `deny` kommen als Werkzeugfehler (`isError`) mit den Gründen zurück, denn ein
Agent muss daraus handeln können (Mensch fragen / aufgeben).

    .venv/bin/python beispiele/mcp_lieferant.py --trust trust.json --status-file status.json \\
        --aud https://lieferant.example
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from deputize.jose import json_laden
from deputize.scope import Action
from deputize.statuslist import DictResolver
from deputize.trust import TrustList
from deputize.verify import Policy
from deputize.wache import Wache

META = "com.irot.deputize/mandate"
PROTOKOLL = "2025-06-18"
KOERPER_MAX = 256 * 1024

BETRAG = {"type": "string", "description": "Betrag als Dezimalzeichenkette, z. B. 3000.50"}
WERKZEUGE: dict[str, dict[str, Any]] = {
    "request_quote": {
        "aktion": "procure.request-quote",
        "beschreibung": "Angebot für ein Teil anfragen",
        "props": {"item": {"type": "string"}},
    },
    "confirm_delivery": {
        "aktion": "procure.confirm-delivery",
        "beschreibung": "Lieferung bestätigen (Betrag in EUR)",
        "props": {"order_id": {"type": "string"}, "amount": BETRAG},
        "betrag": "amount",
    },
    "cancel_order": {
        "aktion": "procure.cancel-order",
        "beschreibung": "Auftrag stornieren",
        "props": {"order_id": {"type": "string"}},
    },
}


def werkzeugliste() -> list[dict[str, Any]]:
    liste = [
        {
            "name": "deputize_challenge",
            "description": "Nonce für genau einen Aufruf holen (gehört in das KB-JWT des Mandats)",
            "inputSchema": {"type": "object", "properties": {}},
        }
    ]
    for name, w in WERKZEUGE.items():
        liste.append(
            {
                "name": name,
                "description": w["beschreibung"] + f" (braucht ein Mandat in _meta.{META})",
                "inputSchema": {
                    "type": "object",
                    "properties": w["props"],
                    "required": list(w["props"]),
                },
            }
        )
    return liste


def _ergebnis(text: str, *, fehler: bool = False, strukturiert: dict | None = None) -> dict:
    r: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": fehler}
    if strukturiert is not None:
        r["structuredContent"] = strukturiert
    return r


class Lieferant:
    def __init__(self, wache: Wache, gegenpartei: dict[str, Any]):
        self.wache, self.gegenpartei = wache, gegenpartei

    def aufruf(self, name: Any, argumente: Any, meta: Any) -> dict:
        if name == "deputize_challenge":
            h = self.wache.herausforderung()
            return _ergebnis(json.dumps(h), strukturiert=h)
        werkzeug = WERKZEUGE.get(name) if isinstance(name, str) else None
        if werkzeug is None or not isinstance(argumente, dict):
            return _ergebnis("unbekanntes Werkzeug oder Argumente ohne Objekt", fehler=True)
        mandat = meta.get(META) if isinstance(meta, dict) else None
        if not isinstance(mandat, dict) or not isinstance(mandat.get("presentation"), str):
            return _ergebnis(f"kein Mandat in _meta.{META}", fehler=True)
        kette = mandat.get("chain") or []
        if not isinstance(kette, list) or not all(isinstance(t, str) for t in kette):
            return _ergebnis("chain muss eine Liste von Zeichenketten sein", fehler=True)
        betrag = argumente.get(werkzeug.get("betrag", ""))
        try:
            aktion = Action(
                werkzeug["aktion"],
                betrag if betrag is not None else None,
                "EUR" if betrag is not None else None,
                dict(self.gegenpartei),
                "api",
            )
            aktion.check()
        except ValueError as exc:
            return _ergebnis(f"ungültige Eingabe: {exc}", fehler=True)
        r = self.wache.pruefen(
            mandat["presentation"], nonce=mandat.get("nonce"), action=aktion, chain=kette
        )
        kurz = {"decision": r.decision, "reasons": r.reasons}
        if r.decision != "allow":
            return _ergebnis(
                f"{r.decision}: {', '.join(r.reasons)}", fehler=True, strukturiert=kurz
            )
        # Hier liefe das eigentliche Geschäft (ERP, Auftragsbuch …); das Beispiel meldet nur zurück.
        return _ergebnis(f"ausgeführt: {name} {json.dumps(argumente)}", strukturiert=kurz)

    def nachricht(self, n: Any) -> dict | None:
        if (
            not isinstance(n, dict)
            or n.get("jsonrpc") != "2.0"
            or not isinstance(n.get("method"), str)
        ):
            return _fehler(None, -32600, "keine gültige JSON-RPC-Anfrage")
        kennung, methode, p = n.get("id"), n["method"], n.get("params") or {}
        if "id" not in n:  # Benachrichtigung (z. B. notifications/initialized): keine Antwort
            return None
        if methode == "initialize":
            return _ok(
                kennung,
                {
                    "protocolVersion": PROTOKOLL,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "deputize-beispiel-lieferant", "version": "0.1.0"},
                },
            )
        if methode == "ping":
            return _ok(kennung, {})
        if methode == "tools/list":
            return _ok(kennung, {"tools": werkzeugliste()})
        if methode == "tools/call" and isinstance(p, dict):
            return _ok(
                kennung, self.aufruf(p.get("name"), p.get("arguments") or {}, p.get("_meta"))
            )
        return _fehler(kennung, -32601, f"Methode unbekannt: {methode}")


def _ok(kennung: Any, ergebnis: dict) -> dict:
    return {"jsonrpc": "2.0", "id": kennung, "result": ergebnis}


def _fehler(kennung: Any, code: int, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": kennung, "error": {"code": code, "message": text}}


def bauen(args: argparse.Namespace) -> Lieferant:
    def quelle() -> DictResolver:  # bei jedem Aufruf neu lesen: Widerruf wirkt sofort
        d = json.loads(Path(args.status_file).read_text("utf-8")) if args.status_file else {}
        return DictResolver(d.get("lists"), d.get("points"))

    uhr = (lambda: args.now) if args.now is not None else (lambda: int(time.time()))
    wache = Wache(
        policy=Policy(TrustList.load(args.trust)), resolver=quelle, aud=args.aud, clock=uhr
    )
    return Lieferant(wache, {"id": args.id, "classes": args.klasse or []})


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="MCP-Lieferant mit Mandatsprüfung (Beispiel)")
    p.add_argument("--trust", required=True)
    p.add_argument("--status-file")
    p.add_argument("--aud", required=True, help="Kennung dieses Dienstes (aud des KB-JWT)")
    p.add_argument("--id", default="lieferant-acme")
    p.add_argument(
        "--klasse", action="append", help="Klassen, die der Lieferant über sich bestätigt"
    )
    p.add_argument("--now", type=int, help="feste Zeit (nur für Vorführung und Prüfungen)")
    lieferant = bauen(p.parse_args(argv))
    for zeile in sys.stdin:
        if not zeile.strip():
            continue
        if len(zeile) > KOERPER_MAX:
            antwort: dict | None = _fehler(None, -32700, "Nachricht zu groß")
        else:
            try:
                antwort = lieferant.nachricht(json_laden(zeile))
            except ValueError:
                antwort = _fehler(None, -32700, "kein gültiges JSON")
        if antwort is not None:
            sys.stdout.write(json.dumps(antwort, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
