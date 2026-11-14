# SPDX-License-Identifier: Apache-2.0
"""Das Korpus für Prüfstand: aktuell, im Fallschema v1, vollständig, und es trennt gut von kaputt.

Der kleine Vergleich hier (exakt, menge) ist kein Runner – den hat irot Prüfstand; er hält nur
das Korpus in diesem Repository ehrlich.
"""

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

from deputize.pruefstand_adapter import pruefe
from deputize.verify import NOTES, REASONS

WURZEL = Path(__file__).resolve().parent.parent
KORPUS = WURZEL / "corpus" / "agent-mandate-verify"
sys.path.insert(0, str(WURZEL / "corpus"))
import erzeuge  # noqa: E402
import kaputter_verifier  # noqa: E402

DATEIEN = sorted((KORPUS / "faelle").glob("*.json"))
FAELLE = [json.loads(p.read_text("utf-8")) for p in DATEIEN]


def _vergleich(ausgabe: dict, erwartet: dict) -> list[str]:
    fehler = []
    for feld, matcher in erwartet.items():
        ((art, soll),) = matcher.items()
        ist = ausgabe.get(feld)
        if art == "exakt" and ist != soll:
            fehler.append(f"{feld}: {ist!r} ≠ {soll!r}")
        elif art == "menge" and sorted(ist or []) != sorted(soll):
            fehler.append(f"{feld}: {sorted(ist or [])} ≠ {sorted(soll)}")
        elif art not in ("exakt", "menge"):
            fehler.append(f"Matcher {art} unbekannt")
    return fehler


def test_korpus_ist_aktuell():
    soll = erzeuge.dateien()
    ist = {
        str(p.relative_to(KORPUS)): p.read_text("utf-8") for p in KORPUS.rglob("*") if p.is_file()
    }
    assert ist == soll, "corpus/erzeuge.py erneut ausführen"


def test_korpus_profil_im_schema_v1():
    profil = yaml.safe_load((KORPUS / "korpus.yaml").read_text("utf-8"))
    assert profil["schema"] == "pruefstand/korpus/v1" and profil["id"] == "agent-mandate-verify"
    assert re.fullmatch(r"\d{4}\.(0[1-9]|1[0-2])(\.\d+)?", profil["version"])
    assert profil["kriterium"] == {"art": "alle"} and profil["lizenz"] == "CC-BY-4.0"
    gruende = profil["ausgabe_schema"]["properties"]["reasons"]["items"]["enum"]
    assert set(gruende) == REASONS.keys() and len(FAELLE) >= 60


def test_adapter_nimmt_die_anfrage_des_runners():
    fall = FAELLE[0]
    assert pruefe({"eingabe": fall["eingabe"]}) == pruefe(fall["eingabe"])


@pytest.mark.parametrize("fall", FAELLE, ids=lambda f: f["id"].rsplit("/", 1)[1])
def test_fall_folgt_dem_fallschema_v1(fall):
    assert fall["schema"] == "pruefstand/fall/v1"
    assert re.fullmatch(r"agent-mandate-verify/2026/\d{4}", fall["id"])
    assert fall["art"] in {"berechnung", "entscheidung", "erkennung", "aufgabe"}
    assert fall["titel"] and fall["beschreibung"]
    assert set(fall["erwartet"]) == {"decision", "reasons", "notes"}
    for rg in fall["rechtsgrundlage"]:
        assert rg["fundstelle"] and re.fullmatch(r"\d{4}-\d{2}-\d{2}", rg["abgerufen"])
    assert fall["status"] in {"entwurf", "geprueft", "validiert", "veraltet"}
    assert fall["herkunft"]["erzeugt"] in {"ki", "hand"}
    assert set(fall["erwartet"]["reasons"]["menge"]) <= REASONS.keys()
    assert set(fall["erwartet"]["notes"]["menge"]) <= set(NOTES)


def test_ids_eindeutig():
    ids = [f["id"] for f in FAELLE]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("fall", FAELLE, ids=lambda f: f["id"].rsplit("/", 1)[1])
def test_referenz_pruefer_besteht_jeden_fall(fall):
    assert _vergleich(pruefe(fall["eingabe"]), fall["erwartet"]) == []


def test_jeder_grund_und_hinweis_kommt_im_korpus_vor():
    gruende = {g for f in FAELLE for g in f["erwartet"]["reasons"]["menge"]}
    hinweise = {h for f in FAELLE for h in f["erwartet"]["notes"]["menge"]}
    assert REASONS.keys() - gruende == set()
    assert set(NOTES) - hinweise == set()
    entscheidungen = {f["erwartet"]["decision"]["exakt"] for f in FAELLE}
    assert entscheidungen == {"allow", "escalate", "indeterminate", "deny"}


def test_kaputter_pruefer_faellt_an_ketten_und_status_durch():
    durchgefallen = [
        f for f in FAELLE if _vergleich(kaputter_verifier.pruefe(f["eingabe"]), f["erwartet"])
    ]
    assert len(durchgefallen) >= 20
    for f in durchgefallen:
        assert {"kette", "status", "puls", "meta"} & set(f["tags"]), f["id"]
