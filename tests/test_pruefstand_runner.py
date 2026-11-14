# SPDX-License-Identifier: Apache-2.0
"""Gegenprobe mit dem echten Runner von irot Prüfstand (nur lesen, nichts in seinen Ordner).

Läuft nur, wenn `../01-pruefstand` daneben liegt; sonst übersprungen. Validator und Runner kommen
aus seinem `src/`, die Python-Umgebung ist unsere (gleiche Abhängigkeiten).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from deputize.pruefstand_adapter import pruefe

WURZEL = Path(__file__).resolve().parent.parent
PRUEFSTAND = WURZEL.parent / "01-pruefstand" / "src"
KORPUS = WURZEL / "corpus" / "agent-mandate-verify"

ANZAHL = len(list((KORPUS / "faelle").glob("*.json")))
assert pruefe  # dieselbe Umgebung wie der Runner: das Paket muss importierbar sein

pytestmark = pytest.mark.skipif(
    not (PRUEFSTAND / "pruefstand").is_dir(),
    reason="irot Prüfstand liegt nicht daneben (../01-pruefstand)",
)


def _pruefstand(*args: str) -> subprocess.CompletedProcess:
    umgebung = {**os.environ, "PYTHONPATH": str(PRUEFSTAND), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(
        [sys.executable, "-m", "pruefstand", *args],
        capture_output=True,
        text=True,
        env=umgebung,
        cwd=WURZEL,
        timeout=300,
    )


def test_validator_findet_keinen_fehler():
    r = _pruefstand("validiere", str(KORPUS))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "0 Fehler" in r.stdout


def _lauf(ziel: str, bericht: Path) -> dict:
    _pruefstand(
        "pruefe",
        str(KORPUS),
        "--adapter",
        "lokal",
        "--ziel",
        ziel,
        "--mindeststatus",
        "entwurf",
        "--bericht",
        str(bericht),
        "--still",
    )
    return json.loads(bericht.read_text("utf-8"))


def test_referenz_pruefer_ist_konform(tmp_path):
    b = _lauf("deputize.pruefstand_adapter:pruefe", tmp_path / "b.json")
    assert b["ergebnis"] == "konform"
    assert b["zusammenfassung"]["bestanden"] == b["zusammenfassung"]["gezaehlt"] == ANZAHL


def test_kaputter_pruefer_faellt_durch(tmp_path):
    """Der Runner zählt dieselben Durchfälle wie der eigene Vergleich in test_korpus.py."""
    sys.path.insert(0, str(WURZEL / "corpus"))
    import kaputter_verifier

    def faellt_durch(f: dict) -> bool:
        ist, soll = kaputter_verifier.pruefe(f["eingabe"]), f["erwartet"]
        return (
            ist["decision"] != soll["decision"]["exakt"]
            or sorted(ist["reasons"]) != soll["reasons"]["menge"]
            or sorted(ist["notes"]) != soll["notes"]["menge"]
        )

    faelle = [json.loads(p.read_text("utf-8")) for p in (KORPUS / "faelle").glob("*.json")]
    soll = sum(faellt_durch(f) for f in faelle)
    b = _lauf(str(WURZEL / "corpus" / "kaputter_verifier.py") + ":pruefe", tmp_path / "b.json")
    assert b["ergebnis"] == "nicht konform" and soll >= 20
    assert b["zusammenfassung"]["bestanden"] == ANZAHL - soll
