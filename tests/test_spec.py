# SPDX-License-Identifier: Apache-2.0
"""Die Spezifikation (deutsch, maßgeblich) und ihre englische Fassung stimmen mit dem Code überein
und untereinander: gleiche Gründe mit Entscheidung, gleiche Hinweise, gleiche Abschnitte, gleiche
Kennungen in Backticks und gleich viele Schlüsselwörter nach RFC 2119."""

import re
from pathlib import Path

import pytest

from deputize.verify import NOTES, REASONS

ORDNER = Path(__file__).resolve().parent.parent / "spec"
DE = (ORDNER / "agent-mandate-1.md").read_text("utf-8")
EN = (ORDNER / "agent-mandate-1.en.md").read_text("utf-8")
FASSUNGEN = {"de": (DE, "Hinweise:"), "en": (EN, "Notes:")}
SCHLUESSELWORT = {
    "de": r"\b(MUSS|MÜSSEN|DARF NICHT|DÜRFEN NICHT|DARF|DÜRFEN|SOLL|SOLLEN|KANN|KÖNNEN)\b",
    "en": r"\b(MUST NOT|MUST|MAY|SHOULD)\b",
}


def _tabelle_gruende(spec: str) -> dict[str, str]:
    abschnitt = spec.split("## 8.")[1].split("## 9.")[0]
    gefunden: dict[str, str] = {}
    for zeile in abschnitt.splitlines():
        teile = [t.strip() for t in zeile.split("|")]
        if len(teile) < 4 or not teile[1].startswith("`"):
            continue
        for code in re.findall(r"`([a-z_]+)`", teile[1]):
            gefunden[code] = teile[2]
    return gefunden


@pytest.mark.parametrize("sprache", FASSUNGEN)
def test_jeder_grund_steht_mit_seiner_entscheidung_in_der_spezifikation(sprache):
    assert _tabelle_gruende(FASSUNGEN[sprache][0]) == REASONS


@pytest.mark.parametrize("sprache", FASSUNGEN)
def test_jeder_hinweis_steht_in_der_spezifikation(sprache):
    spec, marke = FASSUNGEN[sprache]
    zeile = next(z for z in spec.splitlines() if z.startswith(marke))
    assert set(re.findall(r"`([a-z_]+)`", zeile)) == set(NOTES)


def _abschnitte(spec: str) -> list[str]:
    return re.findall(r"^## (\d+)\.", spec, flags=re.M)


def test_gleiche_abschnitte():
    assert _abschnitte(DE) == _abschnitte(EN) == [str(i) for i in range(1, 12)]


def test_gleiche_kennungen_je_abschnitt():
    for nr in _abschnitte(DE):
        de = DE.split(f"## {nr}.")[1].split("\n## ")[0]
        en = EN.split(f"## {nr}.")[1].split("\n## ")[0]
        assert set(re.findall(r"`([^`]+)`", de)) == set(re.findall(r"`([^`]+)`", en)), nr


def test_gleich_viele_schluesselwoerter():
    def zahl(sprache: str) -> int:
        spec = FASSUNGEN[sprache][0].split("## 1.")[1]  # ohne die Erklärung der Wörter selbst
        return len(re.findall(SCHLUESSELWORT[sprache], spec))

    assert zahl("de") == zahl("en") > 10
