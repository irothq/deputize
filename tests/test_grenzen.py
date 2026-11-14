# SPDX-License-Identifier: Apache-2.0
"""Grenzen des Projekts: keine Zahlungs- oder Transaktionswege, keine
Signatur von Dokumenten, kein Protokoll von Handlungen oder Adressen im Code."""

import re
from pathlib import Path

WURZEL = Path(__file__).resolve().parent.parent
CODE = [p for d in ("src", "ts/src") for p in (WURZEL / d).rglob("*") if p.suffix in {".py", ".ts"}]

VERBOTEN = [
    r"\biban\b",
    r"\bbic\b",
    r"payment_intent",
    r"\bcheckout\b",
    r"\bcapture_payment",
    r"\bcharge\(",
    r"\btransfer_funds",
    r"\bstripe\b",
    r"\bsepa\b",
    r"sign_document",
    r"\bpades\b",
    r"\bxades\b",
    r"\bcades\b",
    r"qualified_signature",
    r"remote_addr",
    r"client_address\[",
    r"x-forwarded-for",
]


def test_kein_zahlungs_signatur_oder_adressweg_im_code():
    treffer = []
    for p in CODE:
        text = p.read_text("utf-8").lower()
        for muster in VERBOTEN:
            if re.search(muster, text):
                treffer.append(f"{p.relative_to(WURZEL)}: {muster}")
    assert treffer == []


def test_es_gibt_genug_code_zum_durchsuchen():
    assert len(CODE) >= 15
