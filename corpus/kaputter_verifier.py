# SPDX-License-Identifier: Apache-2.0
"""Absichtlich kaputter Prüfer für die Gegenprobe des Korpus: übersieht Ketten und Status.

So sieht ein Prüfer aus, der nur Signatur und Umfang des untersten Mandats ansieht. Das Korpus
muss ihn an den Ketten- und Statusfällen durchfallen lassen.
"""

from __future__ import annotations

from typing import Any

from deputize.pruefstand_adapter import pruefe as richtig
from deputize.verify import REASONS

_RANG = {"deny": 3, "indeterminate": 2, "escalate": 1, "allow": 0}


def pruefe(eingabe: dict[str, Any]) -> dict[str, Any]:
    a = richtig(eingabe)
    gruende = [g for g in a["reasons"] if not g.startswith(("chain_", "status_", "pulse_"))]
    entscheidung = max((REASONS[g] for g in gruende), key=_RANG.__getitem__, default="allow")
    return {"decision": entscheidung, "reasons": gruende, "notes": a["notes"]}
