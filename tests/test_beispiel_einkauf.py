# SPDX-License-Identifier: Apache-2.0
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "beispiele"))
import einkauf_lieferant


def test_beispiel_zeit_ist_der_6_november():
    assert int(datetime(2026, 11, 6, 9, 0, tzinfo=UTC).timestamp()) == einkauf_lieferant.T0


def test_einkaufsagent_beim_lieferanten(tmp_path):
    assert einkauf_lieferant.ablauf(str(tmp_path / "s.sqlite3")) == [
        "procure.request-quote: allow",
        "procure.confirm-delivery 3000 EUR: escalate (escalation_required)",
        "procure.cancel-order: deny (action_not_in_scope)",
        "— Inhaber widerruft —",
        "procure.request-quote: deny (status_revoked)",
    ]
