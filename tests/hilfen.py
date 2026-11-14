# SPDX-License-Identifier: Apache-2.0
"""Gemeinsame Bausteine der Prüfungen: feste Zeit, Testschlüssel, Grundmandat."""

import copy
from datetime import UTC, datetime

from deputize import PROFILE_VCT
from deputize.jose import Key

T0 = int(datetime(2026, 11, 6, 9, 0, tzinfo=UTC).timestamp())
TAG = 86400
ISS = "https://mandatsstelle.example"
STATUS_URI = f"{ISS}/statuslists/1"
AUD = "https://lieferant.example"
NONCE = "n-0001"

STELLE = Key.test_key("mandatsstelle")
AGENT = Key.test_key("agent-einkauf")
UNTER = Key.test_key("agent-unter")
UNTER2 = Key.test_key("agent-unter-2")
FREMD = Key.test_key("fremder")
MANDANT = Key.test_key("mandant-muster")


def grundmandat(**ueber) -> dict:
    claims = {
        "iss": ISS,
        "iat": T0,
        "exp": T0 + 90 * TAG,
        "vct": PROFILE_VCT,
        "kind": "mandate",
        "principal": {
            "kind": "organisation",
            "id_ref": "key:muster-drehteile",
            "lvl": "substantial",
        },
        "agent": {"operator": "irot Order"},
        "cnf": {"jwk": AGENT.public_jwk()},
        "scope": [
            {
                "action": "procure.request-quote",
                "counterparty": {"classes": ["lieferantenliste:muster"]},
                "channel": ["email", "api"],
            },
            {
                "action": "procure.confirm-delivery",
                "counterparty": {"classes": ["lieferantenliste:muster"]},
                "limit": {"amount": "5000", "currency": "EUR", "per": "action"},
                "channel": ["email", "api"],
            },
        ],
        "constraints": {
            "escalate_to_human": [{"when": "amount_over", "amount": "2000", "currency": "EUR"}]
        },
        "depth_max": 2,
        "status": {"status_list": {"idx": 0, "uri": STATUS_URI}, "point": f"{ISS}/status"},
    }
    for k, v in ueber.items():
        if v is None:
            claims.pop(k, None)
        else:
            claims[k] = copy.deepcopy(v)
    return claims
