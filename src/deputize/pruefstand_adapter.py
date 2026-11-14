# SPDX-License-Identifier: Apache-2.0
"""Adapter `lokal` für den Runner von irot Prüfstand: eingabe → ausgabe.

Aufruf im Runner:
    pruefstand pruefe corpus/agent-mandate-verify --adapter lokal \\
        --ziel deputize.pruefstand_adapter:pruefe --mindeststatus entwurf

Der Runner schickt `{"eingabe": …, "dateien"?: …}`; die bloße Eingabe geht auch (Tests, TS-Port).
"""

from __future__ import annotations

from typing import Any

from .scope import Action, Context
from .statuslist import DictResolver
from .trust import TrustList
from .verify import Policy, verify

_POLICY_FELDER = (
    "kb_max_age_s",
    "skew_s",
    "max_lifetime_s",
    "max_unstatused_child_lifetime_s",
    "point_max_age_s",
    "require_root_status",
)


def pruefe(eingabe: dict[str, Any]) -> dict[str, Any]:
    if "anfrage" not in eingabe and isinstance(eingabe.get("eingabe"), dict):
        eingabe = eingabe["eingabe"]
    anfrage = eingabe["anfrage"]
    policy = Policy(
        TrustList.from_dict(eingabe["vertrauen"]),
        **{k: v for k, v in (eingabe.get("policy") or {}).items() if k in _POLICY_FELDER},
    )
    status = eingabe.get("status") or {}
    r = verify(
        anfrage["presentation"],
        chain=anfrage.get("chain") or [],
        aud=anfrage["aud"],
        nonce=anfrage["nonce"],
        action=Action.from_dict(anfrage["action"]),
        context=Context.from_dict(anfrage.get("context")),
        policy=policy,
        resolver=DictResolver(status.get("lists"), status.get("points")),
        now=eingabe["jetzt"],
    )
    return {"decision": r.decision, "reasons": r.reasons, "notes": r.notes}
