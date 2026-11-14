# SPDX-License-Identifier: Apache-2.0
"""Bausteine für Prüfer-Tests: Statusquelle, Untermandat, Prüfaufruf."""

from hilfen import AGENT, AUD, ISS, NONCE, STATUS_URI, STELLE, T0, TAG, grundmandat

from deputize import PROFILE_VCT
from deputize.issuer import issue_mandate
from deputize.jose import Key
from deputize.scope import Action, Context
from deputize.sdjwt import issue, parse, present
from deputize.statuslist import DictResolver, StatusList, make_list_token
from deputize.trust import TrustList
from deputize.verify import Policy, verify


def trust() -> TrustList:
    t = TrustList()
    t.add(ISS, STELLE)
    return t


def resolver(werte: dict[int, int] | None = None, iat: int = T0) -> DictResolver:
    liste = StatusList.empty(64)
    for idx, wert in (werte or {}).items():
        liste.set(idx, wert)
    return DictResolver({STATUS_URI: make_list_token(liste, STATUS_URI, STELLE, iat=iat)})


def wurzel(**ueber) -> str:
    return issue_mandate(grundmandat(**ueber), STELLE)


def unter(eltern_sd: str, eltern_key: Key, kind_key: Key, signer: Key | None = None, **ueber):
    claims = {
        "iss": "urn:jkt:" + eltern_key.thumbprint(),
        "iat": T0 + 60,
        "exp": T0 + 7 * TAG,
        "vct": PROFILE_VCT,
        "kind": "mandate",
        "principal": grundmandat()["principal"],
        "agent": {"operator": "Unteragent"},
        "cnf": {"jwk": kind_key.public_jwk()},
        "scope": [
            {
                "action": "procure.request-quote",
                "counterparty": {"classes": ["lieferantenliste:muster"]},
                "channel": ["email"],
            }
        ],
        "constraints": grundmandat()["constraints"],
        "parent": parse(eltern_sd).mandate_id,
        "depth_max": 0,
    }
    for k, v in ueber.items():
        if v is None:
            claims.pop(k, None)
        else:
            claims[k] = v
    return issue(claims, signer or eltern_key)


def anfrage(name="procure.request-quote", **kw) -> Action:
    kw.setdefault("counterparty", {"classes": ["lieferantenliste:muster"]})
    kw.setdefault("channel", "email")
    return Action(name=name, **kw)


def pruefe(
    sd: str,
    *,
    chain=(),
    holder: Key = AGENT,
    action: Action | None = None,
    context: Context | None = None,
    now: int = T0 + 120,
    policy: Policy | None = None,
    status=None,
    kb_iat: int | None = None,
):
    vorlage = present(sd, holder_key=holder, aud=AUD, nonce=NONCE, iat=kb_iat or now - 5)
    return verify(
        vorlage,
        chain=list(chain),
        aud=AUD,
        nonce=NONCE,
        action=action or anfrage(),
        context=context,
        policy=policy or Policy(trust()),
        resolver=status or resolver(iat=now - 10),
        now=now,
    )
