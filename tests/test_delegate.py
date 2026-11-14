# SPDX-License-Identifier: Apache-2.0
"""Ketten als Delegate SD-JWT (spec § 11): Zerlegen, Bindung, gleiche Regeln wie `chain[]`."""

import json
import random
import sys
from pathlib import Path

import pytest

from deputize.delegate import delegieren, glied_claims, ist_delegiert, vorlegen, zerlegen
from deputize.jose import JoseError
from deputize.pruefstand_adapter import pruefe
from deputize.sdjwt import mandate_id
from deputize.verify import REASONS

WURZEL = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WURZEL / "corpus"))
import erzeuge as E  # noqa: E402

FAELLE = [
    json.loads(p.read_text("utf-8"))
    for p in sorted((WURZEL / "corpus" / "agent-mandate-verify" / "faelle").glob("*.json"))
]
DSD = [f for f in FAELLE if "dsd-jwt" in f["tags"]]


def _kind(key=E.UNTER, **ueber) -> dict:
    c = {
        "iat": E.T0 + 60,
        "exp": E.T0 + 7 * E.TAG,
        "vct": "urn:agent-mandate:1",
        "kind": "mandate",
        "principal": E.PRINCIPAL,
        "agent": {"operator": "Unteragent"},
        "cnf": {"jwk": key.public_jwk()},
        "scope": [
            {"action": "procure.request-quote", "counterparty": E.LIEFERANTEN, "channel": ["email"]}
        ],
        "constraints": {
            "escalate_to_human": [{"when": "amount_over", "amount": "2000", "currency": "EUR"}]
        },
        "depth_max": 0,
    }
    c.update(ueber)
    return c


def test_korpus_hat_dsd_faelle_fuer_jeden_ausgang():
    entscheidungen = {f["erwartet"]["decision"]["exakt"] for f in DSD}
    assert len(DSD) >= 12 and {"allow", "deny"} <= entscheidungen


def test_zerlegen_und_bindung():
    r = E.wurzel("t")
    d = delegieren(r, _kind(), E.AGENT, iat=E.T0 + 60)
    assert ist_delegiert(d) and not ist_delegiert(r)
    wurzel, glied = zerlegen(vorlegen(d, E.UNTER, aud="a", nonce="n", iat=E.T0))
    assert wurzel.without_kb() == r and glied.kb_jwt is not None
    assert glied_claims(glied, wurzel)["cnf"]["jwk"] == E.UNTER.public_jwk()
    assert mandate_id(glied.issuer_jwt) != mandate_id(wurzel.issuer_jwt)


def test_offenlegbare_claims_im_untermandat():
    d = delegieren(E.wurzel("t"), _kind(), E.AGENT, iat=E.T0 + 60, disclosable=["principal"])
    wurzel, glied = zerlegen(d)
    assert glied_claims(glied, wurzel)["principal"] == E.PRINCIPAL
    with pytest.raises(ValueError):
        delegieren(E.wurzel("t"), _kind(), E.AGENT, iat=E.T0, disclosable=["cnf"])


@pytest.mark.parametrize("text", ["a~~~b", "~~x~", "a~~", "jwt~"])
def test_zerlegen_lehnt_leere_glieder_ab(text):
    with pytest.raises(JoseError):
        zerlegen(text)


def test_delegieren_verlangt_vorlage_ohne_kb():
    with pytest.raises(ValueError):
        delegieren(E.vorlage(E.wurzel("t")), _kind(), E.AGENT, iat=E.T0)


def test_kette_meldet_alle_kennungen():
    from deputize.scope import Action, Context
    from deputize.statuslist import DictResolver
    from deputize.trust import TrustList
    from deputize.verify import Policy, verify

    r = E.wurzel("t")
    d = delegieren(r, _kind(depth_max=1), E.AGENT, iat=E.T0 + 60)
    d = delegieren(d, _kind(E.UNTER2), E.UNTER, iat=E.T0 + 60)
    ergebnis = verify(
        vorlegen(d, E.UNTER2, aud=E.AUD, nonce=E.NONCE, iat=E.JETZT - 5),
        aud=E.AUD,
        nonce=E.NONCE,
        action=Action.from_dict(E.ANGEBOT),
        context=Context(),
        policy=Policy(TrustList.from_dict(E.VERTRAUEN)),
        resolver=DictResolver({E.URI: E.liste()}, {}),
        now=E.JETZT,
    )
    assert ergebnis.decision == "allow", ergebnis.details
    assert len(ergebnis.chain_ids) == 3 and ergebnis.chain_ids[-1] == mandate_id(r.split("~")[0])


def test_bytefehler_in_dsd_vorlagen_nie_absturz_nie_allow():
    rnd = random.Random(1112)
    for _ in range(300):
        fall = rnd.choice(DSD)
        e = json.loads(json.dumps(fall["eingabe"]))
        v = list(e["anfrage"]["presentation"])
        i = rnd.randrange(len(v))
        if rnd.random() < 0.5:
            v[i] = rnd.choice("Aa0-_~")
        else:
            del v[i : i + rnd.randint(1, 30)]
        e["anfrage"]["presentation"] = "".join(v)
        out = pruefe(e)
        assert set(out["reasons"]) <= REASONS.keys()
        if fall["erwartet"]["decision"]["exakt"] != "allow":
            assert out["decision"] != "allow", fall["id"]
