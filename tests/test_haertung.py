# SPDX-License-Identifier: Apache-2.0
"""Härtung (spec § 2, Grenzen): fremde Eingaben bringen den Prüfer nie zum Absturz.

Untermandate signiert ein Agent – sein Inhalt ist fremde Eingabe, auch mit gültiger Signatur.
Die Zufallsproben sind fest gesät: gleiche Läufe, gleiche Ergebnisse.
"""

import json
import random
import sys
from pathlib import Path

import pytest

from deputize.jose import MAX_TIEFE, JoseError, b64e, json_laden
from deputize.pruefstand_adapter import pruefe
from deputize.schema import validate_claims
from deputize.scope import Action, Context
from deputize.sdjwt import issuer_payload, parse, resolve
from deputize.statuslist import DictResolver
from deputize.trust import TrustList
from deputize.verify import REASONS, Policy, verify

WURZEL = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WURZEL / "corpus"))
import erzeuge as E  # noqa: E402

FAELLE = [
    json.loads(p.read_text("utf-8"))
    for p in sorted((WURZEL / "corpus" / "agent-mandate-verify" / "faelle").glob("*.json"))
]
ENTSCHEIDUNGEN = {"allow", "escalate", "indeterminate", "deny"}


def _verschachtelt(ebenen: int):
    wert: object = 1
    for _ in range(ebenen - 1):
        wert = [wert]
    return wert


def test_json_grenze_genau_bei_max_tiefe():
    assert json_laden(json.dumps(_verschachtelt(MAX_TIEFE))) == _verschachtelt(MAX_TIEFE)
    with pytest.raises(JoseError) as e:
        json_laden(json.dumps(_verschachtelt(MAX_TIEFE + 1)))
    assert e.value.code == "malformed"


@pytest.mark.parametrize("roh", [b"[" * 200_000 + b"]" * 200_000, b"\xff\xfe", b"{", b""])
def test_json_laden_wirft_nur_malformed(roh):
    with pytest.raises(JoseError) as e:
        json_laden(roh)
    assert e.value.code == "malformed"


def test_tiefe_disclosure_ist_disclosure_invalid():
    fall = FAELLE[0]["eingabe"]
    jwt, *_ = fall["anfrage"]["presentation"].split("~")
    tief = b64e(json.dumps(["s", "x", _verschachtelt(40)]).encode())
    e = json.loads(json.dumps(fall))
    e["anfrage"]["presentation"] = f"{jwt}~{tief}~"
    # nicht referenziert wird vor dem Lesen erkannt; die Tiefe prüft resolve() direkt
    assert pruefe(e)["decision"] == "deny"
    with pytest.raises(JoseError) as fehler:
        resolve({"_sd": [__import__("deputize.jose").jose.sha256_b64(tief)]}, [tief])
    assert fehler.value.code == "disclosure_invalid"


def _mutiert(rnd: random.Random, s: str) -> str:
    z = list(s)
    i = rnd.randrange(len(z))
    art = rnd.randrange(5)
    if art == 0:
        z[i] = rnd.choice("Aa0-_.~=")
    elif art == 1:
        del z[i : i + rnd.randint(1, 20)]
    elif art == 2:
        z = z[:i]
    elif art == 3:
        z[i:i] = z[max(0, i - 50) : i]
    else:
        z[i:i] = "~"
    return "".join(z)


def test_bytefehler_in_vorlage_kette_und_status_nie_absturz_nie_allow():
    rnd = random.Random(20261112)
    for _ in range(400):
        fall = rnd.choice(FAELLE)
        e = json.loads(json.dumps(fall["eingabe"]))
        a, st = e["anfrage"], e["status"]
        ziele = [("p", None)] + [("k", j) for j in range(len(a["chain"]))]
        ziele += [("l", u) for u in st["lists"]] + [("s", u) for u in st["points"]]
        art, wo = rnd.choice(ziele)
        if art == "p":
            a["presentation"] = _mutiert(rnd, a["presentation"])
        elif art == "k":
            a["chain"][wo] = _mutiert(rnd, a["chain"][wo])
        else:
            tabelle = st["lists"] if art == "l" else st["points"]
            tabelle[wo] = _mutiert(rnd, tabelle[wo])
        out = pruefe(e)
        assert out["decision"] in ENTSCHEIDUNGEN and set(out["reasons"]) <= REASONS.keys()
        if fall["erwartet"]["decision"]["exakt"] != "allow":
            assert out["decision"] != "allow", (fall["id"], art)


def _fremd(rnd: random.Random, t: int = 0):
    flach = [None, True, 0, -1, 2**70, 1.5, "", "x" * 3000, "1e999", "NaN", "procure.*", "*"]
    if t >= 4 or rnd.random() < 0.5:
        return rnd.choice(flach)
    if rnd.random() < 0.5:
        return [_fremd(rnd, t + 1) for _ in range(rnd.randint(0, 3))]
    schluessel = ["action", "limit", "amount", "currency", "per", "channel", "counterparty", "x"]
    return {rnd.choice(schluessel): _fremd(rnd, t + 1) for _ in range(rnd.randint(0, 3))}


FELDER = ["iss", "iat", "exp", "nbf", "vct", "kind", "principal", "agent", "cnf", "scope"]
FELDER += ["constraints", "parent", "depth_max", "status", "valid_until", "meta"]


def test_feindliches_untermandat_mit_gueltiger_signatur():
    """Ein Agent signiert beliebigen Inhalt: nie Absturz, und Schemafehler enden immer in deny."""
    rnd = random.Random(5)
    wurzel = E.wurzel("haertung")
    policy = Policy(TrustList.from_dict(E.VERTRAUEN))
    status = DictResolver({E.URI: E.liste()}, {})
    abgelehnt = 0
    for _ in range(300):
        ueber = {rnd.choice(FELDER): _fremd(rnd) for _ in range(rnd.randint(1, 3))}
        ueber = {k: (0 if v is None else v) for k, v in ueber.items()}
        kind = E.unter("haertung", wurzel, E.AGENT, E.UNTER, **ueber)
        r = verify(
            E.vorlage(kind, E.UNTER),
            chain=[wurzel],
            aud=E.AUD,
            nonce=E.NONCE,
            action=Action.from_dict(rnd.choice([E.ANGEBOT, E.kauf("100"), E.kauf("4999.99")])),
            context=Context(),
            policy=policy,
            resolver=status,
            now=E.JETZT,
        )
        assert r.decision in ENTSCHEIDUNGEN and set(r.reasons) <= REASONS.keys()
        teile = parse(kind)
        if validate_claims(resolve(issuer_payload(teile), teile.disclosures)):
            assert r.decision == "deny", (ueber, r.reasons)
            abgelehnt += 1
    assert abgelehnt > 200  # die Probe erreicht wirklich kaputte Claims
