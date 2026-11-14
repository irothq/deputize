# SPDX-License-Identifier: Apache-2.0
import copy
import json
import sys
from pathlib import Path

import pytest

from deputize.jose import Key, verify_jws
from deputize.schema import validate_claims
from deputize.sdjwt import parse, resolve

WURZEL = Path(__file__).resolve().parent.parent
BEISPIELE = WURZEL / "spec" / "examples"
sys.path.insert(0, str(WURZEL / "werkzeug"))
import beispiele  # noqa: E402

GUELTIG = sorted((BEISPIELE / "gueltig").glob("*.json"))
REGELN = json.loads((BEISPIELE / "ungueltig.json").read_text("utf-8"))


def _laden(nummer: str) -> dict:
    (datei,) = [p for p in GUELTIG if p.name.startswith(nummer)]
    return json.loads(datei.read_text("utf-8"))["claims"]


def _aendern(claims: dict, schritte: list) -> dict:
    neu = copy.deepcopy(claims)
    for op, pfad, *wert in schritte:
        *weg, letzt = [int(t) if t.isdigit() else t for t in pfad.strip("/").split("/")]
        ziel = neu
        for t in weg:
            ziel = ziel[t]
        if op == "del":
            del ziel[letzt]
        else:
            ziel[letzt] = wert[0]
    return neu


def test_beispiele_sind_aktuell():
    erwartet = beispiele.dateien()
    auf_platte = {
        str(p.relative_to(BEISPIELE)): p.read_text("utf-8") for p in BEISPIELE.rglob("*.json")
    }
    assert auf_platte == erwartet, "werkzeug/beispiele.py erneut ausführen"


def test_mindestens_sechs_gueltige_beispiele():
    assert len(GUELTIG) >= 6


@pytest.mark.parametrize("datei", GUELTIG, ids=lambda p: p.stem)
def test_gueltiges_beispiel_besteht_schema(datei):
    assert validate_claims(json.loads(datei.read_text("utf-8"))["claims"]) == []


@pytest.mark.parametrize("datei", GUELTIG, ids=lambda p: p.stem)
def test_sd_jwt_des_beispiels_ergibt_seine_claims(datei):
    inhalt = json.loads(datei.read_text("utf-8"))
    sd = parse(inhalt["sd_jwt"])
    aussteller = "agent-einkauf" if datei.name.startswith("05") else "mandatsstelle"
    jws = verify_jws(sd.issuer_jwt, Key.test_key(aussteller))
    assert resolve(jws.payload, sd.disclosures) == inhalt["claims"]


@pytest.mark.parametrize("regel", REGELN, ids=lambda r: r["regel"])
def test_ungueltiges_beispiel_wird_mit_seiner_regel_abgelehnt(regel):
    basis = _laden(regel["basis"])
    assert validate_claims(basis) == []
    fehler = validate_claims(_aendern(basis, regel["aenderung"]))
    gefunden = {(f.code, f.pfad) for f in fehler}
    assert (regel["erwartet"]["code"], regel["erwartet"]["pfad"]) in gefunden, gefunden


def test_jede_regel_hat_einen_eigenen_namen():
    namen = [r["regel"] for r in REGELN]
    assert len(namen) == len(set(namen)) >= 30


def _pruefe_beispiel(nummer, schluessel, name, **aktion):
    """Prüft ein Beispiel-Mandat wirklich (Vertrauen, Status, Vorlage), nicht nur das Schema."""
    from deputize.jose import Key
    from deputize.scope import Action, Context
    from deputize.sdjwt import present
    from deputize.statuslist import DictResolver, StatusList, make_list_token
    from deputize.trust import TrustList
    from deputize.verify import Policy, verify

    (datei,) = [p for p in GUELTIG if p.name.startswith(nummer)]
    sd = json.loads(datei.read_text("utf-8"))["sd_jwt"]
    stelle = Key.test_key("mandatsstelle")
    jetzt = beispiele.T0 + 3600
    uri = f"{beispiele.ISS}/statuslists/1"
    trust = TrustList()
    trust.add(beispiele.ISS, stelle)
    liste = make_list_token(StatusList.empty(64), uri, stelle, iat=jetzt - 10)
    vorlage = present(
        sd, holder_key=Key.test_key(schluessel), aud="https://x.example", nonce="n", iat=jetzt - 5
    )
    return verify(
        vorlage,
        aud="https://x.example",
        nonce="n",
        action=Action(name=name, **aktion),
        context=Context(spent_in_period="0", actions_used=0, counterparty_known=True),
        policy=Policy(trust),
        resolver=DictResolver({uri: liste}),
        now=jetzt,
    )


@pytest.mark.parametrize(
    ("betrag", "entscheidung", "gruende"),
    [
        ("120", "allow", []),
        ("200", "escalate", ["escalation_required"]),
        ("300", "escalate", ["escalation_required"]),
        ("900", "escalate", ["escalation_required"]),  # über 300 € je Teil, aber im Monatsrahmen
        ("1000.01", "deny", ["limit_exceeded", "escalation_required"]),
    ],
)
def test_beispiel_instandhaltung_tut_was_es_verspricht(betrag, entscheidung, gruende):
    r = _pruefe_beispiel(
        "08",
        "agent-instandhaltung",
        "procure.order-spare-part",
        amount=betrag,
        currency="EUR",
        counterparty={"classes": ["lieferantenliste:muster"]},
        channel="api",
    )
    assert (r.decision, r.reasons) == (entscheidung, gruende)


@pytest.mark.parametrize(
    ("gegenpartei", "kanal", "entscheidung", "gruende"),
    [
        ({"id": "spedition-nord"}, "api", "allow", []),
        ({"id": "spedition-nord"}, "email", "deny", ["channel_not_allowed"]),
        ({"id": "andere-spedition"}, "api", "deny", ["counterparty_not_allowed"]),
    ],
)
def test_beispiel_spedition_tut_was_es_verspricht(gegenpartei, kanal, entscheidung, gruende):
    r = _pruefe_beispiel(
        "09",
        "agent-versand",
        "logistics.book-pickup",
        amount="120",
        currency="EUR",
        counterparty=gegenpartei,
        channel=kanal,
    )
    assert (r.decision, r.reasons) == (entscheidung, gruende)
