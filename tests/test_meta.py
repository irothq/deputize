# SPDX-License-Identifier: Apache-2.0
from datetime import UTC, date, datetime

import pytest
from hilfen import AGENT, AUD, MANDANT, NONCE, STELLE, T0, TAG, grundmandat
from pruefhilfen import trust

from deputize import PROFILE_VCT
from deputize.jose import Key
from deputize.scope import Action
from deputize.sdjwt import issue, issuer_payload, parse, present
from deputize.service import ControlError, LocalResolver, Mandatsstelle, control_token
from deputize.statuslist import read_list_token
from deputize.verify import Policy, verify

BASE = "https://mandatsstelle.example"
OPERATOR = Key.test_key("betreiber")
ELTERN = Key.test_key("elternteil")
BETREUER = Key.test_key("betreuer")
KIND_AGENT = Key.test_key("agent-kind")
REF = "key:muster-drehteile"
KIND = {"kind": "person", "id_ref": "pid:kind-0002", "lvl": "high"}
GEBURT = date(2009, 1, 15)


class Uhr:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def uhr():
    return Uhr(T0)


@pytest.fixture
def stelle(uhr, tmp_path):
    s = Mandatsstelle(
        str(tmp_path / "s.sqlite3"),
        STELLE,
        iss=BASE,
        base_url=BASE,
        operator_keys=[OPERATOR],
        clock=uhr,
    )
    s.register_principal(REF, MANDANT)
    return s


def _eigen(stelle, n=3):
    ids = []
    for i in range(n):
        c = grundmandat(exp=T0 + (80 + i) * TAG)
        for k in ("iss", "iat", "vct", "status"):
            c.pop(k)
        ids.append(stelle.issue(c))
    return ids


def _kind_mandat(meta_sd, holder=ELTERN, principal=KIND, **ueber):
    c = {
        "iss": "urn:jkt:" + holder.thumbprint(),
        "iat": T0,
        "exp": T0 + 30 * TAG,
        "vct": PROFILE_VCT,
        "kind": "mandate",
        "principal": principal,
        "agent": {"operator": "Lern-Agent"},
        "cnf": {"jwk": KIND_AGENT.public_jwk()},
        "scope": [
            {
                "action": "purchase.books",
                "counterparty": {"any": True},
                "limit": {"amount": "20", "currency": "EUR", "per": "month"},
            }
        ],
        "parent": parse(meta_sd).mandate_id,
        "depth_max": 0,
        **ueber,
    }
    return issue(c, holder)


def _pruefe(stelle, sd, chain, holder, uhr, action):
    vorlage = present(sd, holder_key=holder, aud=AUD, nonce=NONCE, iat=uhr.t)
    return verify(
        vorlage,
        chain=chain,
        aud=AUD,
        nonce=NONCE,
        action=action,
        policy=Policy(trust()),
        resolver=LocalResolver(stelle),
        now=uhr.t,
    )


BUCH = Action("purchase.books", "9.90", "EUR", {}, None)


def _op(op, uhr, key=OPERATOR, **felder):
    return control_token(op, key, iat=uhr.t, **felder)


def test_achtzehnter_geburtstag_auch_am_29_februar():
    from deputize.service import eighteenth_birthday

    def utc(j, m, t):
        return int(datetime(j, m, t, tzinfo=UTC).timestamp())

    assert eighteenth_birthday(date(2009, 1, 15)) == utc(2027, 1, 15)
    assert eighteenth_birthday(date(2008, 2, 29)) == utc(2026, 3, 1)


def test_minderjaehrig_bis_18_dann_von_selbst_erloschen(stelle, uhr):
    meta = stelle.issue_meta(
        mode="minor",
        role="parent",
        principal=KIND,
        holder_key=ELTERN,
        scope=[
            {
                "action": "purchase.*",
                "counterparty": {"any": True},
                "limit": {"amount": "50", "currency": "EUR", "per": "month"},
            }
        ],
        evidence_ref="geburtsurkunde:x",
        birthdate=GEBURT,
        exp=T0 + 400 * TAG,
    )
    achtzehn = int(datetime(2027, 1, 15, tzinfo=UTC).timestamp())
    assert issuer_payload(parse(meta))["exp"] == achtzehn  # min(400 Tage, 18. Geburtstag)
    km = _kind_mandat(meta)
    r = _pruefe(stelle, km, [meta], KIND_AGENT, uhr, BUCH)
    assert (r.decision, r.reasons) == ("allow", [])
    uhr.t = achtzehn  # simulierte Uhr: Geburtstag 00:00 UTC
    km2 = _kind_mandat(meta, iat=achtzehn - TAG, exp=achtzehn + 10 * TAG)
    r = _pruefe(stelle, km2, [meta], KIND_AGENT, uhr, BUCH)
    assert r.decision == "deny" and "expired" in r.reasons


def test_minor_ohne_geburtsdatum_wird_abgelehnt(stelle):
    with pytest.raises(ValueError):
        stelle.issue_meta(
            mode="minor",
            role="parent",
            principal=KIND,
            holder_key=ELTERN,
            scope=[{"action": "purchase.*", "counterparty": {"any": True}}],
            evidence_ref="x",
        )


def test_vormundschaft_setzt_alle_eigenen_mandate_in_einem_befehl_aus(stelle, uhr):
    eigene = _eigen(stelle, 3)
    betreuung = stelle.issue_meta(
        mode="guardianship",
        role="guardian",
        holder_key=BETREUER,
        principal=grundmandat()["principal"],
        exp=T0 + 365 * TAG,
        scope=[{"action": "procure.*", "counterparty": {"any": True}}],
        evidence_ref="amtsgericht:XVII-123/26",
    )
    antwort = stelle.control(
        _op("suspend_all", uhr, principal=REF, evidence_ref="amtsgericht:XVII-123/26")
    )
    assert antwort == {"principal": REF, "changed": 3, "capacity": "guardianship"}
    liste = read_list_token(
        stelle.status_list_token("1"), [STELLE], uri=f"{BASE}/statuslists/1", now=uhr.t
    )
    assert [liste.get(i) for i in range(4)] == [2, 2, 2, 0]  # drei eigene, Betreuung bleibt
    quote = Action(
        "procure.request-quote", None, None, {"classes": ["lieferantenliste:muster"]}, "email"
    )
    r = _pruefe(stelle, eigene[0], [], AGENT, uhr, quote)
    assert r.reasons == ["status_suspended"]
    # Der Betreuer stellt ein Untermandat aus; es gilt.
    vom_betreuer = issue(
        {
            "iss": "urn:jkt:" + BETREUER.thumbprint(),
            "iat": T0,
            "exp": T0 + 7 * TAG,
            "vct": PROFILE_VCT,
            "kind": "mandate",
            "principal": grundmandat()["principal"],
            "agent": {"operator": "Betreuungs-Agent"},
            "cnf": {"jwk": AGENT.public_jwk()},
            "scope": [{"action": "procure.request-quote", "counterparty": {"any": True}}],
            "parent": parse(betreuung).mandate_id,
            "depth_max": 0,
        },
        BETREUER,
    )
    r = _pruefe(stelle, vom_betreuer, [betreuung], AGENT, uhr, quote)
    assert (r.decision, r.reasons) == ("allow", [])


def test_ende_der_vormundschaft_setzt_nur_von_der_stelle_ausgesetzte_fort(stelle, uhr):
    eigene = _eigen(stelle, 2)
    selbst = parse(eigene[1]).mandate_id
    stelle.control(control_token("suspend", MANDANT, iat=uhr.t, mandate_id=selbst))
    assert (
        stelle.control(_op("suspend_all", uhr, principal=REF, evidence_ref="beleg"))["changed"] == 1
    )
    assert stelle.control(_op("resume_all", uhr, principal=REF, evidence_ref="beleg")) == {
        "principal": REF,
        "changed": 1,
        "capacity": "full",
    }
    assert stelle.status_of(parse(eigene[0]).mandate_id) == 0
    assert stelle.status_of(selbst) == 2  # vom Mandanten selbst ausgesetzt: bleibt


def test_tod_bringt_alles_zum_erloeschen_endgueltig(stelle, uhr):
    eigene = _eigen(stelle, 2)
    antwort = stelle.control(
        _op("extinguish_all", uhr, principal=REF, evidence_ref="sterbeurkunde:beleg")
    )
    assert antwort == {"principal": REF, "changed": 2, "capacity": "succession"}
    mid = parse(eigene[0]).mandate_id
    assert stelle.status_of(mid) == 3
    with pytest.raises(ControlError) as e:
        stelle.control(control_token("resume", MANDANT, iat=uhr.t, mandate_id=mid))
    assert e.value.code == "status_not_suspended_by_principal"
    assert stelle.control(_op("resume_all", uhr, principal=REF, evidence_ref="x"))["changed"] == 0


def test_sammelbefehle_nur_mit_beleg_und_nur_von_der_stelle(stelle, uhr, tmp_path):
    _eigen(stelle, 1)
    with pytest.raises(ControlError) as e:
        stelle.control(_op("suspend_all", uhr, principal=REF))
    assert e.value.code == "evidence_missing"
    with pytest.raises(ControlError) as e:
        stelle.control(_op("suspend_all", uhr, key=MANDANT, principal=REF, evidence_ref="b"))
    assert (e.value.code, e.value.http_status) == ("signature_invalid", 403)
    ohne = Mandatsstelle(str(tmp_path / "o.sqlite3"), STELLE, iss=BASE, base_url=BASE, clock=uhr)
    with pytest.raises(ControlError) as e:
        ohne.control(_op("extinguish_all", uhr, principal=REF, evidence_ref="b"))
    assert e.value.http_status == 403


def test_meta_fuer_minderjaehrige_braucht_keinen_eigenen_schluessel(stelle):
    meta = stelle.issue_meta(
        mode="minor",
        role="parent",
        principal=KIND,
        holder_key=ELTERN,
        scope=[{"action": "purchase.*", "counterparty": {"any": True}}],
        evidence_ref="geburtsurkunde:x",
        birthdate=GEBURT,
    )
    assert parse(meta).mandate_id
