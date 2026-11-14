# SPDX-License-Identifier: Apache-2.0
import time

import pytest
from hilfen import AGENT, AUD, FREMD, MANDANT, NONCE, STELLE, T0, TAG, grundmandat
from pruefhilfen import anfrage, trust

from deputize.jose import Key
from deputize.sdjwt import parse, present
from deputize.service import ControlError, LocalResolver, Mandatsstelle, control_token
from deputize.statuslist import DictResolver
from deputize.verify import Policy, verify

BASE = "https://mandatsstelle.example"
REF = "key:muster-drehteile"
OPERATOR = Key.test_key("betreiber")


class Uhr:
    def __init__(self, t: int):
        self.t = t

    def __call__(self) -> int:
        return self.t


@pytest.fixture
def uhr():
    return Uhr(T0)


@pytest.fixture
def stelle(uhr, tmp_path):
    s = Mandatsstelle(
        str(tmp_path / "stelle.sqlite3"),
        STELLE,
        iss=BASE,
        base_url=BASE,
        operator_keys=[OPERATOR],
        list_size=16,
        clock=uhr,
    )
    s.register_principal(REF, MANDANT)
    return s


def _claims(**ueber):
    c = grundmandat(**ueber)
    for k in ("iss", "iat", "vct", "status"):
        c.pop(k)
    return c


def _pruefe(stelle, sd, uhr, resolver=None, action=None):
    vorlage = present(sd, holder_key=AGENT, aud=AUD, nonce=NONCE, iat=uhr.t)
    return verify(
        vorlage,
        aud=AUD,
        nonce=NONCE,
        action=action or anfrage(),
        policy=Policy(trust()),
        resolver=resolver or LocalResolver(stelle),
        now=uhr.t,
    )


def _ctl(op, key=MANDANT, uhr=None, **felder):
    return control_token(op, key, iat=uhr.t if uhr else T0, **felder)


def test_ausgestelltes_mandat_ist_gueltig_und_hat_statusplatz(stelle, uhr):
    sd = stelle.issue(_claims())
    claims = parse(sd)
    r = _pruefe(stelle, sd, uhr)
    assert (r.decision, r.reasons) == ("allow", [])
    assert stelle.status_of(claims.mandate_id) == 0


def test_unbekannter_mandant_bekommt_kein_mandat(stelle):
    anderer = {"kind": "person", "id_ref": "pid:niemand-0001", "lvl": "high"}
    with pytest.raises(ControlError) as e:
        stelle.issue(_claims(principal=anderer))
    assert e.value.code == "principal_unknown"


def test_widerruf_wirkt_in_der_punktabfrage_sofort(stelle, uhr):
    sd = stelle.issue(_claims(constraints={"requires_fresh_pulse_s": TAG}))
    mid = parse(sd).mandate_id
    start = time.monotonic()
    assert stelle.control(_ctl("revoke", uhr=uhr, mandate_id=mid)) == {
        "mandate_id": mid,
        "status": "revoked",
    }
    r = _pruefe(stelle, sd, uhr)
    dauer = time.monotonic() - start
    assert r.reasons == ["status_revoked"] and r.decision == "deny"
    assert dauer < 60, f"Widerruf brauchte {dauer:.3f} s"


def test_zwischengespeicherte_liste_gilt_bis_ttl_dann_unbestimmt(stelle, uhr):
    sd = stelle.issue(_claims())
    mid = parse(sd).mandate_id
    uri = parse_status_uri(sd)
    alt = DictResolver({uri: stelle.status_list_token(uri.rsplit("/", 1)[1])})
    stelle.control(_ctl("revoke", uhr=uhr, mandate_id=mid))
    uhr.t += 10
    assert _pruefe(stelle, sd, uhr, resolver=alt).decision == "allow"  # Zwischenspeicher-Fenster
    assert _pruefe(stelle, sd, uhr).reasons == ["status_revoked"]  # frische Liste
    uhr.t = T0 + 3600
    r = _pruefe(stelle, sd, uhr, resolver=alt)
    assert (r.decision, r.reasons) == ("indeterminate", ["status_stale"])


def parse_status_uri(sd):
    from deputize.sdjwt import issuer_payload

    return issuer_payload(parse(sd))["status"]["status_list"]["uri"]


def test_aussetzen_fortsetzen_widerruf_ist_endgueltig(stelle, uhr):
    mid = parse(stelle.issue(_claims())).mandate_id
    assert stelle.control(_ctl("suspend", uhr=uhr, mandate_id=mid))["status"] == "suspended"
    assert stelle.control(_ctl("resume", uhr=uhr, mandate_id=mid))["status"] == "valid"
    stelle.control(_ctl("revoke", uhr=uhr, mandate_id=mid))
    for op in ("resume", "revoke", "suspend"):
        with pytest.raises(ControlError) as e:
            stelle.control(_ctl(op, uhr=uhr, mandate_id=mid))
        assert e.value.code in {
            "status_final",
            "status_not_valid",
            "status_not_suspended_by_principal",
        }


def test_ausgesetzt_fuehrt_zu_deny(stelle, uhr):
    sd = stelle.issue(_claims())
    stelle.control(_ctl("suspend", uhr=uhr, mandate_id=parse(sd).mandate_id))
    assert _pruefe(stelle, sd, uhr).reasons == ["status_suspended"]


def test_steuernachricht_fremd_wiederholt_oder_alt(stelle, uhr):
    mid = parse(stelle.issue(_claims())).mandate_id
    with pytest.raises(ControlError) as e:
        stelle.control(_ctl("revoke", key=FREMD, uhr=uhr, mandate_id=mid))
    assert (e.value.code, e.value.http_status) == ("signature_invalid", 403)
    nachricht = _ctl("suspend", uhr=uhr, mandate_id=mid, jti="einmal-0001")
    stelle.control(nachricht)
    with pytest.raises(ControlError) as e:
        stelle.control(nachricht)
    assert e.value.code == "replay"
    with pytest.raises(ControlError) as e:
        stelle.control(control_token("resume", MANDANT, iat=uhr.t - 301, mandate_id=mid))
    assert e.value.code == "control_stale"
    with pytest.raises(ControlError) as e:
        stelle.control(_ctl("revoke", uhr=uhr, mandate_id="am:sha256:" + "B" * 43))
    assert (e.value.code, e.value.http_status) == ("mandate_unknown", 404)
    with pytest.raises(ControlError) as e:
        stelle.control(_ctl("zaubern", uhr=uhr))
    assert e.value.code == "op_unknown"


def test_puls_24_stunden_gut_25_stunden_eskalation(stelle, uhr):
    sd = stelle.issue(_claims(constraints={"requires_fresh_pulse_s": TAG}))
    stelle.control(_ctl("pulse", uhr=uhr, principal=REF))
    uhr.t += TAG
    r = _pruefe(stelle, sd, uhr)
    assert (r.decision, r.capacity) == ("allow", "full")
    uhr.t += 3600
    r = _pruefe(stelle, sd, uhr)
    assert (r.decision, r.reasons) == ("escalate", ["pulse_stale"])
    stelle.control(_ctl("pulse", uhr=uhr, principal=REF))
    assert _pruefe(stelle, sd, uhr).decision == "allow"


def test_puls_ohne_punktabfrage_ist_unbestimmt(stelle, uhr):
    sd = stelle.issue(_claims(constraints={"requires_fresh_pulse_s": TAG}))
    uri = parse_status_uri(sd)
    nur_liste = DictResolver({uri: stelle.status_list_token(uri.rsplit("/", 1)[1])})
    r = _pruefe(stelle, sd, uhr, resolver=nur_liste)
    assert (r.decision, r.reasons) == ("indeterminate", ["status_unavailable"])


def test_liste_von_fremder_stelle_oder_nicht_erreichbar(stelle, uhr):
    sd = stelle.issue(_claims())
    uri = parse_status_uri(sd)
    from deputize.statuslist import StatusList, make_list_token

    fremd = DictResolver({uri: make_list_token(StatusList.empty(16), uri, FREMD, iat=uhr.t)})
    assert _pruefe(stelle, sd, uhr, resolver=fremd).reasons == ["status_unavailable"]
    assert _pruefe(stelle, sd, uhr, resolver=DictResolver()).reasons == ["status_unavailable"]
    kurz = DictResolver({uri: make_list_token(StatusList.empty(0), uri, STELLE, iat=uhr.t)})
    assert _pruefe(stelle, sd, uhr, resolver=kurz).reasons == ["status_unavailable"]


def test_wurzel_ohne_status_wird_abgelehnt(uhr):
    from deputize.issuer import issue_mandate
    from pruefhilfen import resolver

    sd = issue_mandate(grundmandat(status=None), STELLE)
    vorlage = present(sd, holder_key=AGENT, aud=AUD, nonce=NONCE, iat=uhr.t)
    r = verify(
        vorlage,
        aud=AUD,
        nonce=NONCE,
        action=anfrage(),
        policy=Policy(trust()),
        resolver=resolver(iat=uhr.t),
        now=uhr.t,
    )
    assert r.reasons == ["status_missing"]


def test_neue_liste_wenn_die_alte_voll_ist(stelle):
    uris = {parse_status_uri(stelle.issue(_claims())) for _ in range(17)}
    assert uris == {f"{BASE}/statuslists/1", f"{BASE}/statuslists/2"}


def test_stelle_speichert_keine_handlungen_und_keine_klardaten(stelle, uhr):
    sd = stelle.issue(_claims())
    _pruefe(stelle, sd, uhr)
    spalten = {
        tabelle: [r[1] for r in stelle.db.execute(f"PRAGMA table_info({tabelle})")]
        for (tabelle,) in stelle.db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert spalten == {
        "lists": ["name", "bits", "data", "next_idx"],
        "mandates": [
            "mandate_id",
            "list_name",
            "idx",
            "principal_ref",
            "kind",
            "mode",
            "exp",
            "suspended_by",
        ],
        "principals": ["id_ref", "jwk", "last_confirmed", "capacity"],
        "seen_jti": ["jti", "exp"],
    }
