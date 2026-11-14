# SPDX-License-Identifier: Apache-2.0
import json

import pytest
from hilfen import AGENT, AUD, FREMD, ISS, NONCE, STELLE, T0, grundmandat

from deputize.issuer import UngueltigesMandat, issue_mandate
from deputize.jose import JoseError, Key, b64d, b64e, jwk_thumbprint, verify_jws
from deputize.sdjwt import mandate_id, parse, present, resolve, verify_kb
from deputize.trust import TrustList


def _vorlage(**kw):
    sd = issue_mandate(grundmandat(), STELLE)
    return sd, present(sd, holder_key=AGENT, aud=AUD, nonce=NONCE, iat=T0 + 10, **kw)


def _kb(text, key=AGENT, aud=AUD, nonce=NONCE, now=T0 + 20):
    verify_kb(parse(text), key, aud=aud, nonce=nonce, now=now, max_age_s=300, skew_s=60)


def test_rundlauf_ausstellen_vorlegen_pruefen():
    sd, vorlage = _vorlage()
    teile = parse(vorlage)
    trust = TrustList()
    trust.add(ISS, STELLE)
    jws = verify_jws(teile.issuer_jwt, trust.keys_for(ISS)[0])
    claims = resolve(jws.payload, teile.disclosures)
    assert claims == grundmandat()
    _kb(vorlage)
    assert teile.mandate_id == mandate_id(parse(sd).issuer_jwt)


def test_principal_ist_offenlegbar_und_fehlt_ohne_disclosure():
    _, vorlage = _vorlage(keep=[])
    teile = parse(vorlage)
    claims = resolve(verify_jws(teile.issuer_jwt, STELLE).payload, teile.disclosures)
    assert "principal" not in claims
    assert "principal" not in json.dumps(verify_jws(teile.issuer_jwt, STELLE).payload)
    _kb(vorlage)


def test_ein_byte_im_aussteller_jwt_geaendert_wird_abgelehnt():
    _, vorlage = _vorlage()
    jwt, _rest = vorlage.split("~", 1)
    kopf, inhalt, sig = jwt.split(".")
    roh = bytearray(b64d(inhalt))
    roh[5] ^= 0x01
    with pytest.raises(JoseError) as e:
        verify_jws(f"{kopf}.{b64e(bytes(roh))}.{sig}", STELLE)
    assert e.value.code in {"signature_invalid", "malformed"}


def test_signatur_eines_fremden_ausstellers_wird_abgelehnt():
    sd = issue_mandate(grundmandat(), FREMD)
    with pytest.raises(JoseError) as e:
        verify_jws(parse(sd).issuer_jwt, STELLE)
    assert e.value.code == "signature_invalid"


def test_falscher_agentenschluessel_im_kb():
    sd = issue_mandate(grundmandat(), STELLE)
    vorlage = present(sd, holder_key=FREMD, aud=AUD, nonce=NONCE, iat=T0 + 10)
    with pytest.raises(JoseError) as e:
        _kb(vorlage)
    assert e.value.code == "holder_binding_invalid"


def test_kb_fehlt():
    sd = issue_mandate(grundmandat(), STELLE)
    with pytest.raises(JoseError) as e:
        _kb(present(sd, holder_key=None))
    assert e.value.code == "holder_binding_missing"


@pytest.mark.parametrize(
    ("aenderung", "code"),
    [
        ({"aud": "https://anderer.example"}, "kb_aud_mismatch"),
        ({"nonce": "n-alt"}, "kb_nonce_mismatch"),
        ({"now": T0 + 10 + 301}, "kb_stale"),
        ({"now": T0 + 10 - 61}, "kb_stale"),
    ],
)
def test_kb_bindung_an_gegenpartei_nonce_und_zeit(aenderung, code):
    _, vorlage = _vorlage()
    with pytest.raises(JoseError) as e:
        _kb(vorlage, **aenderung)
    assert e.value.code == code


def test_disclosure_nach_dem_kb_entfernt_bricht_sd_hash():
    _, vorlage = _vorlage()
    teile = parse(vorlage)
    ohne = "~".join([teile.issuer_jwt]) + "~" + teile.kb_jwt
    with pytest.raises(JoseError) as e:
        _kb(ohne)
    assert e.value.code == "sd_hash_mismatch"


def test_untergeschobene_disclosure_ist_nicht_referenziert():
    _, vorlage = _vorlage()
    teile = parse(vorlage)
    fremd = b64e(json.dumps(["salz", "agent", {"operator": "Fremd"}]).encode())
    with pytest.raises(JoseError) as e:
        resolve(verify_jws(teile.issuer_jwt, STELLE).payload, [*teile.disclosures, fremd])
    assert e.value.code == "disclosure_unreferenced"


def test_doppelte_disclosure():
    _, vorlage = _vorlage()
    teile = parse(vorlage)
    with pytest.raises(JoseError) as e:
        resolve(verify_jws(teile.issuer_jwt, STELLE).payload, [teile.disclosures[0]] * 2)
    assert e.value.code == "disclosure_duplicate"


def test_ungueltige_claims_werden_nicht_signiert():
    with pytest.raises(UngueltigesMandat) as e:
        issue_mandate(grundmandat(scope=[]), STELLE)
    assert e.value.fehler[0].code == "schema_invalid"


def test_status_und_cnf_sind_nie_offenlegbar():
    with pytest.raises(ValueError):
        issue_mandate(grundmandat(), STELLE, disclosable=("status",))


def test_anderer_algorithmus_im_kopf_wird_abgelehnt():
    sd = issue_mandate(grundmandat(), STELLE)
    _, inhalt, sig = parse(sd).issuer_jwt.split(".")
    kopf = b64e(json.dumps({"alg": "none", "typ": "dc+sd-jwt"}).encode())
    with pytest.raises(JoseError) as e:
        verify_jws(f"{kopf}.{inhalt}.{sig}", STELLE)
    assert e.value.code == "alg_unsupported"


def test_thumbprint_nach_rfc7638_beispiel():
    # Beispielschlüssel aus RFC 7638 ist RSA; hier die gleiche Regel an einem festen EC-Schlüssel:
    # Reihenfolge crv, kty, x, y, ohne Leerzeichen. Erwartung unabhängig nachgerechnet mit hashlib.
    import hashlib

    jwk = Key.test_key("fest").public_jwk()
    kanon = '{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}'.format(jwk["x"], jwk["y"])
    erwartet = b64e(hashlib.sha256(kanon.encode()).digest())
    assert jwk_thumbprint({**jwk, "use": "sig"}) == erwartet
