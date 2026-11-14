# SPDX-License-Identifier: Apache-2.0
import pytest
from hilfen import FREMD, STATUS_URI, STELLE, T0

from deputize.jose import JoseError
from deputize.statuslist import StatusList, make_list_token, read_list_token

# Bekannte Antworten aus draft-ietf-oauth-status-list («Status List»), nicht aus diesem Code.
ENTWURF_1BIT = ("eNrbuRgAAhcBXQ", [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1], b"\xb9\xa3")
ENTWURF_2BIT = ("eNo76fITAAPfAgc", [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3], b"\xc9\x44\xf9")


@pytest.mark.parametrize(("bits", "fall"), [(1, ENTWURF_1BIT), (2, ENTWURF_2BIT)])
def test_beispiele_des_entwurfs_werden_gelesen_und_gleich_geschrieben(bits, fall):
    lst, werte, roh = fall
    gelesen = StatusList.decode({"bits": bits, "lst": lst})
    assert bytes(gelesen.data) == roh
    assert [gelesen.get(i) for i in range(len(werte))] == werte
    eigen = StatusList.empty(len(werte), bits)
    for i, w in enumerate(werte):
        eigen.set(i, w)
    assert bytes(eigen.data) == roh
    assert StatusList.decode(eigen.encode()).data == eigen.data


def test_grenzen_der_liste():
    sl = StatusList.empty(8)
    with pytest.raises(IndexError):
        sl.get(8)
    with pytest.raises(ValueError):
        sl.set(0, 4)


def test_listen_token_signatur_sub_und_ablauf():
    sl = StatusList.empty(16)
    sl.set(3, 1)
    token = make_list_token(sl, STATUS_URI, STELLE, iat=T0, ttl=3600)
    assert read_list_token(token, [STELLE], uri=STATUS_URI, now=T0 + 10).get(3) == 1
    with pytest.raises(JoseError) as e:
        read_list_token(token, [FREMD], uri=STATUS_URI, now=T0 + 10)
    assert e.value.code == "signature_invalid"
    with pytest.raises(JoseError) as e:
        read_list_token(token, [STELLE], uri=STATUS_URI + "x", now=T0 + 10)
    assert e.value.code == "malformed"
    with pytest.raises(JoseError) as e:
        read_list_token(token, [STELLE], uri=STATUS_URI, now=T0 + 3600)
    assert e.value.code == "status_stale"


def test_zip_bombe_wird_abgelehnt():
    import zlib

    from deputize.jose import b64e

    bombe = b64e(zlib.compress(b"\x00" * (17 * 1024 * 1024), 9))
    with pytest.raises(JoseError):
        StatusList.decode({"bits": 2, "lst": bombe})
