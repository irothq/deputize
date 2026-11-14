# SPDX-License-Identifier: Apache-2.0
import io
import json
import threading
import urllib.error
import urllib.request

import pytest
from hilfen import AGENT, AUD, MANDANT, NONCE, STELLE, T0, grundmandat
from pruefhilfen import trust

from deputize.authzen import evaluation_request
from deputize.resolver import ChainResolver, HttpResolver
from deputize.sdjwt import parse, present
from deputize.server import make_server
from deputize.service import LocalResolver, Mandatsstelle, control_token
from deputize.verify import Policy

BASE = "https://mandatsstelle.example"
REF = "key:muster-drehteile"

# Aufbau der Auswertungsanfrage nach AuthZEN Authorization API 1.0 (Abschnitte Subject, Resource,
# Action): Pflichtfelder type+id bzw. name. Aus der Norm abgeschrieben, nicht aus authzen.py.
AUTHZEN_PFLICHT = {
    "subject": ("type", "id"),
    "resource": ("type", "id"),
    "action": ("name",),
}


@pytest.fixture
def dienst(tmp_path):
    uhr = [T0]
    stelle = Mandatsstelle(
        str(tmp_path / "s.sqlite3"), STELLE, iss=BASE, base_url=BASE, clock=lambda: uhr[0]
    )
    stelle.register_principal(REF, MANDANT)
    log = io.StringIO()
    srv = make_server(
        policy=Policy(trust()), resolver=LocalResolver(stelle), stelle=stelle, log=log
    )
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", stelle, log, uhr
    srv.shutdown()
    srv.server_close()


def _claims():
    c = grundmandat()
    for k in ("iss", "iat", "vct", "status"):
        c.pop(k)
    return c


def _http(url, daten=None, kopf=None):
    anfrage = urllib.request.Request(url, data=daten, headers=kopf or {})
    try:
        with urllib.request.urlopen(anfrage, timeout=5) as a:
            return a.status, a.read(), dict(a.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def _anfrage(sd, **ueber):
    d = {
        "presentation": present(sd, holder_key=AGENT, aud=AUD, nonce=NONCE, iat=T0),
        "aud": AUD,
        "nonce": NONCE,
        "action": {
            "name": "procure.request-quote",
            "channel": "email",
            "counterparty": {"id": "acme", "classes": ["lieferantenliste:muster"]},
        },
    }
    d.update(ueber)
    return json.dumps(d).encode()


def test_gesund(dienst):
    url, *_ = dienst
    status, body, _ = _http(url + "/gesund")
    assert status == 200 and json.loads(body)["profile"] == "urn:agent-mandate:1"


def test_verify_mit_authzen_aufbau(dienst):
    url, stelle, _, _ = dienst
    sd = stelle.issue(_claims())
    status, body, _ = _http(url + "/verify", _anfrage(sd), {"Content-Type": "application/json"})
    antwort = json.loads(body)
    assert status == 200 and antwort["decision"] == "allow"
    az = antwort["authzen"]
    for teil, felder in AUTHZEN_PFLICHT.items():
        for feld in felder:
            assert isinstance(az[teil][feld], str) and az[teil][feld], (teil, feld)
    assert az["subject"]["id"] == AGENT.thumbprint()
    assert az["resource"] == {
        "type": "counterparty",
        "id": "acme",
        "properties": {"classes": ["lieferantenliste:muster"]},
    }
    assert az["context"]["mandate"]["decision"] == "allow"


@pytest.mark.parametrize(
    "koerper",
    [
        b"",
        b"[]",
        b"{",
        b'{"presentation": 1}',
        b'{"presentation": "x", "aud": "a", "nonce": "n", "action": {"name": "Gross"}}',
        b"[" * 100_000 + b"]" * 100_000,
        b'{"action": ' * 40 + b"1" + b"}" * 40,
    ],
    ids=["leer", "liste", "kaputt", "typ", "aktion", "rekursion", "zu-tief"],
)
def test_verify_schlechte_anfrage(dienst, koerper):
    url, *_ = dienst
    status, body, _ = _http(url + "/verify", koerper)
    assert (status, json.loads(body)) == (400, {"error": "bad_request"})


def test_status_und_liste_ohne_anmeldung(dienst):
    url, stelle, _, _ = dienst
    sd = stelle.issue(_claims())
    mid = parse(sd).mandate_id
    status, body, kopf = _http(f"{url}/status/{mid}")
    assert status == 200 and kopf["Content-Type"] == "application/jwt"
    assert kopf["Cache-Control"] == "no-store"
    from deputize.statuslist import read_list_token, read_point_token

    punkt = read_point_token(body.decode(), [STELLE], mandate_id=mid, now=T0, max_age_s=120)
    assert punkt["status"] == "valid" and punkt["pulse"]["capacity"] == "full"
    status, body, kopf = _http(f"{url}/statuslists/1")
    assert status == 200 and kopf["Content-Type"] == "application/statuslist+jwt"
    liste = read_list_token(body.decode(), [STELLE], uri=f"{BASE}/statuslists/1", now=T0)
    assert liste.get(0) == 0
    assert _http(f"{url}/status/am:sha256:{'C' * 43}")[0] == 404
    assert _http(f"{url}/statuslists/99")[0] == 404
    assert _http(f"{url}/irgendwas")[0] == 404


def test_widerruf_ueber_http_und_pruefung_danach(dienst):
    url, stelle, _, uhr = dienst
    sd = stelle.issue(_claims())
    mid = parse(sd).mandate_id
    token = control_token("revoke", MANDANT, iat=uhr[0], mandate_id=mid)
    status, body, _ = _http(url + "/control", token.encode())
    assert (status, json.loads(body)["status"]) == (200, "revoked")
    assert _http(url + "/control", token.encode())[0] == 409  # Wiederholung
    antwort = json.loads(_http(url + "/verify", _anfrage(sd))[1])
    assert (antwort["decision"], antwort["reasons"]) == ("deny", ["status_revoked"])


def test_http_resolver_holt_liste_und_punkt_vom_dienst(dienst):
    url, stelle, _, uhr = dienst
    sd = stelle.issue(_claims())
    mid = parse(sd).mandate_id
    # Der Dienst nennt sich BASE; hier wird er unter seiner echten Adresse gefragt.
    r = HttpResolver(allow_http=True, clock=lambda: uhr[0])
    assert r.status_list(f"{url}/statuslists/1").count(".") == 2
    assert r.point(f"{url}/status", mid).count(".") == 2
    assert HttpResolver().status_list.__self__.allow_http is False
    with pytest.raises(Exception, match="Schema"):
        HttpResolver().status_list(f"{url}/statuslists/1")
    kette = ChainResolver(HttpResolver(allow_http=True), LocalResolver(stelle))
    assert kette.point(f"{BASE}/status", mid).count(".") == 2


def test_protokoll_ohne_adresse_kopfzeilen_und_kennung(dienst):
    url, stelle, log, _ = dienst
    sd = stelle.issue(_claims())
    mid = parse(sd).mandate_id
    kopf = {"X-Forwarded-For": "203.0.113.77", "User-Agent": "Spion/1.0"}
    _http(f"{url}/status/{mid}", None, kopf)
    _http(url + "/verify", _anfrage(sd), kopf)
    text = log.getvalue()
    assert text.splitlines() == ["GET /status/{id} 200", "POST /verify 200"]
    for verboten in ("127.0.0.1", "203.0.113.77", "Spion", mid):
        assert verboten not in text


def test_authzen_ohne_handlung_ist_fehler():
    from deputize.verify import Result

    with pytest.raises(ValueError):
        evaluation_request(Result("deny"))
