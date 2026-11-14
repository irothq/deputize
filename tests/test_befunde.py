# SPDX-License-Identifier: Apache-2.0
"""Befunde der Durchsicht vom 13.11.2026: je Fehler eine Prüfung, die vor der Behebung rot war."""

import io
import json
import os
import socket
import threading
from pathlib import Path

import pytest
from hilfen import (
    AGENT,
    FREMD,
    ISS,
    MANDANT,
    NONCE,
    STATUS_URI,
    STELLE,
    T0,
    TAG,
    UNTER,
    grundmandat,
)
from pruefhilfen import anfrage, pruefe, resolver, trust, wurzel

from deputize.cli import main
from deputize.jose import JoseError, Key, b64e, sign_jws
from deputize.issuer import issue_mandate
from deputize.resolver import HttpResolver
from deputize.scope import Action, Context
from deputize.sdjwt import parse
from deputize.server import make_server
from deputize.service import Mandatsstelle
from deputize.statuslist import (
    DictResolver,
    StatusList,
    make_list_token,
    make_point_token,
)
from deputize.verify import Policy

ANDERE = "https://andere-stelle.example"


# 1. Statusliste von einer anderen vertrauenswürdigen Stelle
def test_statusliste_zaehlt_nur_vom_aussteller_der_wurzel():
    t = trust()
    t.add(ANDERE, FREMD)
    sd = wurzel()
    echt = StatusList.empty(64)
    echt.set(0, 1)  # bei der eigenen Stelle widerrufen
    gefaelscht = make_list_token(StatusList.empty(64), STATUS_URI, FREMD, iat=T0 + 110)
    r = pruefe(sd, policy=Policy(t), status=DictResolver({STATUS_URI: gefaelscht}))
    assert (r.decision, r.reasons) == ("indeterminate", ["status_unavailable"])
    ok = make_list_token(echt, STATUS_URI, STELLE, iat=T0 + 110)
    r = pruefe(sd, policy=Policy(t), status=DictResolver({STATUS_URI: ok}))
    assert r.reasons == ["status_revoked"]


# 2. Punktantwort mit unbrauchbarem Inhalt (signiert, aber falsch gebaut)
@pytest.mark.parametrize(
    ("status", "puls"),
    [(["valid"], {"last_confirmed": T0}), ("valid", "jetzt"), ({"x": 1}, None)],
    ids=["status-liste", "puls-text", "status-objekt"],
)
def test_punktantwort_mit_falschen_typen_bricht_nicht(status, puls):
    sd = wurzel(constraints={"requires_fresh_pulse_s": TAG})
    mid = parse(sd).mandate_id
    payload = {"mandate_id": mid, "status": status, "iat": T0 + 110, "exp": T0 + 170}
    if puls is not None:
        payload["pulse"] = puls
    punkt = sign_jws({"typ": "mandate-status+jwt"}, payload, STELLE)
    quelle = resolver(iat=T0 + 110)
    quelle.points[f"{ISS}/status/{mid}"] = punkt
    r = pruefe(sd, status=quelle)
    assert r.decision == "indeterminate" and "status_unavailable" in r.reasons


def test_punktantwort_einer_anderen_stelle_zaehlt_nicht():
    t = trust()
    t.add(ANDERE, FREMD)
    sd = wurzel(constraints={"requires_fresh_pulse_s": TAG})
    mid = parse(sd).mandate_id
    quelle = resolver(iat=T0 + 110)
    quelle.points[f"{ISS}/status/{mid}"] = make_point_token(
        mid, "valid", {"last_confirmed": T0 + 100}, FREMD, iat=T0 + 110
    )
    r = pruefe(sd, policy=Policy(t), status=quelle)
    assert "status_unavailable" in r.reasons


# 3. ttl einer Statusliste, die keine Zahl ist
@pytest.mark.parametrize("ttl", ["abc", 1e300, [], -5, None])
def test_http_resolver_verkraftet_jede_ttl(ttl):
    payload = {"sub": STATUS_URI, "iat": T0, "status_list": StatusList.empty(8).encode()}
    if ttl is not None:
        payload["ttl"] = ttl
    token = sign_jws({"typ": "statuslist+jwt"}, payload, STELLE)
    r = HttpResolver(clock=lambda: T0)
    r._holen = lambda url: token
    assert r.status_list(STATUS_URI) == token
    bis = r._cache[STATUS_URI][1]
    assert T0 <= bis <= T0 + 86400


# 4. HTTP: Content-Length, die keine Länge ist; interne Fehler ohne Adresse im Protokoll
@pytest.fixture
def dienst(tmp_path):
    stelle = Mandatsstelle(
        str(tmp_path / "s.sqlite3"),
        STELLE,
        iss=ISS,
        base_url=ISS,
        clock=lambda: T0,
        operator_keys=[FREMD],
    )
    stelle.register_principal("key:muster-drehteile", MANDANT)
    log = io.StringIO()
    srv = make_server(policy=Policy(trust()), resolver=resolver(), stelle=stelle, log=log)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1], log
    srv.shutdown()
    srv.server_close()


def _roh(port: int, anfrage_text: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(anfrage_text)
        return s.recv(4096)


@pytest.mark.parametrize("laenge", [b"-1", b"abc", b"1e3", b"99999999999999999999"])
def test_content_length_ohne_sinn_gibt_400(dienst, laenge):
    port, _log = dienst
    antwort = _roh(
        port,
        b"POST /verify HTTP/1.1\r\nHost: x\r\nContent-Length: " + laenge + b"\r\n\r\n{}",
    )
    assert antwort.startswith(b"HTTP/1.0 4") or antwort.startswith(b"HTTP/1.1 4"), antwort[:60]


@pytest.mark.parametrize(
    "inhalt",
    [
        {"op": "revoke", "mandate_id": ["x"]},
        {"op": "pulse", "principal": {"a": 1}},
        {
            "op": "suspend_all",
            "principal": ["x"],
            "evidence_ref": "b",
            "iat": T0,
            "jti": "j-0000001",
        },
        {"op": ["revoke"]},
    ],
    ids=["mandat-liste", "puls-objekt", "sammel-liste", "op-liste"],
)
def test_steuernachricht_mit_falschen_typen(dienst, capfd, inhalt):
    port, log = dienst
    token = sign_jws({"typ": "mandate-control+jwt"}, inhalt, FREMD).encode()
    antwort = _roh(
        port,
        b"POST /control HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s" % (len(token), token),
    )
    assert b" 400 " in antwort.split(b"\r\n", 1)[0], antwort[:80]
    fehler = capfd.readouterr().err
    assert "127.0.0.1" not in fehler and "Traceback" not in fehler
    assert "127.0.0.1" not in log.getvalue()


# 5. JWK mit privatem Teil, der nicht zum öffentlichen passt
def test_jwk_mit_fremdem_privatem_teil():
    jwk = {**AGENT.public_jwk(), "d": UNTER.private_jwk()["d"]}
    with pytest.raises(JoseError) as e:
        Key.from_jwk(jwk)
    assert e.value.code == "key_unsupported"
    with pytest.raises(JoseError):
        Key.from_jwk({**AGENT.public_jwk(), "d": b64e(bytes(32))})


# 6. Befehlszeile: Eingabefehler sind kein «deny» (Ausgang 1), sondern 4 mit klarer Meldung
@pytest.mark.parametrize(
    "argv",
    [
        ["verify", "--trust", "gibt-es-nicht.json", "--request", "auch-nicht.json"],
        ["inspect", "kein~sd~jwt~"],
        ["issue", "--key", "fehlt.jwk", "--claims", "fehlt.json"],
    ],
    ids=["datei-fehlt", "unlesbar", "schluessel-fehlt"],
)
def test_befehlszeile_eingabefehler(argv, capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    if argv[0] == "inspect":
        (tmp_path / "x").write_text("kein.jwt~", "utf-8")
        argv = ["inspect", "x"]
    code = main(argv)
    err = capsys.readouterr().err
    assert code == 4
    assert err.startswith("deputize: Fehler:") and "Traceback" not in err


def test_verify_anfrage_ohne_pflichtfeld(capsys, tmp_path):
    trust_datei = tmp_path / "t.json"
    trust_datei.write_text(json.dumps({"issuers": {ISS: [STELLE.public_jwk()]}}), "utf-8")
    anfrage_datei = tmp_path / "a.json"
    anfrage_datei.write_text(json.dumps({"presentation": "x~", "nonce": NONCE}), "utf-8")
    code = main(["verify", "--trust", str(trust_datei), "--request", str(anfrage_datei)])
    assert code == 4 and "aud" in capsys.readouterr().err


def test_control_ohne_erreichbare_stelle(capsys, tmp_path):
    k = tmp_path / "m.jwk"
    k.write_text(json.dumps(MANDANT.private_jwk()), "utf-8")
    code = main(
        [
            "control",
            "revoke",
            "--key",
            str(k),
            "--base-url",
            "http://127.0.0.1:9",
            "--mandate-id",
            "x",
        ]
    )
    assert code == 4 and "deputize: Fehler:" in capsys.readouterr().err


# 7. Grenze im Mandat, aber die Anfrage nennt keinen Betrag: nicht still durchwinken
def test_grenze_ohne_betrag_in_der_anfrage_gibt_hinweis():
    r = pruefe(wurzel(), action=anfrage("procure.confirm-delivery"))
    assert r.decision == "allow"
    assert r.notes == ["limit_amount_missing"]


# 8. keygen: Datei ist von Anfang an nur für den Eigentümer lesbar
def test_keygen_ohne_offenes_zeitfenster(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(Path, "chmod", lambda self, mode: None)
    alt = os.umask(0o022)
    try:
        assert main(["keygen", str(tmp_path / "k.jwk")]) == 0
    finally:
        os.umask(alt)
    assert (tmp_path / "k.jwk").stat().st_mode & 0o777 == 0o600


# 9. --disclose mit Leerzeichen nach dem Komma
def test_disclose_mit_leerzeichen(tmp_path, capsys):
    k = tmp_path / "s.jwk"
    k.write_text(json.dumps(STELLE.private_jwk()), "utf-8")
    c = tmp_path / "c.json"
    c.write_text(json.dumps(grundmandat()), "utf-8")
    assert (
        main(["issue", "--key", str(k), "--claims", str(c), "--disclose", "principal, agent"]) == 0
    )
    assert capsys.readouterr().out.count("~") == 3


# 10. delegate: iss und parent ergeben sich aus der Bindung und dürfen nicht mitgegeben werden
def test_delegate_lehnt_iss_und_parent_ab(tmp_path, capsys):
    vorlage = tmp_path / "v"
    vorlage.write_text(wurzel(), "utf-8")
    k = tmp_path / "a.jwk"
    k.write_text(json.dumps(AGENT.private_jwk()), "utf-8")
    kind = {
        "parent": "am:sha256:" + "A" * 43,
        "iat": T0 + 60,
        "exp": T0 + 2 * TAG,
        "vct": "urn:agent-mandate:1",
        "kind": "mandate",
        "principal": grundmandat()["principal"],
        "cnf": {"jwk": UNTER.public_jwk()},
        "scope": grundmandat()["scope"][:1],
        "constraints": grundmandat()["constraints"],
        "depth_max": 0,
    }
    c = tmp_path / "k.json"
    c.write_text(json.dumps(kind), "utf-8")
    code = main(["delegate", str(vorlage), "--key", str(k), "--claims", str(c)])
    assert code == 1 and "parent" in capsys.readouterr().err


# 11. Kontext der Gegenpartei mit falschen Typen: ValueError (→ 400), nie TypeError tief im Prüfer
@pytest.mark.parametrize(
    "kontext",
    [
        {"actions_used": "5"},
        {"actions_used": -1},
        {"actions_used": True},
        {"actions_used": 1.5},
        {"counterparty_known": "yes"},
        {"counterparty_known": 1},
        {"spent_in_period": 5},
        {"spent_in_period": "1e3"},
    ],
)
def test_kontext_mit_falschen_typen_wird_abgelehnt(kontext):
    with pytest.raises(ValueError, match="context"):
        Context.from_dict(kontext)


def test_kontext_in_ordnung():
    c = Context.from_dict(
        {"actions_used": 0, "counterparty_known": False, "spent_in_period": "12.5"}
    )
    assert (c.actions_used, c.counterparty_known, c.spent_in_period) == (0, False, "12.5")


# 12. Gegenpartei-Kennung und Kanal der Anfrage müssen Zeichenketten sein
@pytest.mark.parametrize(
    "aktion",
    [
        {"name": "procure.request-quote", "counterparty": {"id": 5}},
        {"name": "procure.request-quote", "counterparty": {"id": ["x"]}},
        {"name": "procure.request-quote", "counterparty": {"classes": "abc"}},
        {"name": "procure.request-quote", "counterparty": {"x": 1}, "channel": 5},
    ],
)
def test_anfrage_mit_falschen_typen(aktion):
    with pytest.raises(ValueError, match="action"):
        Action.from_dict(aktion)


def test_server_gibt_400_bei_falschem_kontext(dienst):
    port, _ = dienst
    body = json.dumps(
        {
            "presentation": "x~",
            "aud": "a",
            "nonce": "n",
            "action": {"name": "procure.request-quote"},
            "context": {"actions_used": "5"},
        }
    ).encode()
    antwort = _roh(
        port,
        b"POST /verify HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body),
    )
    assert b" 400 " in antwort.split(b"\r\n", 1)[0], antwort[:80]


# 13. Die Stelle setzt iss und status selbst: Claims, die beides vorgeben, werden abgelehnt
@pytest.mark.parametrize("feld", [("iss", "https://andere-stelle.example"), ("status", {"x": 1})])
def test_stelle_lehnt_vorgegebenes_iss_und_status_ab(tmp_path, feld):
    stelle = Mandatsstelle(
        str(tmp_path / "s.sqlite3"), STELLE, iss=ISS, base_url=ISS, clock=lambda: T0
    )
    stelle.register_principal("key:muster-drehteile", MANDANT)
    claims = grundmandat()
    for k in ("iat", "vct", "status"):
        claims.pop(k)
    claims.pop("iss")
    claims[feld[0]] = feld[1]
    with pytest.raises(ValueError, match=r"iss|status"):
        stelle.issue(claims)
    # und es bleibt kein halber Statusplatz zurück
    assert stelle.db.execute("SELECT COALESCE(SUM(next_idx), 0) FROM lists").fetchone()[0] == 0


# 14. Neue Befehle: validate (Fehler mit Pfad) und reasons (stimmt mit der Prüfung überein)
def test_validate_meldet_pfad_und_grund(tmp_path, capsys):
    claims = grundmandat()
    claims["scope"][1]["limit"]["amount"] = 5000
    datei = tmp_path / "c.json"
    datei.write_text(json.dumps(claims), "utf-8")
    assert main(["validate", "--claims", str(datei)]) == 1
    err = capsys.readouterr().err
    assert "/scope/1/limit/amount" in err and "schema_invalid" in err
    datei.write_text(json.dumps(grundmandat()), "utf-8")
    assert main(["validate", "--claims", str(datei)]) == 0
    assert capsys.readouterr().out.strip() == "gültig"


def test_reasons_listet_jeden_grund_einmal(capsys):
    from deputize.verify import NOTES, REASONS

    assert main(["reasons"]) == 0
    aus = capsys.readouterr().out
    worte = [w.strip(",") for w in aus.replace(":", " ").split()]
    for code in (*REASONS, *NOTES):
        assert worte.count(code) == 1, code
    assert "indeterminate: status_unavailable, status_stale" in aus


# 15. Aus der Mutationsprobe vom 13.11. (drei überlebende Mutationen)
def test_signatur_mit_falscher_laenge_wird_nicht_akzeptiert():
    daten = b"abc"
    sig = AGENT.sign(daten)
    assert AGENT.verify(daten, sig)
    gepolstert = sig[:32] + b"\x00" + sig[32:]  # gleiche Zahlen, andere Bytes
    assert not AGENT.verify(daten, gepolstert)
    assert not AGENT.verify(daten, sig[:-1])


def test_puls_gilt_nach_der_kuerzesten_frist_der_kette():
    from hilfen import UNTER as KIND
    from pruefhilfen import unter

    eltern = wurzel(constraints={"requires_fresh_pulse_s": 7 * TAG, "max_actions": 50}, depth_max=1)
    kind = unter(
        eltern,
        AGENT,
        KIND,
        constraints={"requires_fresh_pulse_s": TAG, "max_actions": 5},
        depth_max=0,
    )
    mid = parse(eltern).mandate_id
    quelle = resolver(iat=T0 + 110)
    zuletzt = T0 + 120 - 3 * TAG  # vor drei Tagen: für 7 Tage frisch, für 1 Tag nicht
    quelle.points[f"{ISS}/status/{mid}"] = make_point_token(
        mid, "valid", {"last_confirmed": zuletzt, "capacity": "full"}, STELLE, iat=T0 + 110
    )
    r = pruefe(kind, chain=[eltern], holder=KIND, status=quelle, kb_iat=T0 + 115)
    assert "pulse_stale" in r.reasons and r.decision == "escalate"


def test_mehrere_eintraege_derselben_handlung_der_passende_gewinnt():
    claims = grundmandat()
    claims["scope"] = [
        {
            "action": "procure.confirm-delivery",
            "counterparty": {"classes": ["lieferantenliste:muster"]},
            "limit": {"amount": "100", "currency": "EUR", "per": "action"},
        },
        {
            "action": "procure.confirm-delivery",
            "counterparty": {"classes": ["lieferantenliste:muster"]},
            "limit": {"amount": "5000", "currency": "EUR", "per": "action"},
            "channel": ["api"],
        },
    ]
    claims["constraints"] = {}
    sd = issue_mandate(claims, STELLE)
    ok = anfrage("procure.confirm-delivery", amount="900", currency="EUR", channel="api")
    assert pruefe(sd, action=ok).decision == "allow"
    zu_gross = anfrage("procure.confirm-delivery", amount="9000", currency="EUR", channel="api")
    assert pruefe(sd, action=zu_gross).reasons == ["limit_exceeded"]


def test_fehlende_datei_wird_beim_namen_genannt(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["verify", "--trust", "gibt-es-nicht.json", "--request", "x.json"]) == 4
    err = capsys.readouterr().err
    assert "Datei nicht gefunden" in err and "x.json" in err
