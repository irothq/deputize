# SPDX-License-Identifier: Apache-2.0
import json

import pytest
from hilfen import AGENT, AUD, ISS, MANDANT, NONCE, STATUS_URI, STELLE, T0, UNTER, grundmandat

from deputize.cli import main
from deputize.statuslist import StatusList, make_list_token


def _datei(pfad, obj):
    pfad.write_text(obj if isinstance(obj, str) else json.dumps(obj), "utf-8")
    return str(pfad)


@pytest.fixture
def ablage(tmp_path):
    return {
        "stelle": _datei(tmp_path / "stelle.jwk", STELLE.private_jwk()),
        "agent": _datei(tmp_path / "agent.jwk", AGENT.private_jwk()),
        "mandant": _datei(tmp_path / "mandant.jwk", MANDANT.private_jwk()),
        "claims": _datei(tmp_path / "claims.json", grundmandat()),
        "trust": _datei(tmp_path / "trust.json", {"issuers": {ISS: [STELLE.public_jwk()]}}),
        "dir": tmp_path,
    }


def _lauf(capsys, *argv):
    code = main(list(argv))
    return code, capsys.readouterr().out


def test_keygen_schreibt_nur_neue_datei(tmp_path, capsys):
    ziel = tmp_path / "k.jwk"
    code, aus = _lauf(capsys, "keygen", str(ziel))
    assert code == 0 and "d" in json.loads(ziel.read_text()) and json.loads(aus)["jkt"]
    assert oct(ziel.stat().st_mode & 0o777) == "0o600"
    assert _lauf(capsys, "keygen", str(ziel))[0] == 1


def _anfrage(ablage, capsys, aktion):
    _, sd = _lauf(capsys, "issue", "--key", ablage["stelle"], "--claims", ablage["claims"])
    sd_datei = _datei(ablage["dir"] / "m.sdjwt", sd.strip())
    _, vorlage = _lauf(
        capsys,
        "present",
        sd_datei,
        "--key",
        ablage["agent"],
        "--aud",
        AUD,
        "--nonce",
        NONCE,
        "--iat",
        str(T0 + 100),
    )
    liste = make_list_token(StatusList.empty(8), STATUS_URI, STELLE, iat=T0)
    status = _datei(ablage["dir"] / "status.json", {"lists": {STATUS_URI: liste}})
    req = _datei(
        ablage["dir"] / "req.json",
        {"presentation": vorlage.strip(), "aud": AUD, "nonce": NONCE, "action": aktion},
    )
    return sd_datei, req, status


@pytest.mark.parametrize(
    ("aktion", "code", "entscheidung"),
    [
        (
            {
                "name": "procure.request-quote",
                "channel": "email",
                "counterparty": {"classes": ["lieferantenliste:muster"]},
            },
            0,
            "allow",
        ),
        ({"name": "procure.cancel-order"}, 1, "deny"),
        (
            {
                "name": "procure.confirm-delivery",
                "amount": "3000",
                "currency": "EUR",
                "channel": "api",
                "counterparty": {"classes": ["lieferantenliste:muster"]},
            },
            3,
            "escalate",
        ),
    ],
)
def test_verify_offline_mit_rueckgabecode(ablage, capsys, aktion, code, entscheidung):
    _, req, status = _anfrage(ablage, capsys, aktion)
    erg, aus = _lauf(
        capsys,
        "verify",
        "--trust",
        ablage["trust"],
        "--request",
        req,
        "--status-file",
        status,
        "--offline",
        "--now",
        str(T0 + 120),
    )
    assert (erg, json.loads(aus)["decision"]) == (code, entscheidung)


def test_verify_ohne_status_ist_unbestimmt(ablage, capsys):
    aktion = {
        "name": "procure.request-quote",
        "channel": "email",
        "counterparty": {"classes": ["lieferantenliste:muster"]},
    }
    _, req, _ = _anfrage(ablage, capsys, aktion)
    erg, aus = _lauf(
        capsys,
        "verify",
        "--trust",
        ablage["trust"],
        "--request",
        req,
        "--offline",
        "--now",
        str(T0 + 120),
    )
    assert (erg, json.loads(aus)["reasons"][0]) == (2, "status_unavailable")


def test_inspect_zeigt_claims_und_kennung_ohne_pruefung(ablage, capsys):
    sd_datei, _, _ = _anfrage(ablage, capsys, {"name": "procure.request-quote"})
    code, aus = _lauf(capsys, "inspect", sd_datei)
    d = json.loads(aus)
    assert code == 0 and d["claims"] == grundmandat() and d["geprueft"] is False
    assert d["mandate_id"].startswith("am:sha256:")


def test_stelle_register_und_issue(ablage, capsys):
    db = str(ablage["dir"] / "stelle.sqlite3")
    gemeinsam = ["--db", db, "--key", ablage["stelle"], "--iss", ISS, "--base-url", ISS]
    code, _ = _lauf(
        capsys,
        "stelle-register",
        *gemeinsam,
        "--id-ref",
        "key:muster-drehteile",
        "--principal-key",
        ablage["mandant"],
    )
    assert code == 0
    c = grundmandat()
    for k in ("iss", "iat", "vct", "status"):
        c.pop(k)
    claims = _datei(ablage["dir"] / "roh.json", c)
    code, sd = _lauf(capsys, "stelle-issue", *gemeinsam, "--claims", claims)
    assert code == 0 and sd.count("~") >= 2


def _unterclaims(**ueber) -> dict:
    c = {
        k: v
        for k, v in grundmandat(depth_max=0, exp=T0 + 7 * 86400).items()
        if k not in ("iss", "status")
    }
    c["cnf"] = {"jwk": UNTER.public_jwk()}
    c["scope"] = c["scope"][:1]
    c.update(ueber)
    return c


@pytest.mark.parametrize(
    ("ueber", "code", "entscheidung"),
    [({}, 0, "allow"), ({"depth_max": 1, "exp": T0 + 91 * 86400}, 1, "deny")],
    ids=["verengt", "erweitert"],
)
def test_delegieren_vorlegen_pruefen_als_delegate_sd_jwt(ablage, capsys, ueber, code, entscheidung):
    _, sd = _lauf(capsys, "issue", "--key", ablage["stelle"], "--claims", ablage["claims"])
    wurzel = _datei(ablage["dir"] / "w.sdjwt", sd.strip())
    kind = _datei(ablage["dir"] / "kind.json", _unterclaims(**ueber))
    unter = _datei(ablage["dir"] / "unter.jwk", UNTER.private_jwk())
    erg, dsd = _lauf(
        capsys,
        "delegate",
        wurzel,
        "--key",
        ablage["agent"],
        "--claims",
        kind,
        "--iat",
        str(T0 + 60),
    )
    assert erg == 0 and "~~" in dsd
    dsd_datei = _datei(ablage["dir"] / "d.sdjwt", dsd.strip())
    _, gelesen = _lauf(capsys, "inspect", dsd_datei)
    assert len(json.loads(gelesen)["glieder"]) == 2
    _, vorlage = _lauf(
        capsys,
        "present",
        dsd_datei,
        "--key",
        unter,
        "--aud",
        AUD,
        "--nonce",
        NONCE,
        "--iat",
        str(T0 + 100),
    )
    liste = make_list_token(StatusList.empty(8), STATUS_URI, STELLE, iat=T0)
    status = _datei(ablage["dir"] / "status.json", {"lists": {STATUS_URI: liste}})
    aktion = {
        "name": "procure.request-quote",
        "channel": "email",
        "counterparty": {"classes": ["lieferantenliste:muster"]},
    }
    req = _datei(
        ablage["dir"] / "req.json",
        {"presentation": vorlage.strip(), "aud": AUD, "nonce": NONCE, "action": aktion},
    )
    erg, aus = _lauf(
        capsys,
        "verify",
        "--trust",
        ablage["trust"],
        "--request",
        req,
        "--status-file",
        status,
        "--offline",
        "--now",
        str(T0 + 120),
    )
    assert (erg, json.loads(aus)["decision"]) == (code, entscheidung)


def test_delegieren_lehnt_kaputte_claims_ab(ablage, capsys):
    _, sd = _lauf(capsys, "issue", "--key", ablage["stelle"], "--claims", ablage["claims"])
    wurzel = _datei(ablage["dir"] / "w.sdjwt", sd.strip())
    kind = _datei(ablage["dir"] / "kind.json", _unterclaims(scope=[]))
    assert _lauf(capsys, "delegate", wurzel, "--key", ablage["agent"], "--claims", kind)[0] == 1
