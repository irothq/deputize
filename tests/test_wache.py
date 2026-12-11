# SPDX-License-Identifier: Apache-2.0
"""Wache (Nonce-Speicher) und die MCP-Beispiele: Agent ↔ Lieferant über echtes JSON-RPC."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from hilfen import AGENT, AUD, ISS, T0, grundmandat
from pruefhilfen import anfrage, resolver, trust, wurzel

from deputize.sdjwt import present
from deputize.verify import Policy
from deputize.wache import Wache

WURZEL = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WURZEL / "beispiele"))
import mcp_agent  # noqa: E402


class Uhr:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def _wache(uhr, **kw):
    return Wache(policy=Policy(trust()), resolver=resolver(iat=T0 + 100), aud=AUD, clock=uhr, **kw)


def _vorlage(sd, nonce, iat):
    return present(sd, holder_key=AGENT, aud=AUD, nonce=nonce, iat=iat)


def test_nonce_gilt_genau_einmal():
    uhr = Uhr(T0 + 120)
    w, sd = _wache(uhr), wurzel()
    nonce = w.herausforderung()["nonce"]
    v = _vorlage(sd, nonce, T0 + 115)
    assert w.pruefen(v, nonce=nonce, action=anfrage()).decision == "allow"
    zweite = w.pruefen(v, nonce=nonce, action=anfrage())
    assert (zweite.decision, zweite.reasons) == ("deny", ["kb_nonce_mismatch"])


@pytest.mark.parametrize("nonce", ["nie-ausgegeben", "", None, 5, ["x"]])
def test_unbekannte_nonce_wird_abgelehnt(nonce):
    w = _wache(Uhr(T0 + 120))
    w.herausforderung()  # ein voller Speicher: dict.pop mit unhashbarem Schlüssel wirft nur dann
    r = w.pruefen(_vorlage(wurzel(), "x", T0 + 115), nonce=nonce, action=anfrage())
    assert r.reasons == ["kb_nonce_mismatch"]


def test_nonce_laeuft_ab():
    uhr = Uhr(T0 + 120)
    w = _wache(uhr, nonce_ttl_s=60)
    nonce = w.herausforderung()["nonce"]
    uhr.t += 61
    r = w.pruefen(_vorlage(wurzel(), nonce, uhr.t - 5), nonce=nonce, action=anfrage())
    assert r.reasons == ["kb_nonce_mismatch"]


def test_speicher_ist_begrenzt_und_aelteste_faellt_weg():
    uhr = Uhr(T0 + 120)
    w = _wache(uhr, max_offen=3)
    nonces = [w.herausforderung()["nonce"] for _ in range(5)]
    assert len(w._offen) == 3
    assert nonces[0] not in w._offen and nonces[-1] in w._offen


def test_falsche_nonce_im_kb_jwt_verbraucht_trotzdem():
    uhr = Uhr(T0 + 120)
    w = _wache(uhr)
    nonce = w.herausforderung()["nonce"]
    r = w.pruefen(_vorlage(wurzel(), "andere", T0 + 115), nonce=nonce, action=anfrage())
    assert r.reasons == ["kb_nonce_mismatch"]
    assert nonce not in w._offen  # ein Fehlversuch braucht eine neue Herausforderung


def test_aud_der_wache_gilt():
    uhr = Uhr(T0 + 120)
    w = _wache(uhr)
    h = w.herausforderung()
    assert h["aud"] == AUD and h["exp"] == T0 + 120 + 300
    assert ISS  # Aussteller bleibt in der Vertrauensliste, nicht in der Herausforderung
    assert grundmandat()["kind"] == "mandate"


def test_mcp_agent_ablauf(tmp_path):
    zeilen = mcp_agent.ablauf(tmp_path)
    assert zeilen[2:] == [
        "request_quote: allow",
        "confirm_delivery 1500: allow",
        "confirm_delivery 3000: escalate (escalation_required)",
        "cancel_order: deny (action_not_in_scope)",
        "Wiederholung: deny (kb_nonce_mismatch)",
        "— Inhaber widerruft —",
        "request_quote: deny (status_revoked)",
    ]
    assert zeilen[1].startswith("Werkzeuge: deputize_challenge, request_quote")


# --- Server gegen schlechte Eingaben -------------------------------------------------------------


@pytest.fixture
def server(tmp_path):
    (tmp_path / "trust.json").write_text(json.dumps(trust().to_dict()), "utf-8")
    p = subprocess.Popen(
        [
            sys.executable,
            str(WURZEL / "beispiele" / "mcp_lieferant.py"),
            "--trust",
            str(tmp_path / "trust.json"),
            "--aud",
            AUD,
            "--now",
            str(T0 + 120),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )

    def senden(zeile: str) -> dict:
        p.stdin.write(zeile + "\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())

    yield senden
    p.stdin.close()
    p.wait(timeout=10)


def _aufruf(name="request_quote", args=None, meta=None, kennung=1):
    params = {"name": name, "arguments": {"item": "x"} if args is None else args}
    if meta is not None:
        params["_meta"] = meta
    return json.dumps({"jsonrpc": "2.0", "id": kennung, "method": "tools/call", "params": params})


@pytest.mark.parametrize(
    "zeile",
    [
        "kein json",
        "[]",
        '{"jsonrpc": "1.0", "id": 1, "method": "ping"}',
        '{"jsonrpc": "2.0", "id": 1, "method": 5}',
        "[" * 5000 + "]" * 5000,
    ],
    ids=["text", "liste", "version", "methode-zahl", "rekursion"],
)
def test_server_schlechte_json_rpc(server, zeile):
    antwort = server(zeile)
    assert antwort["error"]["code"] in (-32700, -32600)


def test_server_unbekannte_methode_und_ping(server):
    assert server('{"jsonrpc": "2.0", "id": 7, "method": "nope"}')["error"]["code"] == -32601
    assert server('{"jsonrpc": "2.0", "id": 8, "method": "ping"}')["result"] == {}


@pytest.mark.parametrize(
    ("name", "args", "meta"),
    [
        ("request_quote", {"item": "x"}, None),
        ("request_quote", {"item": "x"}, {"com.irot.deputize/mandate": "text"}),
        ("request_quote", {"item": "x"}, {"com.irot.deputize/mandate": {"presentation": 5}}),
        (
            "request_quote",
            {"item": "x"},
            {"com.irot.deputize/mandate": {"presentation": "a~", "chain": "x"}},
        ),
        ("gibt-es-nicht", {}, None),
        ("request_quote", [], None),
        (
            "confirm_delivery",
            {"order_id": "1", "amount": "1e3"},
            {"com.irot.deputize/mandate": {"presentation": "a~", "nonce": "n"}},
        ),
    ],
    ids=[
        "ohne-meta",
        "meta-text",
        "vorlage-zahl",
        "kette-text",
        "unbekannt",
        "argumente-liste",
        "betrag",
    ],
)
def test_server_lehnt_schlechte_aufrufe_als_werkzeugfehler_ab(server, name, args, meta):
    r = server(_aufruf(name, args, meta))["result"]
    assert r["isError"] is True


def test_server_nie_allow_ohne_gueltiges_mandat(server):
    h = server(_aufruf("deputize_challenge", {}))["result"]["structuredContent"]
    meta = {"com.irot.deputize/mandate": {"presentation": "a.b.c~", "nonce": h["nonce"]}}
    r = server(_aufruf(meta=meta))["result"]
    assert r["isError"] and r["structuredContent"]["decision"] == "deny"


def test_http_gegenpartei_ablauf(tmp_path, capfd):
    import http_gegenpartei

    zeilen = http_gegenpartei.ablauf(str(tmp_path / "s.sqlite3"))
    assert [z.split(" · ")[0] for z in zeilen] == [
        "spedition-nord 120 EUR: allow",
        "spedition-nord 200 EUR: deny (limit_exceeded)",
        "andere-spedition 120 EUR: deny (counterparty_not_allowed)",
    ]
    assert all("AuthZEN: agent → logistics.book-pickup →" in z for z in zeilen)
    assert "127.0.0.1" not in capfd.readouterr().err  # das Protokoll nennt keine Adresse


def test_server_kette_muss_liste_sein(server):
    meta = {"com.irot.deputize/mandate": {"presentation": "a~", "chain": "x", "nonce": "n"}}
    r = server(_aufruf(meta=meta))["result"]
    assert r["isError"] and "chain muss eine Liste" in r["content"][0]["text"]
