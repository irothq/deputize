# SPDX-License-Identifier: Apache-2.0
"""Erzeugt das Prüfkorpus `agent-mandate-verify` im Fallschema von irot Prüfstand.

Aufruf: .venv/bin/python corpus/erzeuge.py
Die Eingaben baut die Bibliothek (Ausstellen, Vorlegen, Statuslisten); die ERWARTUNG jedes Falls
steht hier von Hand, aus der Spezifikation abgeleitet, nie aus dem Prüfer. Deterministisch.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

from deputize import PROFILE_VCT
from deputize.delegate import delegieren, vorlegen
from deputize.jose import Key, b64d, b64e, parse_jws, sha256_b64, sign_jws
from deputize.sdjwt import issue, parse
from deputize.service import eighteenth_birthday
from deputize.statuslist import StatusList, make_list_token, make_point_token

KORPUS = "agent-mandate-verify"
VERSION = "2026.11"
ZIEL = Path(__file__).resolve().parent / KORPUS
STAND = "2026-11-06"

T0 = int(datetime(2026, 11, 6, 9, 0, tzinfo=UTC).timestamp())
TAG = 86400
JETZT = T0 + 120
ISS = "https://mandatsstelle.example"
URI = f"{ISS}/statuslists/1"
PUNKT = f"{ISS}/status"
AUD = "https://lieferant.example"
NONCE = "n-korpus-0001"

STELLE = Key.test_key("mandatsstelle")
AGENT = Key.test_key("agent-einkauf")
UNTER = Key.test_key("agent-unter")
UNTER2 = Key.test_key("agent-unter-2")
UNTER3 = Key.test_key("agent-unter-3")
FREMD = Key.test_key("fremder")
ELTERN = Key.test_key("elternteil")
VOLLSTRECKER = Key.test_key("testamentsvollstrecker")
KIND_AGENT = Key.test_key("agent-kind")
NACHLASS_AGENT = Key.test_key("agent-nachlass")

PRINCIPAL = {"kind": "organisation", "id_ref": "key:muster-drehteile", "lvl": "substantial"}
LIEFERANTEN = {"classes": ["lieferantenliste:muster"]}
ANGEBOT = {"name": "procure.request-quote", "channel": "email", "counterparty": LIEFERANTEN}


def kauf(betrag: str, waehrung: str = "EUR") -> dict:
    return {
        "name": "procure.confirm-delivery",
        "amount": betrag,
        "currency": waehrung,
        "channel": "api",
        "counterparty": LIEFERANTEN,
    }


def salz(label: str):
    zaehler = iter(range(10**6))
    return lambda: b64e(hashlib.sha256(f"korpus:{label}:{next(zaehler)}".encode()).digest()[:16])


def grund(**ueber) -> dict:
    c = {
        "iss": ISS,
        "iat": T0,
        "exp": T0 + 90 * TAG,
        "vct": PROFILE_VCT,
        "kind": "mandate",
        "principal": PRINCIPAL,
        "agent": {"operator": "irot Order (Einkaufsagent)"},
        "cnf": {"jwk": AGENT.public_jwk()},
        "scope": [
            {
                "action": "procure.request-quote",
                "counterparty": LIEFERANTEN,
                "channel": ["email", "api"],
            },
            {
                "action": "procure.confirm-delivery",
                "counterparty": LIEFERANTEN,
                "limit": {"amount": "5000", "currency": "EUR", "per": "action"},
                "channel": ["email", "api"],
            },
        ],
        "constraints": {
            "escalate_to_human": [{"when": "amount_over", "amount": "2000", "currency": "EUR"}]
        },
        "depth_max": 2,
        "status": {"status_list": {"idx": 0, "uri": URI}, "point": PUNKT},
    }
    for k, v in ueber.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    return c


def wurzel(name: str, key: Key = STELLE, **ueber) -> str:
    return issue(grund(**ueber), key, disclosable=["principal"], salt=salz(name))


def unter(
    name: str, eltern_sd: str, eltern_key: Key, kind_key: Key, signer: Key | None = None, **ueber
) -> str:
    c = {
        "iss": "urn:jkt:" + eltern_key.thumbprint(),
        "iat": T0 + 60,
        "exp": T0 + 7 * TAG,
        "vct": PROFILE_VCT,
        "kind": "mandate",
        "principal": PRINCIPAL,
        "agent": {"operator": "Unteragent"},
        "cnf": {"jwk": kind_key.public_jwk()},
        "scope": [
            {"action": "procure.request-quote", "counterparty": LIEFERANTEN, "channel": ["email"]}
        ],
        "constraints": {
            "escalate_to_human": [{"when": "amount_over", "amount": "2000", "currency": "EUR"}]
        },
        "parent": parse(eltern_sd).mandate_id,
        "depth_max": 0,
    }
    for k, v in ueber.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    return issue(c, signer or eltern_key, salt=salz(name))


def liste(
    werte: dict[int, int] | None = None,
    *,
    iat: int = JETZT - 10,
    key: Key = STELLE,
    groesse: int = 16,
) -> str:
    sl = StatusList.empty(groesse)
    for i, w in (werte or {}).items():
        sl.set(i, w)
    return make_list_token(sl, URI, key, iat=iat)


def punkt(
    sd: str, status: str = "valid", *, zuletzt: int = JETZT - 3600, kapazitaet: str = "full"
) -> dict[str, str]:
    mid = parse(sd).mandate_id
    token = make_point_token(
        mid, status, {"last_confirmed": zuletzt, "capacity": kapazitaet}, STELLE, iat=JETZT - 5
    )
    return {f"{PUNKT}/{mid}": token}


def vorlage(
    sd: str,
    holder: Key = AGENT,
    *,
    aud: str = AUD,
    nonce: str = NONCE,
    iat: int = JETZT - 5,
    keep=None,
) -> str:
    from deputize.sdjwt import present

    return present(sd, holder_key=holder, aud=aud, nonce=nonce, iat=iat, keep=keep)


VERTRAUEN = {"issuers": {ISS: [STELLE.public_jwk()]}}
FAELLE: list[dict] = []


def fall(
    titel: str,
    *,
    praesentation: str,
    erwartet: str,
    gruende=(),
    hinweise=(),
    kette=(),
    aktion=None,
    kontext=None,
    listen=None,
    punkte=None,
    policy=None,
    vertrauen=None,
    jetzt: int = JETZT,
    tags=(),
    ref: str = "§ 8",
) -> None:
    nr = len(FAELLE) + 1
    eingabe = {
        "jetzt": jetzt,
        "vertrauen": vertrauen or VERTRAUEN,
        "status": {"lists": {URI: liste()} if listen is None else listen, "points": punkte or {}},
        "anfrage": {
            "presentation": praesentation,
            "chain": list(kette),
            "aud": AUD,
            "nonce": NONCE,
            "action": aktion or ANGEBOT,
            "context": kontext or {},
        },
    }
    if policy:
        eingabe["policy"] = policy
    FAELLE.append(
        {
            "schema": "pruefstand/fall/v1",
            "id": f"{KORPUS}/2026/{nr:04d}",
            "art": "entscheidung",
            "titel": titel,
            "beschreibung": titel,
            "eingabe": eingabe,
            "erwartet": {
                "decision": {"exakt": erwartet},
                "reasons": {"menge": sorted(gruende)},
                "notes": {"menge": sorted(hinweise)},
            },
            "rechtsgrundlage": [{"fundstelle": f"Agent Mandate v1 {ref}", "abgerufen": STAND}],
            "gueltig_ab": STAND,
            "gueltig_bis": None,
            "status": "entwurf",
            "herkunft": {"erzeugt": "ki", "quelle": "corpus/erzeuge.py", "erzeugt_am": STAND},
            "tags": sorted(tags),
        }
    )


def _kopf_tauschen(sd: str, kopf: dict) -> str:
    teile = parse(sd)
    _, inhalt, sig = teile.issuer_jwt.split(".")
    neu = f"{b64e(json.dumps(kopf).encode())}.{inhalt}.{sig}"
    return "~".join([neu, *teile.disclosures]) + "~"


def faelle() -> list[dict]:
    FAELLE.clear()
    R = wurzel("R")

    # --- Form und Kryptographie ----------------------------------------------------------
    fall(
        "Angebot anfragen im Umfang", praesentation=vorlage(R), erwartet="allow", tags=["grundfall"]
    )
    fall(
        "Vorlage nicht lesbar",
        praesentation="kein-sd-jwt",
        erwartet="deny",
        gruende=["malformed"],
        tags=["form"],
    )
    fall(
        "Algorithmus none im Kopf",
        praesentation=vorlage(_kopf_tauschen(R, {"alg": "none", "typ": "dc+sd-jwt"})),
        erwartet="deny",
        gruende=["alg_unsupported"],
        tags=["form", "krypto"],
        ref="§ 2",
    )
    fall(
        "Falscher typ im Kopf",
        praesentation=vorlage(_kopf_tauschen(R, {"alg": "ES256", "typ": "JWT"})),
        erwartet="deny",
        gruende=["typ_invalid"],
        tags=["form"],
        ref="§ 2",
    )
    fremd_d = b64e(json.dumps(["s", "agent", {"operator": "Fremd"}]).encode())
    teile = parse(R)
    untergeschoben = "~".join([teile.issuer_jwt, *teile.disclosures, fremd_d]) + "~"
    fall(
        "Untergeschobene Disclosure",
        praesentation=vorlage(untergeschoben),
        erwartet="deny",
        gruende=["disclosure_unreferenced"],
        tags=["form", "sd-jwt"],
        ref="§ 2",
    )
    doppelt = "~".join([teile.issuer_jwt, teile.disclosures[0], teile.disclosures[0]]) + "~"
    fall(
        "Doppelte Disclosure",
        praesentation=vorlage(doppelt),
        erwartet="deny",
        gruende=["disclosure_duplicate"],
        tags=["form", "sd-jwt"],
        ref="§ 2",
    )
    schutz = b64e(json.dumps(["s", "vct", "urn:etwas-anderes"]).encode())
    roh = {k: v for k, v in grund().items() if k != "principal"}
    roh["_sd"] = [sha256_b64(schutz)]
    roh["_sd_alg"] = "sha-256"
    geschuetzt = sign_jws({"typ": "dc+sd-jwt"}, roh, STELLE) + f"~{schutz}~"
    fall(
        "Aussteller macht einen geschützten Claim offenlegbar",
        praesentation=vorlage(geschuetzt),
        erwartet="deny",
        gruende=["disclosure_invalid"],
        tags=["form", "sd-jwt"],
        ref="§ 2",
    )
    fall(
        "Mandant nicht offengelegt",
        praesentation=vorlage(R, keep=[]),
        erwartet="deny",
        gruende=["schema_invalid"],
        tags=["form", "sd-jwt"],
        ref="§ 2",
    )
    fall(
        "Aussteller nicht in der Vertrauensliste",
        praesentation=vorlage(R),
        erwartet="deny",
        gruende=["issuer_untrusted"],
        vertrauen={"issuers": {}},
        tags=["krypto"],
        ref="§ 5",
    )
    fall(
        "Signatur eines Fremden unter dem Namen der Stelle",
        praesentation=vorlage(wurzel("R-fremd", key=FREMD)),
        erwartet="deny",
        gruende=["signature_invalid"],
        tags=["krypto"],
        ref="§ 5",
    )
    fall(
        "KB-JWT fehlt",
        praesentation=parse(R).without_kb(),
        erwartet="deny",
        gruende=["holder_binding_missing"],
        tags=["kb"],
        ref="§ 4",
    )
    fall(
        "KB-JWT mit fremdem Schlüssel",
        praesentation=vorlage(R, holder=FREMD),
        erwartet="deny",
        gruende=["holder_binding_invalid"],
        tags=["kb"],
        ref="§ 4",
    )
    fall(
        "KB-JWT für andere Gegenpartei",
        praesentation=vorlage(R, aud="https://x.example"),
        erwartet="deny",
        gruende=["kb_aud_mismatch"],
        tags=["kb"],
        ref="§ 4",
    )
    fall(
        "KB-JWT mit alter Nonce",
        praesentation=vorlage(R, nonce="n-alt"),
        erwartet="deny",
        gruende=["kb_nonce_mismatch"],
        tags=["kb"],
        ref="§ 4",
    )
    fall(
        "KB-JWT älter als 300 s",
        praesentation=vorlage(R, iat=JETZT - 301),
        erwartet="deny",
        gruende=["kb_stale"],
        tags=["kb"],
        ref="§ 4",
    )
    haftung = {"text": "Mandant haftet im Umfang des Mandats.", "jurisdiction": "DE"}
    R2 = issue(
        grund(liability=haftung), STELLE, disclosable=["principal", "liability"], salt=salz("R2")
    )
    t = parse(vorlage(R2))
    ohne_haftung = [d for d in t.disclosures if json.loads(b64d(d))[1] != "liability"]
    fall(
        "Disclosure nach dem KB-JWT entfernt",
        praesentation="~".join([t.issuer_jwt, *ohne_haftung, t.kb_jwt]),
        erwartet="deny",
        gruende=["sd_hash_mismatch"],
        tags=["kb", "sd-jwt"],
        ref="§ 4",
    )

    # --- Zeit ----------------------------------------------------------------------------
    fall(
        "Mandat abgelaufen",
        praesentation=vorlage(R, iat=T0 + 90 * TAG - 5),
        jetzt=T0 + 90 * TAG,
        listen={URI: liste(iat=T0 + 90 * TAG - 10)},
        erwartet="deny",
        gruende=["expired"],
        tags=["zeit"],
        ref="§ 3",
    )
    fall(
        "Mandat noch nicht gültig",
        praesentation=vorlage(wurzel("R-spaet", iat=T0 + 3600)),
        erwartet="deny",
        gruende=["not_yet_valid"],
        tags=["zeit"],
        ref="§ 3",
    )
    fall(
        "Laufzeit über der Vorgabe der Gegenpartei",
        praesentation=vorlage(R),
        policy={"max_lifetime_s": 30 * TAG},
        erwartet="deny",
        gruende=["lifetime_exceeds_policy"],
        tags=["zeit"],
        ref="§ 8",
    )
    befristet = grund()["scope"]
    befristet = [{**befristet[0], "valid_until": T0 + 60}, befristet[1]]
    fall(
        "Frist des Scope-Eintrags vorbei",
        praesentation=vorlage(wurzel("R-frist", scope=befristet)),
        erwartet="deny",
        gruende=["scope_expired"],
        tags=["zeit", "umfang"],
        ref="§ 3",
    )

    # --- Umfang ---------------------------------------------------------------------------
    fall(
        "Handlung nicht im Umfang",
        praesentation=vorlage(R),
        aktion={"name": "procure.cancel-order", "channel": "email", "counterparty": LIEFERANTEN},
        erwartet="deny",
        gruende=["action_not_in_scope"],
        tags=["umfang"],
        ref="§ 3",
    )
    fall(
        "Gegenpartei nicht auf der Liste",
        praesentation=vorlage(R),
        aktion={**ANGEBOT, "counterparty": {"classes": ["andere-liste"]}},
        erwartet="deny",
        gruende=["counterparty_not_allowed"],
        tags=["umfang"],
        ref="§ 3",
    )
    nur_acme = wurzel(
        "R-ids",
        scope=[{"action": "procure.request-quote", "counterparty": {"ids": ["acme", "beta"]}}],
    )
    fall(
        "Gegenpartei per Kennung erlaubt",
        praesentation=vorlage(nur_acme),
        aktion={"name": "procure.request-quote", "counterparty": {"id": "beta"}},
        erwartet="allow",
        tags=["umfang"],
        ref="§ 3",
    )
    fall(
        "Gegenpartei per Kennung nicht erlaubt",
        praesentation=vorlage(nur_acme),
        aktion={"name": "procure.request-quote", "counterparty": {"id": "gamma"}},
        erwartet="deny",
        gruende=["counterparty_not_allowed"],
        tags=["umfang"],
        ref="§ 3",
    )
    fall(
        "Kanal Telefon nicht erlaubt",
        praesentation=vorlage(R),
        aktion={**ANGEBOT, "channel": "phone"},
        erwartet="deny",
        gruende=["channel_not_allowed"],
        tags=["umfang"],
        ref="§ 3",
    )
    fall(
        "Lieferung 1.500 € bestätigen",
        praesentation=vorlage(R),
        aktion=kauf("1500"),
        erwartet="allow",
        tags=["grenze"],
        ref="§ 3",
    )
    fall(
        "Lieferung 2.000,01 € eskaliert",
        praesentation=vorlage(R),
        aktion=kauf("2000.01"),
        erwartet="escalate",
        gruende=["escalation_required"],
        tags=["grenze", "eskalation"],
    )
    fall(
        "Lieferung 5.000,01 € über der Grenze",
        praesentation=vorlage(R),
        aktion=kauf("5000.01"),
        erwartet="deny",
        gruende=["limit_exceeded", "escalation_required"],
        tags=["grenze"],
    )
    fall(
        "Lieferung in USD",
        praesentation=vorlage(R),
        aktion=kauf("100", "USD"),
        erwartet="deny",
        gruende=["currency_mismatch", "escalation_required"],
        tags=["grenze"],
    )
    alles = wurzel(
        "R-platzhalter",
        scope=[{"action": "procure.*", "counterparty": {"any": True}}],
        constraints=None,
    )
    fall(
        "Platzhalter deckt Unterhandlung",
        praesentation=vorlage(alles),
        aktion={"name": "procure.return-goods"},
        erwartet="allow",
        tags=["umfang"],
        ref="§ 3",
    )
    fall(
        "Platzhalter deckt nicht die Oberhandlung",
        praesentation=vorlage(alles),
        aktion={"name": "procure"},
        erwartet="deny",
        gruende=["action_not_in_scope"],
        tags=["umfang"],
        ref="§ 3",
    )
    monat = wurzel(
        "R-monat",
        constraints=None,
        scope=[
            {
                "action": "procure.confirm-delivery",
                "counterparty": {"any": True},
                "limit": {"amount": "1000", "currency": "EUR", "per": "month"},
            }
        ],
    )
    m_aktion = {"name": "procure.confirm-delivery", "amount": "400", "currency": "EUR"}
    fall(
        "Monatsgrenze ohne Verbrauchsangabe",
        praesentation=vorlage(monat),
        aktion=m_aktion,
        erwartet="allow",
        hinweise=["limit_period_unchecked"],
        tags=["grenze"],
        ref="§ 3",
    )
    fall(
        "Monatsgrenze mit Verbrauch überschritten",
        praesentation=vorlage(monat),
        aktion=m_aktion,
        kontext={"spent_in_period": "600.01"},
        erwartet="deny",
        gruende=["limit_exceeded"],
        tags=["grenze"],
        ref="§ 3",
    )

    # --- Bedingungen ----------------------------------------------------------------------
    hoechst = wurzel("R-hoechst", constraints={"max_actions": 3})
    fall(
        "Höchstzahl erreicht",
        praesentation=vorlage(hoechst),
        kontext={"actions_used": 3},
        erwartet="deny",
        gruende=["max_actions_exceeded"],
        tags=["bedingung"],
        ref="§ 3",
    )
    fall(
        "Höchstzahl ohne Zähler",
        praesentation=vorlage(hoechst),
        erwartet="allow",
        hinweise=["max_actions_unchecked"],
        tags=["bedingung"],
        ref="§ 3",
    )
    neu = wurzel("R-neu", constraints={"escalate_to_human": [{"when": "counterparty_new"}]})
    fall(
        "Neue Gegenpartei eskaliert",
        praesentation=vorlage(neu),
        kontext={"counterparty_known": False},
        erwartet="escalate",
        gruende=["escalation_required"],
        tags=["eskalation"],
    )
    fall(
        "Bekanntheit der Gegenpartei nicht angegeben",
        praesentation=vorlage(neu),
        erwartet="escalate",
        gruende=["escalation_required"],
        hinweise=["counterparty_known_unspecified"],
        tags=["eskalation"],
    )
    fall(
        "Bekannte Gegenpartei",
        praesentation=vorlage(neu),
        kontext={"counterparty_known": True},
        erwartet="allow",
        tags=["eskalation"],
    )
    per_aktion = wurzel(
        "R-aktion",
        constraints={"escalate_to_human": [{"when": "action", "action": "procure.request-quote"}]},
    )
    fall(
        "Eskalation für eine bestimmte Handlung",
        praesentation=vorlage(per_aktion),
        erwartet="escalate",
        gruende=["escalation_required"],
        tags=["eskalation"],
    )

    # --- Status ----------------------------------------------------------------------------
    for wert, grund_code, titel in (
        (1, "status_revoked", "widerrufen"),
        (2, "status_suspended", "ausgesetzt"),
        (3, "status_extinguished", "erloschen"),
    ):
        fall(
            f"Mandat {titel}",
            praesentation=vorlage(R),
            listen={URI: liste({0: wert})},
            erwartet="deny",
            gruende=[grund_code],
            tags=["status"],
            ref="§ 7",
        )
    fall(
        "Statusliste nicht erreichbar",
        praesentation=vorlage(R),
        listen={},
        erwartet="indeterminate",
        gruende=["status_unavailable"],
        tags=["status"],
        ref="§ 7",
    )
    fall(
        "Statusliste abgelaufen",
        praesentation=vorlage(R),
        listen={URI: liste(iat=JETZT - 3600)},
        erwartet="indeterminate",
        gruende=["status_stale"],
        tags=["status"],
        ref="§ 7",
    )
    fall(
        "Statusliste von fremder Stelle signiert",
        praesentation=vorlage(R),
        listen={URI: liste(key=FREMD)},
        erwartet="indeterminate",
        gruende=["status_unavailable"],
        tags=["status"],
        ref="§ 7",
    )
    fall(
        "Wurzel ohne Status",
        praesentation=vorlage(wurzel("R-ohne", status=None)),
        erwartet="deny",
        gruende=["status_missing"],
        tags=["status"],
        ref="§ 3",
    )
    puls = wurzel("R-puls", constraints={"requires_fresh_pulse_s": TAG})
    fall(
        "Puls vor 1 Stunde",
        praesentation=vorlage(puls),
        punkte=punkt(puls),
        erwartet="allow",
        tags=["status", "puls"],
        ref="§ 7",
    )
    fall(
        "Puls vor 25 Stunden",
        praesentation=vorlage(puls),
        punkte=punkt(puls, zuletzt=JETZT - 25 * 3600),
        erwartet="escalate",
        gruende=["pulse_stale"],
        tags=["status", "puls"],
        ref="§ 7",
    )
    fall(
        "Punktabfrage sagt widerrufen, Liste noch gültig",
        praesentation=vorlage(puls),
        punkte=punkt(puls, "revoked"),
        erwartet="deny",
        gruende=["status_revoked"],
        tags=["status", "puls"],
        ref="§ 7",
    )
    fall(
        "Puls verlangt, Punktabfrage nicht erreichbar",
        praesentation=vorlage(puls),
        erwartet="indeterminate",
        gruende=["status_unavailable"],
        tags=["status", "puls"],
        ref="§ 7",
    )

    # --- Ketten -----------------------------------------------------------------------------
    U = unter("U", R, AGENT, UNTER)
    fall(
        "Untermandat verengt",
        praesentation=vorlage(U, UNTER),
        kette=[R],
        erwartet="allow",
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Untermandat ohne Kette",
        praesentation=vorlage(U, UNTER),
        erwartet="deny",
        gruende=["chain_parent_missing"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Falsches Elternmandat",
        praesentation=vorlage(U, UNTER),
        kette=[wurzel("R-anders", exp=T0 + 80 * TAG)],
        erwartet="deny",
        gruende=["chain_parent_mismatch"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "iss des Glieds passt nicht",
        praesentation=vorlage(
            unter("U-iss", R, AGENT, UNTER, iss="urn:jkt:" + FREMD.thumbprint()), UNTER
        ),
        kette=[R],
        erwartet="deny",
        gruende=["chain_issuer_mismatch"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Glied mit fremdem Schlüssel signiert",
        praesentation=vorlage(unter("U-sig", R, AGENT, UNTER, signer=FREMD), UNTER),
        kette=[R],
        erwartet="deny",
        gruende=["signature_invalid"],
        tags=["kette", "krypto"],
        ref="§ 5",
    )
    fall(
        "Untermandat nimmt andere Handlung auf",
        praesentation=vorlage(
            unter(
                "U-handlung",
                R,
                AGENT,
                UNTER,
                scope=[{"action": "procure.cancel-order", "counterparty": LIEFERANTEN}],
            ),
            UNTER,
        ),
        kette=[R],
        erwartet="deny",
        gruende=["chain_broadens", "action_not_in_scope"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Untermandat mit höherer Grenze",
        praesentation=vorlage(
            unter(
                "U-grenze",
                R,
                AGENT,
                UNTER,
                scope=[
                    {
                        "action": "procure.request-quote",
                        "counterparty": LIEFERANTEN,
                        "channel": ["email"],
                    },
                    {
                        "action": "procure.confirm-delivery",
                        "counterparty": LIEFERANTEN,
                        "limit": {"amount": "9000", "currency": "EUR", "per": "action"},
                        "channel": ["api"],
                    },
                ],
            ),
            UNTER,
        ),
        kette=[R],
        erwartet="deny",
        gruende=["chain_broadens"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Untermandat läuft länger als das Elternmandat",
        praesentation=vorlage(unter("U-lang", R, AGENT, UNTER, exp=T0 + 91 * TAG), UNTER),
        kette=[R],
        erwartet="deny",
        gruende=["chain_broadens", "chain_child_lifetime_exceeds_policy"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Untermandat lässt Eskalation weg",
        praesentation=vorlage(unter("U-esk", R, AGENT, UNTER, constraints=None), UNTER),
        kette=[R],
        erwartet="deny",
        gruende=["chain_broadens"],
        tags=["kette"],
        ref="§ 5",
    )
    U1 = unter("U1", R, AGENT, UNTER, depth_max=1)
    U2 = unter("U2", U1, UNTER, UNTER2, exp=T0 + 6 * TAG)
    fall(
        "Drei Stufen",
        praesentation=vorlage(U2, UNTER2),
        kette=[U1, R],
        erwartet="allow",
        tags=["kette"],
        ref="§ 5",
    )
    U3 = unter("U3", U2, UNTER2, UNTER3, exp=T0 + 5 * TAG)
    fall(
        "Vier Stufen bei depth_max 2",
        praesentation=vorlage(U3, UNTER3),
        kette=[U2, U1, R],
        erwartet="deny",
        gruende=["chain_too_deep", "chain_broadens"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Mandant wechselt in der Kette",
        praesentation=vorlage(
            unter(
                "U-mandant",
                R,
                AGENT,
                UNTER,
                principal={"kind": "person", "id_ref": "pid:jemand-anderes", "lvl": "high"},
            ),
            UNTER,
        ),
        kette=[R],
        erwartet="deny",
        gruende=["chain_principal_mismatch"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Untermandat ohne Status, 40 Tage",
        praesentation=vorlage(unter("U-40", R, AGENT, UNTER, exp=T0 + 40 * TAG), UNTER),
        kette=[R],
        erwartet="deny",
        gruende=["chain_child_lifetime_exceeds_policy"],
        tags=["kette"],
        ref="§ 5",
    )
    fall(
        "Wurzel widerrufen, Untermandat stirbt mit",
        praesentation=vorlage(U, UNTER),
        kette=[R],
        listen={URI: liste({0: 1})},
        erwartet="deny",
        gruende=["status_revoked"],
        tags=["kette", "status"],
        ref="§ 5",
    )
    fall(
        "Elternmandat mit KB-JWT vorgelegt",
        praesentation=vorlage(U, UNTER),
        kette=[vorlage(R)],
        erwartet="deny",
        gruende=["malformed"],
        tags=["kette", "form"],
        ref="§ 5",
    )

    # --- Meta-Mandate -----------------------------------------------------------------------
    kind = {"kind": "person", "id_ref": "pid:beispiel-kind-0002", "lvl": "high"}
    achtzehn = eighteenth_birthday(date(2010, 3, 1))
    M = issue(
        {
            "iss": ISS,
            "iat": T0,
            "exp": achtzehn,
            "vct": PROFILE_VCT,
            "kind": "meta",
            "mode": "minor",
            "holder": {"role": "parent"},
            "principal": kind,
            "cnf": {"jwk": ELTERN.public_jwk()},
            "scope": [
                {
                    "action": "purchase.*",
                    "counterparty": {"any": True},
                    "limit": {"amount": "50", "currency": "EUR", "per": "month"},
                }
            ],
            "evidence_ref": "geburtsurkunde:beispiel",
            "depth_max": 1,
            "status": {"status_list": {"idx": 1, "uri": URI}, "point": PUNKT},
        },
        STELLE,
        disclosable=["principal"],
        salt=salz("M"),
    )
    buch = {"name": "purchase.books", "amount": "12.50", "currency": "EUR"}
    fall(
        "Meta-Mandat handelt selbst",
        praesentation=vorlage(M, ELTERN),
        aktion=buch,
        erwartet="deny",
        gruende=["meta_cannot_act"],
        hinweise=["limit_period_unchecked"],
        tags=["meta"],
        ref="§ 6",
    )
    MK = issue(
        {
            "iss": "urn:jkt:" + ELTERN.thumbprint(),
            "iat": T0,
            "exp": T0 + 30 * TAG,
            "vct": PROFILE_VCT,
            "kind": "mandate",
            "principal": kind,
            "agent": {"operator": "Lern-Agent"},
            "cnf": {"jwk": KIND_AGENT.public_jwk()},
            "scope": [
                {
                    "action": "purchase.books",
                    "counterparty": {"any": True},
                    "limit": {"amount": "20", "currency": "EUR", "per": "month"},
                }
            ],
            "parent": parse(M).mandate_id,
            "depth_max": 0,
        },
        ELTERN,
        disclosable=["principal"],
        salt=salz("MK"),
    )
    fall(
        "Elternteil gibt Lern-Agent 20 € im Monat für Bücher",
        praesentation=vorlage(MK, KIND_AGENT),
        kette=[M],
        aktion=buch,
        erwartet="allow",
        hinweise=["limit_period_unchecked"],
        tags=["meta"],
        ref="§ 6",
    )
    nach18 = achtzehn + 60
    fall(
        "Nach dem 18. Geburtstag erloschen",
        praesentation=vorlage(MK, KIND_AGENT, iat=nach18 - 5),
        kette=[M],
        aktion=buch,
        jetzt=nach18,
        listen={URI: liste(iat=nach18 - 10)},
        erwartet="deny",
        gruende=["expired"],
        hinweise=["limit_period_unchecked"],
        tags=["meta", "zeit"],
        ref="§ 6",
    )
    MK_breit = issue(
        {
            "iss": "urn:jkt:" + ELTERN.thumbprint(),
            "iat": T0,
            "exp": T0 + 30 * TAG,
            "vct": PROFILE_VCT,
            "kind": "mandate",
            "principal": kind,
            "agent": {"operator": "Spiele-Agent"},
            "cnf": {"jwk": KIND_AGENT.public_jwk()},
            "scope": [
                {
                    "action": "purchase.games",
                    "counterparty": {"any": True},
                    "limit": {"amount": "200", "currency": "EUR", "per": "month"},
                }
            ],
            "parent": parse(M).mandate_id,
            "depth_max": 0,
        },
        ELTERN,
        disclosable=["principal"],
        salt=salz("MK-breit"),
    )
    fall(
        "Elternteil gibt mehr, als das Meta-Mandat erlaubt",
        praesentation=vorlage(MK_breit, KIND_AGENT),
        kette=[M],
        aktion={"name": "purchase.games", "amount": "30", "currency": "EUR"},
        erwartet="deny",
        gruende=["chain_broadens"],
        hinweise=["limit_period_unchecked"],
        tags=["meta", "kette"],
        ref="§ 6",
    )
    erblasser = {"kind": "person", "id_ref": "pid:beispiel-erblasser-0003", "lvl": "high"}
    N = issue(
        {
            "iss": ISS,
            "iat": T0,
            "exp": T0 + 180 * TAG,
            "vct": PROFILE_VCT,
            "kind": "meta",
            "mode": "succession",
            "holder": {"role": "executor"},
            "principal": erblasser,
            "cnf": {"jwk": VOLLSTRECKER.public_jwk()},
            "scope": [
                {"action": "account.close", "counterparty": {"any": True}},
                {"action": "data.export", "counterparty": {"any": True}},
            ],
            "evidence_ref": "sterbeurkunde:beispiel",
            "depth_max": 1,
            "status": {"status_list": {"idx": 2, "uri": URI}, "point": PUNKT},
        },
        STELLE,
        disclosable=["principal"],
        salt=salz("N"),
    )
    NK = issue(
        {
            "iss": "urn:jkt:" + VOLLSTRECKER.thumbprint(),
            "iat": T0,
            "exp": T0 + 14 * TAG,
            "vct": PROFILE_VCT,
            "kind": "mandate",
            "principal": erblasser,
            "agent": {"operator": "Nachlass-Agent"},
            "cnf": {"jwk": NACHLASS_AGENT.public_jwk()},
            "scope": [{"action": "account.close", "counterparty": {"ids": ["plattform-a"]}}],
            "parent": parse(N).mandate_id,
            "depth_max": 0,
        },
        VOLLSTRECKER,
        disclosable=["principal"],
        salt=salz("NK"),
    )
    fall(
        "Testamentsvollstrecker lässt Konto schließen",
        praesentation=vorlage(NK, NACHLASS_AGENT),
        kette=[N],
        aktion={"name": "account.close", "counterparty": {"id": "plattform-a"}},
        erwartet="allow",
        tags=["meta", "nachlass"],
        ref="§ 6",
    )
    fall(
        "Nachlass-Agent will Daten exportieren (nicht übertragen)",
        praesentation=vorlage(NK, NACHLASS_AGENT),
        kette=[N],
        aktion={"name": "data.export", "counterparty": {"id": "plattform-a"}},
        erwartet="deny",
        gruende=["action_not_in_scope"],
        tags=["meta", "nachlass"],
        ref="§ 6",
    )

    # --- Grenzen (§ 2): Verschachtelung -----------------------------------------------------
    def verschachtelt(ebenen: int):
        wert: object = 1
        for _ in range(ebenen - 1):
            wert = {"a": wert}
        return wert

    kopf = b64e(json.dumps({"alg": "ES256", "typ": "dc+sd-jwt"}).encode())
    tief = b64e(("[" * 5000 + "]" * 5000).encode())
    fall(
        "Unsignierte Vorlage mit 5000 Ebenen Verschachtelung",
        praesentation=f"{kopf}.{tief}.{b64e(bytes(64))}~",
        erwartet="deny",
        gruende=["malformed"],
        tags=["form", "grenzen"],
        ref="§ 2",
    )
    fall(
        "Untermandat vom Agenten signiert, 33 Ebenen tief",
        praesentation=vorlage(unter("U-tief", R, AGENT, UNTER, agent=verschachtelt(32)), UNTER),
        kette=[R],
        erwartet="deny",
        gruende=["malformed"],
        tags=["grenzen", "kette"],
        ref="§ 2",
    )
    fall(
        "Untermandat 32 Ebenen tief: Grenze selbst ist erlaubt, Schema greift",
        praesentation=vorlage(unter("U-32", R, AGENT, UNTER, agent=verschachtelt(31)), UNTER),
        kette=[R],
        erwartet="deny",
        gruende=["schema_invalid"],
        tags=["grenzen", "kette"],
        ref="§ 2",
    )

    # --- Ketten als Delegate SD-JWT (§ 11) --------------------------------------------------
    def dkind(key: Key = UNTER, **ueber) -> dict:
        c = {
            "iat": T0 + 60,
            "exp": T0 + 7 * TAG,
            "vct": PROFILE_VCT,
            "kind": "mandate",
            "principal": PRINCIPAL,
            "agent": {"operator": "Unteragent"},
            "cnf": {"jwk": key.public_jwk()},
            "scope": [
                {
                    "action": "procure.request-quote",
                    "counterparty": LIEFERANTEN,
                    "channel": ["email"],
                }
            ],
            "constraints": {
                "escalate_to_human": [{"when": "amount_over", "amount": "2000", "currency": "EUR"}]
            },
            "depth_max": 0,
        }
        c.update(ueber)
        return c

    def dsd(wurzel_sd: str, *kinder: tuple[dict, Key], name: str, **opt) -> str:
        aus = wurzel_sd
        for claims, signer in kinder:
            aus = delegieren(aus, claims, signer, iat=T0 + 60, salt=salz(name), **opt)
        return aus

    def dvorlage(d: str, holder: Key = UNTER) -> str:
        return vorlegen(d, holder, aud=AUD, nonce=NONCE, iat=JETZT - 5)

    def umsignieren(d: str, key: Key, *, kopf=None, nutzlast=None, extra=()) -> str:
        """Letzte KB-SD-JWT neu signieren (Kopf/Nutzlast geändert, weitere Disclosures)."""
        rumpf, letzt = d[:-1].rsplit("~~", 1)
        jwt, *disc = letzt.split("~")
        jws = parse_jws(jwt)
        p = dict(jws.payload, **(nutzlast or {}))
        neu = sign_jws(dict(jws.header, **(kopf or {})), p, key)
        return rumpf + "~~" + "~".join([neu, *disc, *extra]) + "~"

    D = dsd(R, (dkind(), AGENT), name="D")
    fall(
        "Delegate SD-JWT: Untermandat verengt",
        praesentation=dvorlage(D),
        erwartet="allow",
        tags=["dsd-jwt", "kette"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT: Bindung über issuer_jwt_hash",
        praesentation=dvorlage(dsd(R, (dkind(), AGENT), name="D-ijh", bindung="issuer_jwt_hash")),
        erwartet="allow",
        tags=["dsd-jwt", "kette"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT: zwei Ebenen, Wurzel erlaubt 2",
        praesentation=dvorlage(
            dsd(R, (dkind(depth_max=1), AGENT), (dkind(UNTER2), UNTER), name="D2"), UNTER2
        ),
        erwartet="allow",
        tags=["dsd-jwt", "kette"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT: Untermandat erweitert die Gegenparteien",
        praesentation=dvorlage(
            dsd(
                R,
                (
                    dkind(
                        scope=[{"action": "procure.request-quote", "counterparty": {"any": True}}]
                    ),
                    AGENT,
                ),
                name="D-breit",
            )
        ),
        erwartet="deny",
        gruende=["chain_broadens"],
        tags=["dsd-jwt", "kette"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT: fremder Schlüssel signiert das Glied",
        praesentation=dvorlage(dsd(R, (dkind(), FREMD), name="D-fremd")),
        erwartet="deny",
        gruende=["signature_invalid"],
        tags=["dsd-jwt", "kette"],
        ref="§ 11",
    )
    R_anders = wurzel("R-anders-d", exp=T0 + 80 * TAG)
    fremdes_glied = dsd(R_anders, (dkind(), AGENT), name="D-tausch")[len(R_anders) :]
    fall(
        "Delegate SD-JWT: Glied aus einer anderen Kette angehängt",
        praesentation=dvorlage(R + fremdes_glied),
        erwartet="deny",
        gruende=["chain_parent_mismatch"],
        tags=["dsd-jwt", "kette"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT: Payload nennt ein anderes Elternmandat",
        praesentation=dvorlage(dsd(R, (dkind(parent="am:sha256:" + "A" * 43), AGENT), name="D-p")),
        erwartet="deny",
        gruende=["chain_parent_mismatch"],
        tags=["dsd-jwt", "kette"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT und zusätzlich chain[]",
        praesentation=dvorlage(D),
        kette=[R],
        erwartet="deny",
        gruende=["malformed"],
        tags=["dsd-jwt", "form"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT ohne KB-JWT des letzten Inhabers",
        praesentation=D,
        erwartet="deny",
        gruende=["holder_binding_missing"],
        tags=["dsd-jwt", "inhaber"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT: Glied mit typ kb+jwt statt kb-sd-jwt+kb",
        praesentation=dvorlage(umsignieren(D, AGENT, kopf={"typ": "kb+jwt"})),
        erwartet="deny",
        gruende=["typ_invalid"],
        tags=["dsd-jwt", "form"],
        ref="§ 11",
    )
    zweite = b64e(
        json.dumps(
            ["s2", dkind(scope=[{"action": "procure.*", "counterparty": {"any": True}}])]
        ).encode()
    )
    alt = parse_jws(D[:-1].rsplit("~~", 1)[1].split("~")[0]).payload["delegate_payload"]
    fall(
        "Delegate SD-JWT: zwei Delegate Payloads offengelegt",
        praesentation=dvorlage(
            umsignieren(
                D,
                AGENT,
                nutzlast={"delegate_payload": [*alt, {"...": sha256_b64(zweite)}]},
                extra=[zweite],
            )
        ),
        erwartet="deny",
        gruende=["disclosure_invalid"],
        tags=["dsd-jwt", "form"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT: KB-JWT über die Wurzel statt über das letzte Glied",
        praesentation=D
        + sign_jws(
            {"typ": "kb+jwt"},
            {"iat": JETZT - 5, "aud": AUD, "nonce": NONCE, "sd_hash": sha256_b64(R)},
            UNTER,
        ),
        erwartet="deny",
        gruende=["sd_hash_mismatch"],
        tags=["dsd-jwt", "inhaber"],
        ref="§ 11",
    )
    fall(
        "Delegate SD-JWT: Wurzel widerrufen, das Untermandat stirbt mit",
        praesentation=dvorlage(D),
        listen={URI: liste({0: 1})},
        erwartet="deny",
        gruende=["status_revoked"],
        tags=["dsd-jwt", "status"],
        ref="§ 11",
    )
    fall(
        "Statusliste von anderer vertrauenswürdiger Stelle: zählt nicht",
        praesentation=vorlage(R),
        listen={URI: liste(key=FREMD)},
        vertrauen={
            "issuers": {
                ISS: [STELLE.public_jwk()],
                "https://andere-stelle.example": [FREMD.public_jwk()],
            }
        },
        erwartet="indeterminate",
        gruende=["status_unavailable"],
        tags=["status", "grenzen"],
        ref="§ 7",
    )
    fall(
        "Grenze im Mandat, Anfrage ohne Betrag: erlaubt, aber mit Hinweis",
        praesentation=vorlage(R),
        aktion={
            "name": "procure.confirm-delivery",
            "channel": "email",
            "counterparty": LIEFERANTEN,
        },
        erwartet="allow",
        hinweise=["limit_amount_missing"],
        tags=["umfang", "grenzen"],
        ref="§ 8",
    )
    return list(FAELLE)


def profil() -> dict:
    from deputize.verify import NOTES, REASONS

    return {
        "schema": "pruefstand/korpus/v1",
        "id": KORPUS,
        "version": VERSION,
        "titel": "Agent Mandate v1 – Prüfung von Vollmachten für KI-Agenten",
        "beschreibung": (
            "Eingabe wie POST /verify, dazu jetzt (Unix-Sekunden), vertrauen (issuers → JWK), "
            "policy (optional) und status (lists: uri → statuslist+jwt, points: url → "
            "mandate-status+jwt). Erwartet: decision exakt, reasons und notes als Menge "
            "(spec § 8). Adapter: lokal deputize.pruefstand_adapter:pruefe. Schlüssel: "
            "Key.test_key(<name>), nur für dieses Korpus. Lizenz vorgeschlagen, "
            "Entscheidung des Inhabers offen."
        ),
        "sprache": "de",
        "lizenz": "CC-BY-4.0",
        "herausgeber": "irot (Deputize)",
        "eingabe_schema": {
            "type": "object",
            "required": ["jetzt", "vertrauen", "anfrage"],
            "properties": {
                "jetzt": {"type": "integer"},
                "vertrauen": {"type": "object", "required": ["issuers"]},
                "policy": {"type": "object"},
                "status": {"type": "object"},
                "anfrage": {
                    "type": "object",
                    "required": ["presentation", "aud", "nonce", "action"],
                },
            },
        },
        "ausgabe_schema": {
            "type": "object",
            "required": ["decision", "reasons", "notes"],
            "properties": {
                "decision": {"enum": ["allow", "escalate", "indeterminate", "deny"]},
                "reasons": {"type": "array", "items": {"enum": sorted(REASONS)}},
                "notes": {"type": "array", "items": {"enum": sorted(NOTES)}},
            },
        },
        "kriterium": {"art": "alle"},
    }


def korpus_yaml() -> str:
    kopf = "# Prüfkorpus für irot Prüfstand – erzeugt von corpus/erzeuge.py, nicht ändern.\n"
    return kopf + yaml.safe_dump(profil(), sort_keys=False, allow_unicode=True, width=100)


def dateien() -> dict[str, str]:
    aus: dict[str, str] = {}
    for f in faelle():
        aus[f"faelle/{f['id'].rsplit('/', 1)[1]}.json"] = (
            json.dumps(f, ensure_ascii=False, indent=2) + "\n"
        )
    aus["korpus.yaml"] = korpus_yaml()
    return aus


def main() -> int:
    for rel, inhalt in dateien().items():
        pfad = ZIEL / rel
        pfad.parent.mkdir(parents=True, exist_ok=True)
        pfad.write_text(inhalt, "utf-8")
    print(f"{len(FAELLE)} Fälle in {ZIEL}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
