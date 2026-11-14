# SPDX-License-Identifier: Apache-2.0
"""Erzeugt spec/examples/ aus festen Testschlüsseln. Aufruf: .venv/bin/python werkzeug/beispiele.py

Gleiche Eingabe → gleiche Dateien (deterministische Signaturen, Salze); test_beispiele.py prüft das.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from deputize import PROFILE_VCT
from deputize.jose import Key, b64e
from deputize.sdjwt import issue, mandate_id, parse

ZIEL = Path(__file__).resolve().parent.parent / "spec" / "examples"
ISS = "https://mandatsstelle.example"
T0 = int(datetime(2026, 11, 6, tzinfo=UTC).timestamp())
TAG = 86400


def salz(label: str):
    zaehler = iter(range(10**6))
    return lambda: b64e(hashlib.sha256(f"{label}:{next(zaehler)}".encode()).digest()[:16])


def schluessel(label: str) -> dict:
    return Key.test_key(label).public_jwk()


def status(idx: int) -> dict:
    return {"status_list": {"idx": idx, "uri": f"{ISS}/statuslists/1"}, "point": f"{ISS}/status"}


def basis(**claims) -> dict:
    return {"iss": ISS, "iat": T0, "exp": T0 + 90 * TAG, "vct": PROFILE_VCT, **claims}


EINKAUF = basis(
    kind="mandate",
    principal={"kind": "organisation", "id_ref": "key:muster-drehteile", "lvl": "substantial"},
    agent={"operator": "irot Order (Einkaufsagent)"},
    cnf={"jwk": schluessel("agent-einkauf")},
    scope=[
        {
            "action": "procure.request-quote",
            "counterparty": {"classes": ["lieferantenliste:muster"]},
            "channel": ["email", "api"],
        },
        {
            "action": "procure.confirm-delivery",
            "counterparty": {"classes": ["lieferantenliste:muster"]},
            "limit": {"amount": "5000", "currency": "EUR", "per": "action"},
            "channel": ["email", "api"],
        },
    ],
    constraints={
        "escalate_to_human": [{"when": "amount_over", "amount": "2000", "currency": "EUR"}]
    },
    depth_max=1,
    liability={
        "text": "Der Mandant haftet für Handlungen im Umfang dieses Mandats.",
        "jurisdiction": "DE",
    },
    status=status(0),
)

VERKAUF = basis(
    kind="mandate",
    principal={"kind": "organisation", "id_ref": "key:muster-drehteile", "lvl": "substantial"},
    agent={"operator": "irot Order (Verkaufsagent)"},
    cnf={"jwk": schluessel("agent-verkauf")},
    scope=[
        {"action": "sales.quote.list-price", "counterparty": {"any": True}},
        {"action": "sales.confirm-lead-time", "counterparty": {"any": True}},
    ],
    constraints={"escalate_to_human": [{"when": "action", "action": "sales.quote.list-price"}]},
    depth_max=0,
    status=status(1),
)

ANTRAG = basis(
    kind="mandate",
    principal={"kind": "person", "id_ref": "pid:beispiel-0001", "lvl": "high"},
    agent={"operator": "Beispiel-Agent GmbH", "ans": "agent.beispiel.example"},
    cnf={"jwk": schluessel("agent-antrag")},
    scope=[
        {
            "action": "x-gov.request-registration-certificate",
            "description": "Meldebescheinigung beantragen",
            "counterparty": {"classes": ["de-gemeinde"]},
            "channel": ["api"],
            "valid_until": T0 + 30 * TAG,
        }
    ],
    constraints={"max_actions": 3, "requires_fresh_pulse_s": 7 * TAG},
    depth_max=0,
    status=status(2),
)

USTVA = basis(
    kind="mandate",
    principal={"kind": "organisation", "id_ref": "lei:5299000BEISPIEL0001", "lvl": "high"},
    agent={"operator": "Kanzlei-Agent (Steuerberatung)"},
    cnf={"jwk": schluessel("agent-kanzlei")},
    scope=[
        {
            "action": "x-tax.submit-vat-advance-return",
            "description": "Umsatzsteuer-Voranmeldung übermitteln",
            "counterparty": {"ids": ["de-finanzverwaltung"]},
            "channel": ["api"],
        }
    ],
    constraints={"escalate_to_human": [{"when": "counterparty_new"}]},
    depth_max=0,
    status=status(3),
)

INSTANDHALTUNG = basis(
    kind="mandate",
    principal={"kind": "organisation", "id_ref": "key:muster-drehteile", "lvl": "substantial"},
    agent={"operator": "irot Order (Instandhaltungsagent)"},
    cnf={"jwk": schluessel("agent-instandhaltung")},
    scope=[
        {
            "action": "procure.order-spare-part",
            "description": "Verschleißteile nachbestellen, bis 300 € je Teil und 1.000 € je Monat",
            "counterparty": {"classes": ["lieferantenliste:muster"]},
            "limit": {"amount": "300", "currency": "EUR", "per": "action"},
            "channel": ["api"],
        },
        {
            "action": "procure.order-spare-part",
            "counterparty": {"classes": ["lieferantenliste:muster"]},
            "limit": {"amount": "1000", "currency": "EUR", "per": "month"},
            "channel": ["api"],
        },
    ],
    constraints={
        "max_actions": 20,
        "escalate_to_human": [{"when": "amount_over", "amount": "150", "currency": "EUR"}],
    },
    depth_max=0,
    status=status(6),
)

SPEDITION = basis(
    kind="mandate",
    principal={"kind": "organisation", "id_ref": "key:muster-drehteile", "lvl": "substantial"},
    agent={"operator": "irot Order (Versandagent)"},
    cnf={"jwk": schluessel("agent-versand")},
    scope=[
        {
            "action": "logistics.book-pickup",
            "description": "Abholung bei der Spedition buchen, nur über die Schnittstelle",
            "counterparty": {"ids": ["spedition-nord"]},
            "limit": {"amount": "150", "currency": "EUR", "per": "action"},
            "channel": ["api"],
            "valid_until": T0 + 60 * TAG,
        }
    ],
    constraints={"escalate_to_human": [{"when": "counterparty_new"}]},
    depth_max=0,
    status=status(7),
)

META_MINDERJAEHRIG = basis(
    kind="meta",
    mode="minor",
    holder={"role": "parent"},
    principal={"kind": "person", "id_ref": "pid:beispiel-kind-0002", "lvl": "high"},
    cnf={"jwk": schluessel("elternteil")},
    exp=T0 + 365 * TAG,
    scope=[
        {
            "action": "purchase.*",
            "counterparty": {"any": True},
            "limit": {"amount": "50", "currency": "EUR", "per": "month"},
        }
    ],
    evidence_ref="geburtsurkunde:beispiel",
    depth_max=1,
    status=status(4),
)

META_NACHLASS = basis(
    kind="meta",
    mode="succession",
    holder={"role": "executor"},
    principal={"kind": "person", "id_ref": "pid:beispiel-erblasser-0003", "lvl": "high"},
    cnf={"jwk": schluessel("testamentsvollstrecker")},
    scope=[
        {"action": "account.close", "counterparty": {"any": True}},
        {"action": "data.export", "counterparty": {"any": True}},
    ],
    evidence_ref="sterbeurkunde:beispiel",
    depth_max=1,
    status=status(5),
)


def ausgestellt(name: str, claims: dict, key_label: str = "mandatsstelle") -> str:
    return issue(claims, Key.test_key(key_label), disclosable=["principal"], salt=salz(name))


def unter_mandat(eltern_sd: str) -> dict:
    eltern = parse(eltern_sd)
    return {
        "iss": "urn:jkt:" + Key.test_key("agent-einkauf").thumbprint(),
        "iat": T0 + TAG,
        "exp": T0 + 8 * TAG,
        "vct": PROFILE_VCT,
        "kind": "mandate",
        "principal": EINKAUF["principal"],
        "agent": {"operator": "irot Order (Unteragent Angebote)"},
        "cnf": {"jwk": schluessel("agent-unter")},
        "scope": [
            {
                "action": "procure.request-quote",
                "counterparty": {"classes": ["lieferantenliste:muster"]},
                "channel": ["email"],
            }
        ],
        "constraints": EINKAUF["constraints"],
        "parent": mandate_id(eltern.issuer_jwt),
        "depth_max": 0,
    }


# Je Regel eine Änderung an einem gültigen Beispiel und der erwartete Fehler (Code, Pfad).
UNGUELTIG = [
    ("vct-falsch", "01", [["set", "/vct", "urn:agent-mandate:2"]], "schema_invalid", "/vct"),
    ("kind-unbekannt", "01", [["set", "/kind", "power"]], "schema_invalid", "/kind"),
    ("principal-fehlt", "01", [["del", "/principal"]], "schema_invalid", "/"),
    (
        "id-ref-ohne-praefix",
        "01",
        [["set", "/principal/id_ref", "muster"]],
        "schema_invalid",
        "/principal/id_ref",
    ),
    (
        "lvl-unbekannt",
        "01",
        [["set", "/principal/lvl", "maximal"]],
        "schema_invalid",
        "/principal/lvl",
    ),
    ("agent-fehlt", "01", [["del", "/agent"]], "schema_invalid", "/"),
    ("agent-bei-meta", "06", [["set", "/agent", {"operator": "x"}]], "schema_invalid", "/"),
    ("mode-fehlt-bei-meta", "06", [["del", "/mode"]], "schema_invalid", "/"),
    ("meta-ohne-tiefe", "06", [["set", "/depth_max", 0]], "schema_invalid", "/depth_max"),
    (
        "cnf-mit-privatem-schluessel",
        "01",
        [["set", "/cnf/jwk/d", "AAAA"]],
        "schema_invalid",
        "/cnf/jwk",
    ),
    (
        "cnf-falsche-kurve",
        "01",
        [["set", "/cnf/jwk/crv", "P-384"]],
        "schema_invalid",
        "/cnf/jwk/crv",
    ),
    ("scope-leer", "01", [["set", "/scope", []]], "schema_invalid", "/scope"),
    (
        "aktion-grossbuchstaben",
        "01",
        [["set", "/scope/0/action", "Procure.Quote"]],
        "schema_invalid",
        "/scope/0/action",
    ),
    ("aktion-alles", "01", [["set", "/scope/0/action", "*"]], "schema_invalid", "/scope/0/action"),
    (
        "gegenpartei-zwei-arten",
        "01",
        [["set", "/scope/0/counterparty/any", True]],
        "schema_invalid",
        "/scope/0/counterparty",
    ),
    (
        "gegenpartei-leer",
        "01",
        [["set", "/scope/0/counterparty", {}]],
        "schema_invalid",
        "/scope/0/counterparty",
    ),
    (
        "betrag-als-zahl",
        "01",
        [["set", "/scope/1/limit/amount", 5000]],
        "schema_invalid",
        "/scope/1/limit/amount",
    ),
    (
        "betrag-drei-nachkommastellen",
        "01",
        [["set", "/scope/1/limit/amount", "5000.001"]],
        "schema_invalid",
        "/scope/1/limit/amount",
    ),
    (
        "waehrung-klein",
        "01",
        [["set", "/scope/1/limit/currency", "eur"]],
        "schema_invalid",
        "/scope/1/limit/currency",
    ),
    (
        "zeitraum-unbekannt",
        "01",
        [["set", "/scope/1/limit/per", "week"]],
        "schema_invalid",
        "/scope/1/limit/per",
    ),
    (
        "kanal-unbekannt",
        "01",
        [["set", "/scope/0/channel", ["fax"]]],
        "schema_invalid",
        "/scope/0/channel/0",
    ),
    (
        "eskalation-unbekannt",
        "01",
        [["set", "/constraints/escalate_to_human/0", {"when": "always"}]],
        "schema_invalid",
        "/constraints/escalate_to_human/0",
    ),
    ("tiefe-zu-gross", "01", [["set", "/depth_max", 9]], "schema_invalid", "/depth_max"),
    (
        "rechtsordnung-klein",
        "01",
        [["set", "/liability/jurisdiction", "de"]],
        "schema_invalid",
        "/liability/jurisdiction",
    ),
    ("parent-format", "01", [["set", "/parent", "am:md5:abc"]], "schema_invalid", "/parent"),
    (
        "scope-fremdes-feld",
        "01",
        [["set", "/scope/0/discount", "10%"]],
        "schema_invalid",
        "/scope/0",
    ),
    (
        "status-ohne-idx",
        "01",
        [["del", "/status/status_list/idx"]],
        "schema_invalid",
        "/status/status_list",
    ),
    ("exp-vor-iat", "01", [["set", "/exp", T0 - 1]], "exp_not_after_iat", "/exp"),
    ("nbf-nach-exp", "01", [["set", "/nbf", T0 + 91 * TAG]], "nbf_not_before_exp", "/nbf"),
    (
        "valid-until-nach-exp",
        "03",
        [["set", "/scope/0/valid_until", T0 + 91 * TAG]],
        "valid_until_outside_lifetime",
        "/scope/0/valid_until",
    ),
    (
        "meta-mit-elternteil",
        "06",
        [["set", "/parent", "am:sha256:" + "A" * 43]],
        "meta_must_be_root",
        "/parent",
    ),
]


def dateien() -> dict[str, str]:
    gueltig = {
        "01-einkauf-pyme": (
            "Einkaufsagent der Pyme: Angebote anfragen, Lieferung bestätigen ≤ 5.000 €",
            EINKAUF,
        ),
        "02-verkauf-listenpreise": (
            "Verkaufsagent: Listenpreise und Lieferzeiten, keine Rabatte",
            VERKAUF,
        ),
        "03-antrag-gemeinde": (
            "Privatperson: Meldebescheinigung über Agent beantragen, mit Puls",
            ANTRAG,
        ),
        "04-ustva-kanzlei": ("Unternehmen → Kanzlei-Agent: UStVA übermitteln", USTVA),
        "08-instandhaltung-ersatzteile": (
            "Instandhaltungsagent: Ersatzteile nachbestellen, 300 € je Teil, 1.000 € im Monat",
            INSTANDHALTUNG,
        ),
        "09-spedition-abholung": (
            "Versandagent: Abholung bei einer bekannten Spedition buchen, bis 150 €",
            SPEDITION,
        ),
        "06-meta-minderjaehrig": (
            "Meta-Mandat Elternteil für Minderjährigen (bis 18)",
            META_MINDERJAEHRIG,
        ),
        "07-meta-nachlass": (
            "Meta-Mandat Testamentsvollstrecker nach Tod des Mandanten",
            META_NACHLASS,
        ),
    }
    aus: dict[str, str] = {}
    sd_einkauf = None
    for name, (beschreibung, claims) in gueltig.items():
        sd = ausgestellt(name, claims)
        if name.startswith("01"):
            sd_einkauf = sd
        aus[f"gueltig/{name}.json"] = _json(
            {"beschreibung": beschreibung, "claims": claims, "sd_jwt": sd}
        )
    unter = unter_mandat(sd_einkauf)
    sd_unter = issue(unter, Key.test_key("agent-einkauf"), salt=salz("05"))
    aus["gueltig/05-unter-mandat.json"] = _json(
        {
            "beschreibung": "Untermandat des Einkaufsagenten: nur Angebote per E-Mail, 7 Tage",
            "claims": unter,
            "sd_jwt": sd_unter,
        }
    )
    regeln = [
        {"regel": r, "basis": b, "aenderung": a, "erwartet": {"code": c, "pfad": p}}
        for r, b, a, c, p in UNGUELTIG
    ]
    aus["ungueltig.json"] = _json(regeln)
    keys = {
        label: Key.test_key(label).public_jwk()
        for label in (
            "mandatsstelle",
            "agent-einkauf",
            "agent-verkauf",
            "agent-antrag",
            "agent-kanzlei",
            "agent-unter",
            "agent-instandhaltung",
            "agent-versand",
            "elternteil",
            "testamentsvollstrecker",
        )
    }
    aus["testschluessel.json"] = _json(
        {"hinweis": "Nur Testschlüssel (Key.test_key)", "keys": keys}
    )
    return aus


def _json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


def main() -> int:
    for rel, inhalt in dateien().items():
        pfad = ZIEL / rel
        pfad.parent.mkdir(parents=True, exist_ok=True)
        pfad.write_text(inhalt, "utf-8")
    print(f"{len(dateien())} Dateien in {ZIEL}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
