# SPDX-License-Identifier: Apache-2.0
import pytest
from hilfen import AGENT, FREMD, ISS, STELLE, T0, TAG, UNTER, UNTER2, grundmandat
from pruefhilfen import anfrage, pruefe, unter, wurzel

from deputize.issuer import issue_mandate
from deputize.scope import Context
from deputize.sdjwt import present
from deputize.trust import TrustList
from deputize.verify import Policy, verify


def _kauf(betrag, waehrung="EUR"):
    return anfrage("procure.confirm-delivery", amount=betrag, currency=waehrung)


def test_angebot_anfragen_ist_erlaubt():
    r = pruefe(wurzel())
    assert (r.decision, r.reasons, r.notes) == ("allow", [], [])
    assert r.principal == "key:muster-drehteile"
    assert r.agent_jkt == AGENT.thumbprint()
    assert r.status == {r.mandate_id: "valid"}


@pytest.mark.parametrize(
    ("betrag", "waehrung", "entscheidung", "gruende"),
    [
        ("1500", "EUR", "allow", []),
        ("2000", "EUR", "allow", []),
        ("2000.01", "EUR", "escalate", ["escalation_required"]),
        ("5000", "EUR", "escalate", ["escalation_required"]),
        ("5000.01", "EUR", "deny", ["limit_exceeded", "escalation_required"]),
        ("100", "USD", "deny", ["currency_mismatch", "escalation_required"]),
    ],
)
def test_betragsgrenze_und_eskalation(betrag, waehrung, entscheidung, gruende):
    r = pruefe(wurzel(), action=_kauf(betrag, waehrung))
    assert (r.decision, r.reasons) == (entscheidung, gruende)


@pytest.mark.parametrize(
    ("aktion", "grund"),
    [
        (anfrage("procure.cancel-order"), "action_not_in_scope"),
        (anfrage(counterparty={"classes": ["andere-liste"]}), "counterparty_not_allowed"),
        (anfrage(counterparty={}), "counterparty_not_allowed"),
        (anfrage(channel="phone"), "channel_not_allowed"),
        (anfrage(channel=None), "channel_not_allowed"),
    ],
)
def test_handlung_ausserhalb_des_umfangs(aktion, grund):
    r = pruefe(wurzel(), action=aktion)
    assert (r.decision, r.reasons) == ("deny", [grund])


def test_abgelaufen_und_noch_nicht_gueltig():
    assert pruefe(wurzel(), now=T0 + 90 * TAG).reasons == ["expired"]
    r = pruefe(wurzel(iat=T0 + 3600), now=T0 + 120)
    assert r.reasons == ["not_yet_valid"]


def test_laufzeit_ueber_der_vorgabe_der_gegenpartei():
    from pruefhilfen import trust

    r = pruefe(wurzel(), policy=Policy(trust(), max_lifetime_s=30 * TAG))
    assert r.reasons == ["lifetime_exceeds_policy"]


def test_fremder_aussteller_und_falsche_signatur():
    r = pruefe(wurzel(), policy=Policy(TrustList()))
    assert (r.decision, r.reasons) == ("deny", ["issuer_untrusted"])
    gefaelscht = issue_mandate(grundmandat(), FREMD)
    assert pruefe(gefaelscht).reasons == ["signature_invalid"]


def test_kb_fehlt_oder_falscher_agent():
    from pruefhilfen import anfrage as a
    from pruefhilfen import resolver, trust

    ohne = present(wurzel(), holder_key=None)
    r = verify(
        ohne, aud="x", nonce="y", action=a(), policy=Policy(trust()), resolver=resolver(), now=T0
    )
    assert r.reasons == ["holder_binding_missing"]
    assert pruefe(wurzel(), holder=FREMD).reasons == ["holder_binding_invalid"]
    assert pruefe(wurzel(), kb_iat=T0 + 120 - 301).reasons == ["kb_stale"]


def test_meta_mandat_darf_nicht_selbst_handeln():
    meta = wurzel(kind="meta", mode="minor", holder={"role": "parent"}, agent=None, depth_max=1)
    r = pruefe(meta)
    assert (r.decision, r.reasons) == ("deny", ["meta_cannot_act"])


@pytest.mark.parametrize("text", ["a.b.c~", "kein-sd-jwt", "~", "", "x.y~~"])
def test_unlesbare_vorlage(text):
    from pruefhilfen import resolver, trust

    r = verify(
        text,
        aud="x",
        nonce="y",
        action=anfrage(),
        policy=Policy(trust()),
        resolver=resolver(),
        now=T0,
    )
    assert (r.decision, r.reasons) == ("deny", ["malformed"])


def test_principal_muss_offengelegt_werden():
    from pruefhilfen import resolver, trust

    vorlage = present(wurzel(), holder_key=AGENT, aud="a", nonce="n", iat=T0, keep=[])
    r = verify(
        vorlage,
        aud="a",
        nonce="n",
        action=anfrage(),
        policy=Policy(trust()),
        resolver=resolver(),
        now=T0,
    )
    assert r.reasons == ["schema_invalid"]


# --- Ketten -------------------------------------------------------------------------------


def test_untermandat_verengt_und_ist_erlaubt():
    w = wurzel()
    u = unter(w, AGENT, UNTER)
    r = pruefe(u, chain=[w], holder=UNTER)
    assert (r.decision, r.reasons) == ("allow", [])
    assert len(r.chain_ids) == 2


def test_untermandat_ohne_kette_fehlt_elternteil():
    u = unter(wurzel(), AGENT, UNTER)
    assert pruefe(u, holder=UNTER).reasons == ["chain_parent_missing"]


def test_falsches_elternteil_in_der_kette():
    u = unter(wurzel(), AGENT, UNTER)
    andere = wurzel(exp=T0 + 80 * TAG)
    assert pruefe(u, chain=[andere], holder=UNTER).reasons == ["chain_parent_mismatch"]


def test_aussteller_des_glieds_passt_nicht_zum_elternschluessel():
    w = wurzel()
    u = unter(w, AGENT, UNTER, iss="urn:jkt:" + FREMD.thumbprint())
    assert pruefe(u, chain=[w], holder=UNTER).reasons == ["chain_issuer_mismatch"]


def test_glied_mit_fremdem_schluessel_signiert():
    w = wurzel()
    u = unter(w, AGENT, UNTER, signer=FREMD)
    assert pruefe(u, chain=[w], holder=UNTER).reasons == ["signature_invalid"]


@pytest.mark.parametrize(
    "ueber",
    [
        {"scope": [{"action": "procure.cancel-order", "counterparty": {"any": True}}]},
        {
            "scope": [
                {
                    "action": "procure.request-quote",
                    "counterparty": {"any": True},
                    "channel": ["email"],
                }
            ]
        },
        {
            "scope": [
                {
                    "action": "procure.request-quote",
                    "counterparty": {"classes": ["lieferantenliste:muster"]},
                    "channel": ["email", "phone"],
                }
            ]
        },
        {
            "scope": [
                {
                    "action": "procure.confirm-delivery",
                    "counterparty": {"classes": ["lieferantenliste:muster"]},
                    "limit": {"amount": "6000", "currency": "EUR", "per": "action"},
                    "channel": ["email"],
                }
            ]
        },
        {
            "scope": [
                {
                    "action": "procure.confirm-delivery",
                    "counterparty": {"classes": ["lieferantenliste:muster"]},
                    "channel": ["email"],
                }
            ]
        },
        {"exp": T0 + 91 * TAG},
        {"depth_max": 2},
        {"constraints": None},
        {
            "constraints": {
                "escalate_to_human": [{"when": "amount_over", "amount": "2500", "currency": "EUR"}]
            }
        },
    ],
    ids=[
        "andere-handlung",
        "jede-gegenpartei",
        "mehr-kanaele",
        "hoehere-grenze",
        "ohne-grenze",
        "laenger",
        "tiefer",
        "ohne-eskalation",
        "hoehere-eskalation",
    ],
)
def test_untermandat_das_erweitert_wird_abgelehnt(ueber):
    w = wurzel()
    u = unter(w, AGENT, UNTER, **ueber)
    r = pruefe(u, chain=[w], holder=UNTER)
    assert r.decision == "deny"
    assert "chain_broadens" in r.reasons


def test_platzhalter_im_elternteil_deckt_die_unterhandlung():
    w = wurzel(scope=[{"action": "procure.*", "counterparty": {"any": True}}])
    u = unter(
        w,
        AGENT,
        UNTER,
        scope=[{"action": "procure.request-quote", "counterparty": {"ids": ["acme"]}}],
    )
    r = pruefe(u, chain=[w], holder=UNTER, action=anfrage(counterparty={"id": "acme"}))
    assert (r.decision, r.reasons) == ("allow", [])
    r = pruefe(w, action=anfrage("procure", counterparty={"id": "acme"}))
    assert r.reasons == ["action_not_in_scope"]


def test_drei_stufen_erlaubt_vier_zu_tief():
    w = wurzel()  # depth_max 2
    u1 = unter(w, AGENT, UNTER, depth_max=1)
    u2 = unter(u1, UNTER, UNTER2, exp=T0 + 6 * TAG)
    r = pruefe(u2, chain=[u1, w], holder=UNTER2)
    assert (r.decision, r.reasons) == ("allow", [])
    u3 = unter(u2, UNTER2, FREMD, exp=T0 + 5 * TAG)
    r = pruefe(u3, chain=[u2, u1, w], holder=FREMD)
    assert "chain_too_deep" in r.reasons and r.decision == "deny"


def test_mandant_wechselt_in_der_kette():
    w = wurzel()
    anderer = {"kind": "person", "id_ref": "pid:jemand-anderes", "lvl": "high"}
    u = unter(w, AGENT, UNTER, principal=anderer)
    assert pruefe(u, chain=[w], holder=UNTER).reasons == ["chain_principal_mismatch"]


def test_untermandat_ohne_status_laeuft_zu_lange():
    w = wurzel()
    u = unter(w, AGENT, UNTER, exp=T0 + 40 * TAG)
    assert pruefe(u, chain=[w], holder=UNTER).reasons == ["chain_child_lifetime_exceeds_policy"]


def test_elternmandat_mit_kb_wird_abgelehnt():
    w = wurzel()
    u = unter(w, AGENT, UNTER)
    w_mit_kb = present(w, holder_key=AGENT, aud="a", nonce="b", iat=T0)
    assert pruefe(u, chain=[w_mit_kb], holder=UNTER).reasons == ["malformed"]


# --- Zähler, Perioden, Gegenpartei ---------------------------------------------------------


def test_hoechstzahl_der_handlungen():
    w = wurzel(constraints={"max_actions": 3})
    assert pruefe(w).notes == ["max_actions_unchecked"]
    assert pruefe(w, context=Context(actions_used=2)).decision == "allow"
    r = pruefe(w, context=Context(actions_used=3))
    assert r.reasons == ["max_actions_exceeded"]


def test_monatsgrenze_mit_und_ohne_verbrauch():
    scope = [
        {
            "action": "procure.confirm-delivery",
            "counterparty": {"any": True},
            "limit": {"amount": "1000", "currency": "EUR", "per": "month"},
        }
    ]
    w = wurzel(scope=scope, constraints=None)
    a = anfrage("procure.confirm-delivery", amount="400", currency="EUR", channel=None)
    r = pruefe(w, action=a)
    assert (r.decision, r.notes) == ("allow", ["limit_period_unchecked"])
    assert pruefe(w, action=a, context=Context(spent_in_period="600")).decision == "allow"
    r = pruefe(w, action=a, context=Context(spent_in_period="600.01"))
    assert r.reasons == ["limit_exceeded"]


def test_neue_gegenpartei_eskaliert():
    w = wurzel(constraints={"escalate_to_human": [{"when": "counterparty_new"}]})
    assert pruefe(w, context=Context(counterparty_known=True)).decision == "allow"
    assert pruefe(w, context=Context(counterparty_known=False)).decision == "escalate"
    r = pruefe(w)
    assert (r.decision, r.notes) == ("escalate", ["counterparty_known_unspecified"])


def test_handlung_mit_eskalation_per_aktion():
    w = wurzel(constraints={"escalate_to_human": [{"when": "action", "action": "procure.*"}]})
    assert pruefe(w).reasons == ["escalation_required"]


def test_frist_eines_scope_eintrags():
    scope = grundmandat()["scope"]
    scope[0] = {**scope[0], "valid_until": T0 + TAG}
    w = wurzel(scope=scope)
    assert pruefe(w).decision == "allow"
    r = pruefe(w, now=T0 + TAG + 1)
    assert r.reasons == ["scope_expired"]


def test_ergebnis_als_dict():
    d = pruefe(wurzel()).to_dict()
    assert d["decision"] == "allow" and d["mandate_id"].startswith("am:sha256:")
    assert ISS  # Aussteller bleibt in der Vertrauensliste der Gegenpartei, nicht im Ergebnis
    assert STELLE.thumbprint() not in str(d)
