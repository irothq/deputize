# SPDX-License-Identifier: Apache-2.0
"""Referenz-Prüfer: Vorlage + Kette + angefragte Handlung → allow / escalate / indeterminate / deny.

Reihenfolge: Form und Kryptographie zuerst (bei Fehler sofort deny, sonst wäre der Inhalt
nicht vertrauenswürdig); danach alle inhaltlichen Prüfungen, deren Gründe gesammelt werden.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .delegate import glied_claims, ist_delegiert, zerlegen
from .jose import JoseError, Key, jwk_thumbprint, parse_jws
from .schema import validate_claims
from .scope import Action, Context, check_request, escalations, narrowing_problems
from .sdjwt import SdJwt, issuer_payload, parse, resolve, verify_kb
from .statuslist import (
    EXTINGUISHED,
    NAMES,
    REVOKED,
    SUSPENDED,
    StatusResolver,
    StatusUnavailable,
    read_list_token,
    read_point_token,
)
from .trust import TrustList

ALLOW, ESCALATE, INDETERMINATE, DENY = "allow", "escalate", "indeterminate", "deny"

# Jeder Grund mit der Entscheidung, zu der er führt (spec § 8; test_spec prüft den Abgleich).
REASONS: dict[str, str] = {
    **dict.fromkeys(
        [
            "malformed",
            "alg_unsupported",
            "typ_invalid",
            "disclosure_invalid",
            "disclosure_unreferenced",
            "disclosure_duplicate",
            "schema_invalid",
            "issuer_untrusted",
            "signature_invalid",
            "holder_binding_missing",
            "holder_binding_invalid",
            "kb_aud_mismatch",
            "kb_nonce_mismatch",
            "kb_stale",
            "sd_hash_mismatch",
            "not_yet_valid",
            "expired",
            "lifetime_exceeds_policy",
            "chain_parent_missing",
            "chain_parent_mismatch",
            "chain_issuer_mismatch",
            "chain_broadens",
            "chain_too_deep",
            "chain_principal_mismatch",
            "chain_child_lifetime_exceeds_policy",
            "meta_cannot_act",
            "status_missing",
            "status_revoked",
            "status_suspended",
            "status_extinguished",
            "action_not_in_scope",
            "counterparty_not_allowed",
            "channel_not_allowed",
            "scope_expired",
            "currency_mismatch",
            "limit_exceeded",
            "max_actions_exceeded",
        ],
        DENY,
    ),
    "status_unavailable": INDETERMINATE,
    "status_stale": INDETERMINATE,
    "pulse_stale": ESCALATE,
    "escalation_required": ESCALATE,
}
NOTES = (
    "limit_period_unchecked",
    "limit_amount_missing",
    "max_actions_unchecked",
    "counterparty_known_unspecified",
)
_STATUS_GRUND = {
    REVOKED: "status_revoked",
    SUSPENDED: "status_suspended",
    EXTINGUISHED: "status_extinguished",
}
_RANG = {DENY: 3, INDETERMINATE: 2, ESCALATE: 1, ALLOW: 0}


@dataclass
class Policy:
    trust: TrustList
    kb_max_age_s: int = 300
    skew_s: int = 60
    max_lifetime_s: int | None = None
    max_unstatused_child_lifetime_s: int = 31 * 86400
    point_max_age_s: int = 120
    require_root_status: bool = True


@dataclass
class Link:
    sd: SdJwt
    claims: dict[str, Any]

    @property
    def mandate_id(self) -> str:
        return self.sd.mandate_id


@dataclass
class Result:
    decision: str
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    mandate_id: str | None = None
    chain_ids: list[str] = field(default_factory=list)
    principal: str | None = None
    agent_jkt: str | None = None
    status: dict[str, str] = field(default_factory=dict)
    capacity: str | None = None
    action: Action | None = None

    def to_dict(self) -> dict[str, Any]:
        d = {
            "decision": self.decision,
            "reasons": self.reasons,
            "notes": self.notes,
            "details": self.details,
            "mandate_id": self.mandate_id,
            "chain_ids": self.chain_ids,
            "principal": self.principal,
            "agent_jkt": self.agent_jkt,
            "status": self.status,
        }
        if self.capacity is not None:
            d["capacity"] = self.capacity
        return d


class _Abbruch(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code, self.detail = code, detail


def _laden(text: str) -> Link:
    try:
        sd = parse(text)
        claims = resolve(issuer_payload(sd), sd.disclosures)
    except JoseError as exc:
        raise _Abbruch(exc.code if exc.code in REASONS else "malformed", str(exc)) from exc
    fehler = validate_claims(claims)
    if fehler:
        raise _Abbruch("schema_invalid", ", ".join(f"{f.code} {f.pfad}" for f in fehler))
    return Link(sd, claims)


def _laden_delegiert(text: str) -> list[Link]:
    """dSD-JWT+KB (spec § 11) → Glieder wie bei `chain[]`, unterstes zuerst."""
    try:
        teile = zerlegen(text)
    except JoseError as exc:
        raise _Abbruch(exc.code, str(exc)) from exc
    links = [_laden(teile[0].without_kb())]
    for glied, vorher in zip(teile[1:], teile, strict=False):
        try:
            claims = glied_claims(glied, vorher)
        except JoseError as exc:
            raise _Abbruch(exc.code if exc.code in REASONS else "malformed", str(exc)) from exc
        eltern = links[-1]
        claims.setdefault("iss", "urn:jkt:" + jwk_thumbprint(eltern.claims["cnf"]["jwk"]))
        claims.setdefault("parent", eltern.mandate_id)
        fehler = validate_claims(claims)
        if fehler:
            raise _Abbruch("schema_invalid", ", ".join(f"{f.code} {f.pfad}" for f in fehler))
        links.append(Link(glied, claims))
    return links[::-1]


def _signatur(link: Link, keys: list[Key]) -> None:
    jws = parse_jws(link.sd.issuer_jwt)
    if not any(k.verify(jws.signing_input.encode("ascii"), jws.signature) for k in keys):
        raise _Abbruch("signature_invalid", link.mandate_id)


def _struktur(links: list[Link], policy: Policy) -> None:
    """Kettenbezug und Signaturen; wirft beim ersten Fehler."""
    for i, link in enumerate(links):
        ist_wurzel = i == len(links) - 1
        if ist_wurzel:
            if "parent" in link.claims:
                raise _Abbruch("chain_parent_missing", link.claims["parent"])
            keys = policy.trust.keys_for(link.claims["iss"])
            if not keys:
                raise _Abbruch("issuer_untrusted", link.claims["iss"])
            _signatur(link, keys)
            continue
        eltern = links[i + 1]
        if link.claims.get("parent") != eltern.mandate_id:
            raise _Abbruch("chain_parent_mismatch", f"Glied {i}")
        eltern_jwk = eltern.claims["cnf"]["jwk"]
        if link.claims["iss"] != "urn:jkt:" + jwk_thumbprint(eltern_jwk):
            raise _Abbruch("chain_issuer_mismatch", f"Glied {i}")
        _signatur(link, [Key.from_jwk(eltern_jwk)])


class _Sammler:
    def __init__(self) -> None:
        self.reasons: list[str] = []
        self.notes: list[str] = []
        self.details: list[str] = []

    def grund(self, code: str, detail: str | None = None) -> None:
        if code not in self.reasons:
            self.reasons.append(code)
        if detail:
            self.details.append(f"{code}: {detail}")

    def hinweis(self, code: str) -> None:
        if code not in self.notes:
            self.notes.append(code)


def _zeit(links: list[Link], policy: Policy, now: int, s: _Sammler) -> None:
    for i, link in enumerate(links):
        c = link.claims
        if max(c["iat"], c.get("nbf", 0)) > now + policy.skew_s:
            s.grund("not_yet_valid", f"Glied {i}")
        if c["exp"] <= now:
            s.grund("expired", f"Glied {i}")
        if policy.max_lifetime_s is not None and c["exp"] - c["iat"] > policy.max_lifetime_s:
            s.grund("lifetime_exceeds_policy", f"Glied {i}")


def _kette(links: list[Link], policy: Policy, s: _Sammler) -> None:
    wurzel = links[-1].claims
    if len(links) - 1 > wurzel["depth_max"]:
        s.grund("chain_too_deep", f"{len(links) - 1} > {wurzel['depth_max']}")
    for i in range(len(links) - 1):
        kind, eltern = links[i].claims, links[i + 1].claims
        for p in narrowing_problems(eltern, kind):
            s.grund("chain_broadens", f"Glied {i} {p}")
        if kind["principal"] != eltern["principal"]:
            s.grund("chain_principal_mismatch", f"Glied {i}")
        laufzeit = kind["exp"] - kind["iat"]
        if "status" not in kind and laufzeit > policy.max_unstatused_child_lifetime_s:
            s.grund("chain_child_lifetime_exceeds_policy", f"Glied {i}")


def _status(
    links: list[Link], policy: Policy, resolver: StatusResolver, now: int, s: _Sammler, r: Result
) -> None:
    wurzel = links[-1]
    if "status" not in wurzel.claims and policy.require_root_status:
        s.grund("status_missing")
    # Status zählt nur, wenn ihn die Stelle signiert, die die Wurzel ausgestellt hat (spec § 6).
    schluessel = policy.trust.keys_for(wurzel.claims["iss"])
    for link in links:
        st = link.claims.get("status")
        if st is None:
            continue
        ref = st["status_list"]
        try:
            liste = read_list_token(
                resolver.status_list(ref["uri"]), schluessel, uri=ref["uri"], now=now
            )
            wert = liste.get(ref["idx"])
        except StatusUnavailable:
            s.grund("status_unavailable", ref["uri"])
            continue
        except JoseError as exc:
            s.grund(
                "status_stale" if exc.code == "status_stale" else "status_unavailable", ref["uri"]
            )
            continue
        except IndexError:
            s.grund("status_unavailable", f"idx {ref['idx']}")
            continue
        r.status[link.mandate_id] = NAMES[wert]
        if wert in _STATUS_GRUND:
            s.grund(_STATUS_GRUND[wert], link.mandate_id)

    pulse_fristen = [
        glied.claims["constraints"]["requires_fresh_pulse_s"]
        for glied in links
        if "requires_fresh_pulse_s" in glied.claims.get("constraints", {})
    ]
    if not pulse_fristen:
        return
    punkt = wurzel.claims.get("status", {}).get("point")
    if not punkt:
        s.grund("status_unavailable", "Puls verlangt, aber keine Punktabfrage")
        return
    try:
        p = read_point_token(
            resolver.point(punkt, wurzel.mandate_id),
            schluessel,
            mandate_id=wurzel.mandate_id,
            now=now,
            max_age_s=policy.point_max_age_s,
        )
    except StatusUnavailable:
        s.grund("status_unavailable", "Punktabfrage")
        return
    except JoseError as exc:
        s.grund("status_stale" if exc.code == "status_stale" else "status_unavailable", "Punkt")
        return
    wert = {v: k for k, v in NAMES.items()}[p["status"]]
    r.status[wurzel.mandate_id] = p["status"]
    if wert in _STATUS_GRUND:
        s.grund(_STATUS_GRUND[wert], "Punktabfrage")
    puls = p.get("pulse") or {}
    r.capacity = puls.get("capacity")
    zuletzt = puls.get("last_confirmed")
    if not isinstance(zuletzt, int) or now - zuletzt > min(pulse_fristen):
        s.grund("pulse_stale", f"letzte Bestätigung {zuletzt}")


def _entscheidung(reasons: list[str]) -> str:
    return max((REASONS[g] for g in reasons), key=_RANG.__getitem__, default=ALLOW)


def verify(
    presentation: str,
    *,
    chain: list[str] | tuple[str, ...] = (),
    aud: str,
    nonce: str,
    action: Action,
    context: Context | None = None,
    policy: Policy,
    resolver: StatusResolver,
    now: int,
) -> Result:
    ctx = context or Context()
    r = Result(DENY, action=action)
    try:
        action.check()
        if ist_delegiert(presentation):
            if chain:
                raise _Abbruch("malformed", "dSD-JWT trägt die Kette selbst")
            links = _laden_delegiert(presentation)
        else:
            links = [_laden(presentation)] + [_laden(t) for t in chain]
        r.mandate_id = links[0].mandate_id
        r.chain_ids = [glied.mandate_id for glied in links]
        r.principal = (
            links[0].claims["principal"]["id_ref"] if "principal" in links[0].claims else None
        )
        if any(glied.sd.kb_jwt for glied in links[1:]):
            raise _Abbruch("malformed", "Elternmandate ohne KB-JWT vorlegen")
        _struktur(links, policy)
        blatt = links[0]
        holder = Key.from_jwk(blatt.claims["cnf"]["jwk"])
        r.agent_jkt = holder.thumbprint()
        try:
            verify_kb(
                blatt.sd,
                holder,
                aud=aud,
                nonce=nonce,
                now=now,
                max_age_s=policy.kb_max_age_s,
                skew_s=policy.skew_s,
            )
        except JoseError as exc:
            raise _Abbruch(exc.code) from exc
    except _Abbruch as exc:
        r.reasons = [exc.code]
        r.details = [f"{exc.code}: {exc.detail}"] if exc.detail else []
        return r
    except (JoseError, ValueError) as exc:
        r.reasons, r.details = ["malformed"], [str(exc)]
        return r

    s = _Sammler()
    if blatt.claims["kind"] == "meta":
        s.grund("meta_cannot_act")
    _zeit(links, policy, now, s)
    _kette(links, policy, s)
    _status(links, policy, resolver, now, s, r)

    gruende, hinweise = check_request(blatt.claims["scope"], action, ctx, now)
    for g in gruende:
        s.grund(g)
    for h in hinweise:
        s.hinweis(h)

    grenzen = [
        glied.claims["constraints"]["max_actions"]
        for glied in links
        if "max_actions" in glied.claims.get("constraints", {})
    ]
    if grenzen:
        if ctx.actions_used is None:
            s.hinweis("max_actions_unchecked")
        elif ctx.actions_used >= min(grenzen):
            s.grund("max_actions_exceeded")

    treffer, hinweise = escalations([glied.claims for glied in links], action, ctx)
    if treffer:
        s.grund("escalation_required")
    for h in hinweise:
        s.hinweis(h)

    r.reasons, r.notes, r.details = s.reasons, s.notes, s.details
    r.decision = _entscheidung(r.reasons)
    return r
