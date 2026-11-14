# SPDX-License-Identifier: Apache-2.0
"""Ketten als Delegate SD-JWT (draft-ietf-oauth-delegate-sd-jwt-00), spec § 11.

Form: `<SD-JWT>~~<KB-SD-JWT 1>~~…~~<KB-SD-JWT n>~<KB-JWT>`. Jede KB-SD-JWT ist mit dem
`cnf`-Schlüssel des vorigen Glieds signiert, trägt `typ: kb-sd-jwt+kb` und genau eine offengelegte
Delegate Payload: die Claims des Untermandats. Daraus werden dieselben Glieder wie bei `chain[]`;
`iss` und `parent` ergeben sich aus der Bindung und werden nur ergänzt, nie überschrieben.

Lesart des Entwurfs (‑00), wo er offen ist: `sd_hash` einer KB-SD-JWT läuft über das vorige Glied
allein (`<JWT>~<Disclosures>~`), nicht über die ganze Zeichenkette davor.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from .jose import JoseError, Key, b64d, b64e, json_bytes, json_laden, parse_jws, sha256_b64
from .jose import sign_jws
from .sdjwt import NIE_OFFENLEGBAR, SD_ALG, TYP_KB, SdJwt, _zufallssalz, resolve

TYP_KB_SD = "kb-sd-jwt+kb"


def ist_delegiert(text: Any) -> bool:
    """Ein gewöhnliches SD-JWT hat keine leeren Teile; `~~` gibt es nur in einer dSD-JWT."""
    return isinstance(text, str) and "~~" in text


def zerlegen(text: str) -> list[SdJwt]:
    """Teilt eine dSD-JWT[+KB] in [SD-JWT, KB-SD-JWT 1, …]; das KB-JWT hängt am letzten Glied."""
    teile = text.split("~")
    letzt, rumpf = teile[-1], teile[:-1]
    gruppen: list[list[str]] = [[]]
    for t in rumpf:
        if t:
            gruppen[-1].append(t)
        else:
            gruppen.append([])
    if len(gruppen) < 2 or any(not g for g in gruppen):
        raise JoseError("malformed", "dSD-JWT: leeres Glied")
    glieder = [SdJwt(g[0], tuple(g[1:]), None) for g in gruppen]
    glieder[-1] = SdJwt(glieder[-1].issuer_jwt, glieder[-1].disclosures, letzt or None)
    return glieder


def glied_claims(glied: SdJwt, vorher: SdJwt) -> dict[str, Any]:
    """Claims einer KB-SD-JWT: Typ, Bindung an das vorige Glied, genau eine Delegate Payload.

    Die Signatur prüft `verify` mit dem `cnf` des vorigen Glieds, wie bei jeder Kette.
    """
    jws = parse_jws(glied.issuer_jwt)
    if jws.header.get("typ") != TYP_KB_SD:
        raise JoseError("typ_invalid", f"typ={jws.header.get('typ')!r}")
    p = jws.payload
    if not (isinstance(p.get("iat"), int) and isinstance(p.get("aud"), str)):
        raise JoseError("malformed", "KB-SD-JWT ohne iat oder aud")
    if not isinstance(p.get("nonce"), str):
        raise JoseError("malformed", "KB-SD-JWT ohne nonce")
    if "sd_hash" in p:
        gebunden = p["sd_hash"] == sha256_b64(vorher.without_kb())
    else:
        gebunden = p.get("issuer_jwt_hash") == sha256_b64(vorher.issuer_jwt)
    if not gebunden:
        raise JoseError("chain_parent_mismatch", "Bindung an das vorige Glied")
    plaetze = p.get("delegate_payload")
    if not (isinstance(plaetze, list) and plaetze):
        raise JoseError("malformed", "delegate_payload fehlt")
    digests = []
    for platz in plaetze:
        if not (isinstance(platz, dict) and set(platz) == {"..."}):
            raise JoseError("disclosure_invalid", "delegate_payload nur als Digest")
        digests.append(platz["..."])
    nutzlast = [d for d in glied.disclosures if sha256_b64(d) in digests]
    if len(nutzlast) != 1:
        raise JoseError("disclosure_invalid", f"{len(nutzlast)} Delegate Payloads offengelegt")
    inhalt = json_laden(b64d(nutzlast[0]))
    if not (isinstance(inhalt, list) and len(inhalt) == 2 and isinstance(inhalt[1], dict)):
        raise JoseError("disclosure_invalid", "Delegate Payload: erwartet [salt, objekt]")
    objekt = dict(inhalt[1])
    if "_sd_alg" in objekt:
        raise JoseError("disclosure_invalid", "_sd_alg gehört in die KB-SD-JWT")
    objekt["_sd_alg"] = p.get("_sd_alg", SD_ALG)
    return resolve(objekt, [d for d in glied.disclosures if d != nutzlast[0]])


def delegieren(
    vorlage: str,
    claims: dict[str, Any],
    key: Key,
    *,
    iat: int,
    disclosable: Iterable[str] = (),
    salt: Callable[[], str] = _zufallssalz,
    bindung: str = "sd_hash",
) -> str:
    """Hängt ein Untermandat als KB-SD-JWT an (ohne KB-JWT); `key` = Schlüssel des Inhabers.

    `vorlage` ist ein SD-JWT oder eine dSD-JWT, jeweils mit `~` am Ende. `iss` und `parent`
    gehören nicht in `claims`: die Bindung trägt sie.
    """
    if not vorlage.endswith("~") or vorlage.endswith("~~"):
        raise ValueError("Vorlage ohne KB-JWT und mit genau einem ~ am Ende erwartet")
    vorher = SdJwt(*_letztes_glied(vorlage), None)
    offen = set(disclosable)
    if offen & NIE_OFFENLEGBAR or offen - claims.keys():
        raise ValueError(f"nicht offenlegbar: {sorted(offen)}")
    objekt: dict[str, Any] = {k: v for k, v in claims.items() if k not in offen}
    innen = [b64e(json_bytes([salt(), n, claims[n]])) for n in sorted(offen)]
    if innen:
        objekt["_sd"] = sorted(sha256_b64(d) for d in innen)
    aussen = b64e(json_bytes([salt(), objekt]))
    kind = Key.from_jwk(claims["cnf"]["jwk"])
    payload: dict[str, Any] = {
        "iat": iat,
        "aud": "urn:jkt:" + kind.thumbprint(),
        "nonce": salt(),
        "_sd_alg": SD_ALG,
        "delegate_payload": [{"...": sha256_b64(aussen)}],
    }
    if bindung == "sd_hash":
        payload["sd_hash"] = sha256_b64(vorher.without_kb())
    else:
        payload["issuer_jwt_hash"] = sha256_b64(vorher.issuer_jwt)
    jwt = sign_jws({"typ": TYP_KB_SD}, payload, key)
    return vorlage + "~".join(["", jwt, aussen, *innen]) + "~"


def vorlegen(vorlage: str, holder_key: Key, *, aud: str, nonce: str, iat: int) -> str:
    """dSD-JWT+KB: KB-JWT des letzten Inhabers über das letzte Glied (§ 4 gilt unverändert)."""
    jwt, disclosures = _letztes_glied(vorlage)
    letztes = SdJwt(jwt, disclosures, None).without_kb()
    kb = sign_jws(
        {"typ": TYP_KB},
        {"iat": iat, "aud": aud, "nonce": nonce, "sd_hash": sha256_b64(letztes)},
        holder_key,
    )
    return vorlage + kb


def _letztes_glied(vorlage: str) -> tuple[str, tuple[str, ...]]:
    rumpf = vorlage[:-1].split("~~")[-1].split("~")
    return rumpf[0], tuple(rumpf[1:])
