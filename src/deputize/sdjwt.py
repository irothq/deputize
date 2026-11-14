# SPDX-License-Identifier: Apache-2.0
"""SD-JWT (RFC 9901) und SD-JWT VC, so weit das Profil es braucht.

Offenlegbar sind nur Claims der obersten Ebene. Form: `<Aussteller-JWT>~<Disclosure>~…~[<KB-JWT>]`.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from .jose import (
    JoseError,
    Key,
    b64d,
    b64e,
    json_bytes,
    json_laden,
    parse_jws,
    sha256_b64,
    sign_jws,
)

TYP_VC = "dc+sd-jwt"
TYP_KB = "kb+jwt"
SD_ALG = "sha-256"
# Diese Namen dürfen nicht offenlegbar sein: ohne sie lässt sich nichts prüfen.
NIE_OFFENLEGBAR = frozenset({"iss", "iat", "nbf", "exp", "vct", "cnf", "status", "parent", "kind"})
_RESERVIERT = frozenset({"_sd", "_sd_alg", "..."})


def _zufallssalz() -> str:
    return b64e(os.urandom(16))


def mandate_id(issuer_jwt: str) -> str:
    """Kennung eines Mandats: Hash des vom Aussteller signierten JWT (ohne Disclosures)."""
    return "am:sha256:" + b64e(hashlib.sha256(issuer_jwt.encode("ascii")).digest())


def issue(
    claims: dict[str, Any],
    key: Key,
    *,
    disclosable: Iterable[str] = (),
    kid: str | None = None,
    salt: Callable[[], str] = _zufallssalz,
) -> str:
    """Stellt ein SD-JWT aus; `disclosable` nennt die Claims, die der Inhaber weglassen darf."""
    offen = set(disclosable)
    if offen & NIE_OFFENLEGBAR:
        raise ValueError(f"nicht offenlegbar: {sorted(offen & NIE_OFFENLEGBAR)}")
    if offen - claims.keys():
        raise ValueError(f"unbekannte Claims: {sorted(offen - claims.keys())}")
    payload: dict[str, Any] = {k: v for k, v in claims.items() if k not in offen}
    disclosures = []
    for name in sorted(offen):
        disclosures.append(b64e(json_bytes([salt(), name, claims[name]])))
    if disclosures:
        payload["_sd"] = sorted(sha256_b64(d) for d in disclosures)
        payload["_sd_alg"] = SD_ALG
    header = {"typ": TYP_VC}
    if kid:
        header["kid"] = kid
    jwt = sign_jws(header, payload, key)
    return "~".join([jwt, *disclosures]) + "~"


@dataclass(frozen=True)
class SdJwt:
    issuer_jwt: str
    disclosures: tuple[str, ...]
    kb_jwt: str | None

    @property
    def mandate_id(self) -> str:
        return mandate_id(self.issuer_jwt)

    def without_kb(self) -> str:
        return "~".join([self.issuer_jwt, *self.disclosures]) + "~"


def parse(text: str) -> SdJwt:
    if not isinstance(text, str) or "~" not in text:
        raise JoseError("malformed", "kein SD-JWT")
    teile = text.split("~")
    jwt, mitte, letzt = teile[0], teile[1:-1], teile[-1]
    if not jwt or any(not d for d in mitte):
        raise JoseError("malformed", "leere Teile im SD-JWT")
    return SdJwt(jwt, tuple(mitte), letzt or None)


def resolve(payload: dict[str, Any], disclosures: Iterable[str]) -> dict[str, Any]:
    """Setzt offengelegte Claims ein; prüft Hash-Bezug, Doppelte und Namenskonflikte."""
    alg = payload.get("_sd_alg", SD_ALG)
    if alg != SD_ALG:
        raise JoseError("sd_alg_unsupported", str(alg))
    digests = payload.get("_sd", [])
    if not isinstance(digests, list) or len(set(digests)) != len(digests):
        raise JoseError("disclosure_invalid", "_sd ungültig")
    claims = {k: v for k, v in payload.items() if k not in ("_sd", "_sd_alg")}
    gesehen: set[str] = set()
    for d in disclosures:
        digest = sha256_b64(d)
        if digest in gesehen:
            raise JoseError("disclosure_duplicate")
        gesehen.add(digest)
        if digest not in digests:
            raise JoseError("disclosure_unreferenced")
        try:
            inhalt = json_laden(b64d(d))
        except JoseError as exc:
            raise JoseError("disclosure_invalid", exc.detail) from exc
        if not (isinstance(inhalt, list) and len(inhalt) == 3 and isinstance(inhalt[1], str)):
            raise JoseError("disclosure_invalid", "erwartet [salt, name, wert]")
        _, name, wert = inhalt
        if name in _RESERVIERT or name in NIE_OFFENLEGBAR or name in claims:
            raise JoseError("disclosure_invalid", f"Name {name!r} nicht erlaubt")
        claims[name] = wert
    return claims


def present(
    sd_jwt: str,
    *,
    holder_key: Key | None,
    aud: str | None = None,
    nonce: str | None = None,
    iat: int | None = None,
    keep: Iterable[str] | None = None,
) -> str:
    """Erzeugt die Vorlage: Disclosures wählen (`keep`, None = alle) und KB-JWT anhängen."""
    teile = parse(sd_jwt)
    if keep is None:
        gewaehlt = list(teile.disclosures)
    else:
        behalten = set(keep)
        gewaehlt = [d for d in teile.disclosures if json.loads(b64d(d))[1] in behalten]
    ohne_kb = "~".join([teile.issuer_jwt, *gewaehlt]) + "~"
    if holder_key is None:
        return ohne_kb
    if aud is None or nonce is None or iat is None:
        raise ValueError("KB-JWT braucht aud, nonce und iat")
    kb = sign_jws(
        {"typ": TYP_KB},
        {"iat": iat, "aud": aud, "nonce": nonce, "sd_hash": sha256_b64(ohne_kb)},
        holder_key,
    )
    return ohne_kb + kb


def verify_kb(
    sd: SdJwt, holder_key: Key, *, aud: str, nonce: str, now: int, max_age_s: int, skew_s: int
) -> None:
    """Prüft das KB-JWT der Vorlage; Fehler als JoseError mit stabilem Code."""
    if sd.kb_jwt is None:
        raise JoseError("holder_binding_missing")
    try:
        jws = parse_jws(sd.kb_jwt)
    except JoseError as exc:
        raise JoseError("holder_binding_invalid", exc.code) from exc
    if jws.header.get("typ") != TYP_KB:
        raise JoseError("holder_binding_invalid", "typ")
    if not holder_key.verify(jws.signing_input.encode("ascii"), jws.signature):
        raise JoseError("holder_binding_invalid", "Signatur")
    p = jws.payload
    if p.get("aud") != aud:
        raise JoseError("kb_aud_mismatch")
    if p.get("nonce") != nonce:
        raise JoseError("kb_nonce_mismatch")
    iat = p.get("iat")
    if not isinstance(iat, int) or iat > now + skew_s or now - iat > max_age_s:
        raise JoseError("kb_stale")
    if p.get("sd_hash") != sha256_b64(sd.without_kb()):
        raise JoseError("sd_hash_mismatch")


def issuer_payload(sd: SdJwt) -> dict[str, Any]:
    """Liest den Aussteller-JWT ohne Signaturprüfung (die prüft `verify`)."""
    jws = parse_jws(sd.issuer_jwt)
    if jws.header.get("typ") != TYP_VC:
        raise JoseError("typ_invalid", f"typ={jws.header.get('typ')!r}")
    return jws.payload
