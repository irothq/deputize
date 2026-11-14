# SPDX-License-Identifier: Apache-2.0
"""Minimales JOSE für das Profil: base64url, ES256 (P-256), JWK, Thumbprint (RFC 7638).

Nur was das Profil braucht; keine Algorithmus-Auswahl durch den Absender (alg ist fest ES256).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

ALG = "ES256"
_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
_N_P256 = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)


class JoseError(ValueError):
    """Formfehler oder ungültige Signatur. `code` ist der stabile Grund für das Prüfergebnis."""

    def __init__(self, code: str, text: str = ""):
        super().__init__(f"{code}: {text}" if text else code)
        self.code = code
        self.detail = text


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str) or not _B64URL.match(text) or len(text) % 4 == 1:
        raise JoseError("malformed", "kein base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise JoseError("malformed", "kein base64url") from exc


def json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


MAX_TIEFE = 32  # tiefer verschachtelt ist kein Mandat, sondern ein Angriff auf den Stapel


def _zu_tief(obj: Any) -> bool:
    offen = [(obj, 1)]
    while offen:
        o, t = offen.pop()
        if t > MAX_TIEFE:
            return True
        if isinstance(o, dict):
            offen.extend((v, t + 1) for v in o.values())
        elif isinstance(o, list):
            offen.extend((v, t + 1) for v in o)
    return False


def json_laden(roh: bytes | str) -> Any:
    """JSON aus fremder Hand: Lesefehler, Rekursion und zu tiefe Verschachtelung → malformed."""
    try:
        obj = json.loads(roh)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise JoseError("malformed", "kein JSON") from exc
    if _zu_tief(obj):
        raise JoseError("malformed", f"tiefer als {MAX_TIEFE} Ebenen")
    return obj


def json_load_b64(text: str) -> Any:
    return json_laden(b64d(text))


def sha256_b64(data: str | bytes) -> str:
    raw = data.encode("ascii") if isinstance(data, str) else data
    return b64e(hashlib.sha256(raw).digest())


@dataclass(frozen=True)
class Key:
    """P-256-Schlüssel; `private` fehlt bei reinen Prüfschlüsseln."""

    public: ec.EllipticCurvePublicKey
    private: ec.EllipticCurvePrivateKey | None = None

    @classmethod
    def generate(cls) -> Key:
        priv = ec.generate_private_key(ec.SECP256R1())
        return cls(priv.public_key(), priv)

    @classmethod
    def from_scalar(cls, scalar: int) -> Key:
        priv = ec.derive_private_key(scalar, ec.SECP256R1())
        return cls(priv.public_key(), priv)

    @classmethod
    def test_key(cls, label: str) -> Key:
        """Fester Testschlüssel aus einem Namen: nur für Beispiele, Korpus und Prüfungen."""
        digest = hashlib.sha256(f"agent-mandate-testkey:{label}".encode()).digest()
        return cls.from_scalar(int.from_bytes(digest, "big") % (_N_P256 - 1) + 1)

    @classmethod
    def from_jwk(cls, jwk: dict[str, Any]) -> Key:
        if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            raise JoseError("key_unsupported", "nur EC P-256")
        try:
            x = int.from_bytes(b64d(jwk["x"]), "big")
            y = int.from_bytes(b64d(jwk["y"]), "big")
            pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        except (KeyError, ValueError) as exc:
            raise JoseError("key_unsupported", "JWK unlesbar") from exc
        priv = None
        if "d" in jwk:
            try:
                priv = ec.derive_private_key(int.from_bytes(b64d(jwk["d"]), "big"), ec.SECP256R1())
            except ValueError as exc:
                raise JoseError("key_unsupported", "d unbrauchbar") from exc
            if priv.public_key().public_numbers() != pub.public_numbers():
                raise JoseError("key_unsupported", "d passt nicht zu x/y")
        return cls(pub, priv)

    def public_jwk(self) -> dict[str, str]:
        nums = self.public.public_numbers()
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": b64e(nums.x.to_bytes(32, "big")),
            "y": b64e(nums.y.to_bytes(32, "big")),
        }

    def private_jwk(self) -> dict[str, str]:
        if self.private is None:
            raise JoseError("key_unsupported", "kein privater Schlüssel")
        d = self.private.private_numbers().private_value.to_bytes(32, "big")
        return {**self.public_jwk(), "d": b64e(d)}

    def thumbprint(self) -> str:
        return jwk_thumbprint(self.public_jwk())

    def sign(self, data: bytes) -> bytes:
        if self.private is None:
            raise JoseError("key_unsupported", "kein privater Schlüssel")
        # Deterministisch (RFC 6979): gleiche Eingabe → gleiche Signatur; das Korpus bleibt stabil.
        der = self.private.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(self, data: bytes, sig: bytes) -> bool:
        if len(sig) != 64:
            return False
        der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        try:
            self.public.verify(der, data, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 für EC-Schlüssel."""
    try:
        canon = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}
    except (KeyError, TypeError) as exc:
        raise JoseError("key_unsupported", "JWK unvollständig") from exc
    return sha256_b64(json.dumps(canon, separators=(",", ":"), sort_keys=True))


def sign_jws(header: dict[str, Any], payload: dict[str, Any], key: Key) -> str:
    head = {"alg": ALG, **{k: v for k, v in header.items() if k != "alg"}}
    signing_input = f"{b64e(json_bytes(head))}.{b64e(json_bytes(payload))}"
    return f"{signing_input}.{b64e(key.sign(signing_input.encode('ascii')))}"


@dataclass(frozen=True)
class Jws:
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: str
    signature: bytes


def parse_jws(token: str) -> Jws:
    if not isinstance(token, str):
        raise JoseError("malformed", "JWS fehlt")
    parts = token.split(".")
    if len(parts) != 3:
        raise JoseError("malformed", "JWS braucht drei Teile")
    header = json_load_b64(parts[0])
    payload = json_load_b64(parts[1])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JoseError("malformed", "Kopf und Inhalt müssen Objekte sein")
    if header.get("alg") != ALG:
        raise JoseError("alg_unsupported", f"alg={header.get('alg')!r}")
    if "crit" in header:
        raise JoseError("malformed", "crit wird nicht unterstützt")
    return Jws(header, payload, f"{parts[0]}.{parts[1]}", b64d(parts[2]))


def verify_jws(token: str, key: Key) -> Jws:
    jws = parse_jws(token)
    if not key.verify(jws.signing_input.encode("ascii"), jws.signature):
        raise JoseError("signature_invalid")
    return jws
