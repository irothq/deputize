# SPDX-License-Identifier: Apache-2.0
"""Token Status List (draft-ietf-oauth-status-list) mit 2 Bit je Mandat, und die Punktabfrage.

Werte: 0 gültig, 1 widerrufen, 2 ausgesetzt, 3 erloschen (anwendungsspezifisch: Tod, Auflösung).
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass
from typing import Any, Protocol

from .jose import JoseError, Key, b64d, b64e, parse_jws, sign_jws

VALID, REVOKED, SUSPENDED, EXTINGUISHED = 0, 1, 2, 3
NAMES = {VALID: "valid", REVOKED: "revoked", SUSPENDED: "suspended", EXTINGUISHED: "extinguished"}
CODES = {v: k for k, v in NAMES.items()}
TYP_LIST = "statuslist+jwt"
TYP_POINT = "mandate-status+jwt"
CAPACITIES = ("full", "guardianship", "succession")
_MAX_ROH = 16 * 1024 * 1024  # Schutz gegen Zip-Bomben


class StatusUnavailable(Exception):
    """Statusquelle nicht erreichbar oder Antwort unbrauchbar."""


@dataclass
class StatusList:
    data: bytearray
    bits: int = 2

    @classmethod
    def empty(cls, size: int, bits: int = 2) -> StatusList:
        return cls(bytearray((size * bits + 7) // 8), bits)

    @property
    def size(self) -> int:
        return len(self.data) * 8 // self.bits

    def _lage(self, idx: int) -> tuple[int, int]:
        if not 0 <= idx < self.size:
            raise IndexError(idx)
        bitpos = idx * self.bits
        return bitpos // 8, bitpos % 8

    def get(self, idx: int) -> int:
        byte, shift = self._lage(idx)
        return (self.data[byte] >> shift) & ((1 << self.bits) - 1)

    def set(self, idx: int, value: int) -> None:
        if not 0 <= value < (1 << self.bits):
            raise ValueError(value)
        byte, shift = self._lage(idx)
        maske = ((1 << self.bits) - 1) << shift
        self.data[byte] = (self.data[byte] & ~maske) | (value << shift)

    def encode(self) -> dict[str, Any]:
        return {"bits": self.bits, "lst": b64e(zlib.compress(bytes(self.data), 9))}

    @classmethod
    def decode(cls, obj: Any) -> StatusList:
        if not isinstance(obj, dict) or obj.get("bits") not in (1, 2, 4, 8):
            raise JoseError("malformed", "status_list.bits")
        try:
            d = zlib.decompressobj()
            roh = d.decompress(b64d(obj.get("lst", "")), _MAX_ROH)
            if d.unconsumed_tail:
                raise JoseError("malformed", "status_list zu groß")
        except zlib.error as exc:
            raise JoseError("malformed", "status_list.lst") from exc
        return cls(bytearray(roh), obj["bits"])


def make_list_token(sl: StatusList, uri: str, key: Key, *, iat: int, ttl: int = 3600) -> str:
    payload = {"sub": uri, "iat": iat, "exp": iat + ttl, "ttl": ttl, "status_list": sl.encode()}
    return sign_jws({"typ": TYP_LIST}, payload, key)


def _gegen_schluessel(token: str, keys: list[Key], typ: str):
    jws = parse_jws(token)
    if jws.header.get("typ") != typ:
        raise JoseError("typ_invalid", typ)
    if not any(k.verify(jws.signing_input.encode("ascii"), jws.signature) for k in keys):
        raise JoseError("signature_invalid", typ)
    return jws.payload


def read_list_token(token: str, keys: list[Key], *, uri: str, now: int) -> StatusList:
    p = _gegen_schluessel(token, keys, TYP_LIST)
    if p.get("sub") != uri:
        raise JoseError("malformed", "sub ≠ uri")
    exp = p.get("exp")
    if isinstance(exp, int) and exp <= now:
        raise JoseError("status_stale")
    return StatusList.decode(p.get("status_list"))


def make_point_token(
    mandate_id: str, status: str, pulse: dict[str, Any], key: Key, *, iat: int, ttl: int = 60
) -> str:
    payload = {"mandate_id": mandate_id, "status": status, "iat": iat, "exp": iat + ttl}
    payload["pulse"] = pulse
    return sign_jws({"typ": TYP_POINT}, payload, key)


def read_point_token(
    token: str, keys: list[Key], *, mandate_id: str, now: int, max_age_s: int
) -> dict[str, Any]:
    p = _gegen_schluessel(token, keys, TYP_POINT)
    status, puls = p.get("status"), p.get("pulse", {})
    if p.get("mandate_id") != mandate_id or not isinstance(status, str) or status not in CODES:
        raise JoseError("malformed", "Punktantwort: status")
    if not isinstance(puls, dict) or not (
        puls.get("capacity") is None or puls.get("capacity") in CAPACITIES
    ):
        raise JoseError("malformed", "Punktantwort: pulse")
    iat, exp = p.get("iat"), p.get("exp")
    if not isinstance(iat, int) or now - iat > max_age_s or (isinstance(exp, int) and exp <= now):
        raise JoseError("status_stale")
    return p


class StatusResolver(Protocol):
    def status_list(self, uri: str) -> str: ...

    def point(self, base: str, mandate_id: str) -> str: ...


class DictResolver:
    """Statusquelle aus dem Speicher: für Prüfungen, das Korpus und Offline-Prüfung."""

    def __init__(self, lists: dict[str, str] | None = None, points: dict[str, str] | None = None):
        self.lists = dict(lists or {})
        self.points = dict(points or {})

    def status_list(self, uri: str) -> str:
        try:
            return self.lists[uri]
        except KeyError as exc:
            raise StatusUnavailable(uri) from exc

    def point(self, base: str, mandate_id: str) -> str:
        try:
            return self.points[f"{base.rstrip('/')}/{mandate_id}"]
        except KeyError as exc:
            raise StatusUnavailable(mandate_id) from exc
