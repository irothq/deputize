# SPDX-License-Identifier: Apache-2.0
"""Ausstellen: nur schemagültige Mandate werden signiert."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .jose import Key
from .schema import validate_claims
from .sdjwt import _zufallssalz, issue

STANDARD_OFFENLEGBAR = ("principal", "liability")


class UngueltigesMandat(ValueError):
    def __init__(self, fehler):
        super().__init__("; ".join(f"{f.code} {f.pfad}" for f in fehler))
        self.fehler = fehler


def issue_mandate(
    claims: dict[str, Any],
    key: Key,
    *,
    disclosable: tuple[str, ...] | None = None,
    kid: str | None = None,
    salt: Callable[[], str] = _zufallssalz,
) -> str:
    fehler = validate_claims(claims)
    if fehler:
        raise UngueltigesMandat(fehler)
    if disclosable is None:
        disclosable = tuple(n for n in STANDARD_OFFENLEGBAR if n in claims)
    return issue(claims, key, disclosable=disclosable, kid=kid, salt=salt)
