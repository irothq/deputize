# SPDX-License-Identifier: Apache-2.0
"""Statusquellen über HTTP und als Kette mehrerer Quellen."""

from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from .jose import JoseError, parse_jws
from .statuslist import StatusResolver, StatusUnavailable

MAX_ANTWORT = 4 * 1024 * 1024


class HttpResolver:
    """Holt Statuslisten (gespeichert bis exp bzw. ttl) und Punktantworten (nie gespeichert)."""

    def __init__(
        self,
        *,
        timeout_s: float = 5.0,
        allow_http: bool = False,
        clock: Callable[[], float] = time.time,
    ):
        self.timeout_s, self.allow_http, self.clock = timeout_s, allow_http, clock
        self._cache: dict[str, tuple[str, float]] = {}

    def _holen(self, url: str) -> str:
        teile = urllib.parse.urlsplit(url)
        if teile.scheme != "https" and not (self.allow_http and teile.scheme == "http"):
            raise StatusUnavailable(f"Schema nicht erlaubt: {url}")
        anfrage = urllib.request.Request(url, headers={"Accept": "application/jwt"})
        try:
            with urllib.request.urlopen(anfrage, timeout=self.timeout_s) as antwort:
                daten = antwort.read(MAX_ANTWORT + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise StatusUnavailable(url) from exc
        if len(daten) > MAX_ANTWORT:
            raise StatusUnavailable("Antwort zu groß")
        return daten.decode("ascii", "replace").strip()

    def status_list(self, uri: str) -> str:
        jetzt = self.clock()
        treffer = self._cache.get(uri)
        if treffer and treffer[1] > jetzt:
            return treffer[0]
        token = self._holen(uri)
        try:
            p = parse_jws(token).payload
        except JoseError as exc:
            raise StatusUnavailable(uri) from exc
        ttl = p.get("ttl")
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
            ttl = 300  # fehlt oder unbrauchbar: kurz speichern, nicht abbrechen
        bis = jetzt + min(ttl, 86400)
        if isinstance(p.get("exp"), int):
            bis = min(bis, p["exp"])
        self._cache[uri] = (token, bis)
        return token

    def point(self, base: str, mandate_id: str) -> str:
        return self._holen(f"{base.rstrip('/')}/{urllib.parse.quote(mandate_id, safe=':')}")


class ChainResolver:
    """Fragt die Quellen der Reihe nach; die erste, die antwortet, gilt."""

    def __init__(self, *quellen: StatusResolver):
        self.quellen = quellen

    def _erste(self, methode: str, *args: str) -> str:
        letzter: Exception | None = None
        for q in self.quellen:
            try:
                return getattr(q, methode)(*args)
            except StatusUnavailable as exc:
                letzter = exc
        raise StatusUnavailable(str(letzter))

    def status_list(self, uri: str) -> str:
        return self._erste("status_list", uri)

    def point(self, base: str, mandate_id: str) -> str:
        return self._erste("point", base, mandate_id)
