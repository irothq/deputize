# SPDX-License-Identifier: Apache-2.0
"""Wache: Prüfer vor einem Werkzeug. Gibt Herausforderungen aus und prüft jede Vorlage einmal.

Ein Dienst, den ein Agent aufruft (MCP-Server, Webdienst, Skript), braucht zusätzlich zum Prüfer
einen Nonce-Speicher: ohne ihn lässt sich eine abgefangene Vorlage innerhalb ihrer Gültigkeit
(`kb_max_age_s`) wiederholen. Die Wache gibt eine Nonce aus (`herausforderung`), nimmt sie bei der
Prüfung zurück (`pruefen`) und lehnt unbekannte, benutzte und abgelaufene Nonces mit dem Grund
`kb_nonce_mismatch` ab. Kein neuer Grund, keine Speicherung über den Prozess hinaus, keine Adresse.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable

from .scope import Action, Context
from .statuslist import StatusResolver
from .verify import DENY, Policy, Result, verify

MAX_OFFEN = 1024


class Wache:
    def __init__(
        self,
        *,
        policy: Policy,
        resolver: StatusResolver | Callable[[], StatusResolver],
        aud: str,
        clock: Callable[[], int] | None = None,
        nonce_ttl_s: int = 300,
        max_offen: int = MAX_OFFEN,
    ):
        self.policy, self.aud = policy, aud
        self._resolver = resolver
        self.clock = clock or (lambda: int(time.time()))
        self.nonce_ttl_s, self.max_offen = nonce_ttl_s, max_offen
        self._offen: dict[str, int] = {}
        self._lock = threading.Lock()

    def herausforderung(self) -> dict[str, str | int]:
        """Neue Nonce für genau eine Vorlage; bei vollem Speicher fällt die älteste weg."""
        jetzt = self.clock()
        with self._lock:
            self._aufraeumen(jetzt)
            while len(self._offen) >= self.max_offen:
                self._offen.pop(next(iter(self._offen)))
            nonce = secrets.token_urlsafe(16)
            self._offen[nonce] = jetzt + self.nonce_ttl_s
        return {"aud": self.aud, "nonce": nonce, "exp": jetzt + self.nonce_ttl_s}

    def pruefen(
        self,
        vorlage: str,
        *,
        nonce: str,
        action: Action,
        chain: list[str] | tuple[str, ...] = (),
        context: Context | None = None,
    ) -> Result:
        jetzt = self.clock()
        if not self._verbrauche(nonce, jetzt):
            r = Result(DENY, action=action)
            r.reasons = ["kb_nonce_mismatch"]
            r.details = ["kb_nonce_mismatch: Nonce unbekannt, benutzt oder abgelaufen"]
            return r
        resolver = self._resolver() if callable(self._resolver) else self._resolver
        return verify(
            vorlage,
            chain=chain,
            aud=self.aud,
            nonce=nonce,
            action=action,
            context=context,
            policy=self.policy,
            resolver=resolver,
            now=jetzt,
        )

    def _verbrauche(self, nonce: object, jetzt: int) -> bool:
        if not isinstance(nonce, str):
            return False
        with self._lock:
            self._aufraeumen(jetzt)
            return self._offen.pop(nonce, None) is not None

    def _aufraeumen(self, jetzt: int) -> None:
        for n in [n for n, bis in self._offen.items() if bis <= jetzt]:
            del self._offen[n]
