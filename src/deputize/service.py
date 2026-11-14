# SPDX-License-Identifier: Apache-2.0
"""Mandatsstelle: stellt Wurzelmandate aus, führt Statuslisten, Punktabfrage, Puls und Widerruf.

Gespeichert wird je Mandat nur: Kennung, Statusplatz, id_ref des Mandanten, Art, Ablauf.
Keine Handlungen, keine Fragenden, keine IP-Adressen (spec § 10).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable
from datetime import UTC, date, datetime
from typing import Any

from . import PROFILE_VCT
from .issuer import issue_mandate
from .jose import JoseError, Key, b64e, parse_jws, sign_jws
from .sdjwt import parse
from .statuslist import (
    EXTINGUISHED,
    NAMES,
    REVOKED,
    SUSPENDED,
    VALID,
    StatusList,
    StatusUnavailable,
    make_list_token,
    make_point_token,
)

TYP_CONTROL = "mandate-control+jwt"
CONTROL_MAX_AGE_S = 300
LIST_TTL_S = 3600
POINT_TTL_S = 60

_SCHEMA = """
CREATE TABLE IF NOT EXISTS lists (name TEXT PRIMARY KEY, bits INTEGER, data BLOB, next_idx INTEGER);
CREATE TABLE IF NOT EXISTS mandates (
  mandate_id TEXT PRIMARY KEY, list_name TEXT, idx INTEGER, principal_ref TEXT, kind TEXT,
  mode TEXT, exp INTEGER, suspended_by TEXT, UNIQUE(list_name, idx));
CREATE INDEX IF NOT EXISTS mandates_principal ON mandates(principal_ref);
CREATE TABLE IF NOT EXISTS principals (
  id_ref TEXT PRIMARY KEY, jwk TEXT, last_confirmed INTEGER, capacity TEXT);
CREATE TABLE IF NOT EXISTS seen_jti (jti TEXT PRIMARY KEY, exp INTEGER);
"""


class ControlError(Exception):
    """Steuernachricht abgelehnt. `code` geht unverändert an den Absender zurück."""

    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code, self.http_status = code, status


def eighteenth_birthday(birthdate: date) -> int:
    """Ablauf eines Meta-Mandats `minor`: 00:00 UTC am 18. Geburtstag (29.02. → 01.03.)."""
    try:
        tag = birthdate.replace(year=birthdate.year + 18)
    except ValueError:
        tag = date(birthdate.year + 18, 3, 1)
    return int(datetime(tag.year, tag.month, tag.day, tzinfo=UTC).timestamp())


def control_token(op: str, key: Key, *, iat: int, jti: str | None = None, **felder: Any) -> str:
    """Steuernachricht des Mandanten oder der Stelle (revoke, suspend, resume, pulse, …_all)."""
    payload = {"op": op, "iat": iat, "jti": jti or b64e(os.urandom(12)), **felder}
    return sign_jws({"typ": TYP_CONTROL}, payload, key)


class LocalResolver:
    """Statusquelle direkt aus einer Mandatsstelle im selben Prozess."""

    def __init__(self, stelle: Mandatsstelle):
        self.stelle = stelle

    def status_list(self, uri: str) -> str:
        prefix = self.stelle.list_uri("")
        if not uri.startswith(prefix):
            raise StatusUnavailable(uri)
        try:
            return self.stelle.status_list_token(uri[len(prefix) :])
        except KeyError as exc:
            raise StatusUnavailable(uri) from exc

    def point(self, base: str, mandate_id: str) -> str:
        if base.rstrip("/") != f"{self.stelle.base_url}/status":
            raise StatusUnavailable(base)
        try:
            return self.stelle.point_token(mandate_id)
        except KeyError as exc:
            raise StatusUnavailable(mandate_id) from exc


class Mandatsstelle:
    def __init__(
        self,
        db_path: str,
        key: Key,
        *,
        iss: str,
        base_url: str,
        operator_keys: list[Key] | None = None,
        list_size: int = 4096,
        clock: Callable[[], int] | None = None,
    ):
        self.key, self.iss, self.base_url = key, iss, base_url.rstrip("/")
        self.operator_keys = list(operator_keys or [])
        self.list_size = list_size
        self.clock = clock or (lambda: int(time.time()))
        self._lock = threading.RLock()
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.db.executescript(_SCHEMA)

    # --- Hilfen ----------------------------------------------------------------------------

    def list_uri(self, name: str) -> str:
        return f"{self.base_url}/statuslists/{name}"

    def _platz(self) -> tuple[str, int]:
        row = self.db.execute(
            "SELECT name, next_idx FROM lists WHERE next_idx < ? ORDER BY CAST(name AS INTEGER)"
            " LIMIT 1",
            (self.list_size,),
        ).fetchone()
        if row is None:
            nummer = self.db.execute("SELECT COUNT(*) FROM lists").fetchone()[0] + 1
            leer = StatusList.empty(self.list_size)
            self.db.execute(
                "INSERT INTO lists VALUES (?, 2, ?, 0)", (str(nummer), bytes(leer.data))
            )
            row = (str(nummer), 0)
        self.db.execute("UPDATE lists SET next_idx = next_idx + 1 WHERE name = ?", (row[0],))
        return row[0], row[1]

    def _liste(self, name: str) -> StatusList:
        row = self.db.execute("SELECT bits, data FROM lists WHERE name = ?", (name,)).fetchone()
        if row is None:
            raise KeyError(name)
        return StatusList(bytearray(row[1]), row[0])

    def _setze(self, mandate_id: str, wert: int, suspended_by: str | None = None) -> None:
        name, idx = self.db.execute(
            "SELECT list_name, idx FROM mandates WHERE mandate_id = ?", (mandate_id,)
        ).fetchone()
        liste = self._liste(name)
        liste.set(idx, wert)
        self.db.execute("UPDATE lists SET data = ? WHERE name = ?", (bytes(liste.data), name))
        self.db.execute(
            "UPDATE mandates SET suspended_by = ? WHERE mandate_id = ?", (suspended_by, mandate_id)
        )

    def status_of(self, mandate_id: str) -> int:
        row = self.db.execute(
            "SELECT list_name, idx FROM mandates WHERE mandate_id = ?", (mandate_id,)
        ).fetchone()
        if row is None:
            raise KeyError(mandate_id)
        return self._liste(row[0]).get(row[1])

    # --- Mandanten und Ausstellen ----------------------------------------------------------

    def register_principal(self, id_ref: str, key: Key) -> None:
        """Mandant mit Steuerschlüssel (2027: lokaler Schlüssel; später über PID/EBW)."""
        with self._lock:
            self.db.execute(
                "INSERT INTO principals VALUES (?, ?, ?, 'full') ON CONFLICT(id_ref) DO UPDATE"
                " SET jwk = excluded.jwk",
                (id_ref, json.dumps(key.public_jwk()), self.clock()),
            )

    def issue(self, claims: dict[str, Any], *, disclosable: tuple[str, ...] | None = None) -> str:
        """Stellt ein Wurzelmandat aus: setzt iss, iat (falls fehlt), vct und den Statusplatz."""
        eigene = sorted({"iss", "status"} & claims.keys())
        if eigene:
            raise ValueError(f"{', '.join(eigene)} setzt die Stelle selbst")
        ref = claims["principal"]["id_ref"]
        with self._lock:
            if (
                claims["kind"] == "mandate"
                and not self.db.execute(
                    "SELECT 1 FROM principals WHERE id_ref = ?", (ref,)
                ).fetchone()
            ):
                raise ControlError("principal_unknown")
            self.db.execute("BEGIN")
            try:
                name, idx = self._platz()
                voll = {
                    "iss": self.iss,
                    "iat": self.clock(),
                    "vct": PROFILE_VCT,
                    **claims,
                    "status": {
                        "status_list": {"idx": idx, "uri": self.list_uri(name)},
                        "point": f"{self.base_url}/status",
                    },
                }
                sd = issue_mandate(voll, self.key, disclosable=disclosable)
                self.db.execute(
                    "INSERT INTO mandates VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                    (
                        parse(sd).mandate_id,
                        name,
                        idx,
                        ref,
                        voll["kind"],
                        voll.get("mode"),
                        voll["exp"],
                    ),
                )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        return sd

    def issue_meta(
        self,
        *,
        mode: str,
        role: str,
        principal: dict[str, Any],
        holder_key: Key,
        scope: list[dict[str, Any]],
        evidence_ref: str,
        exp: int | None = None,
        birthdate: date | None = None,
        depth_max: int = 1,
    ) -> str:
        """Meta-Mandat auf Nachweis. `minor` läuft spätestens am 18. Geburtstag ab."""
        if mode == "minor":
            if birthdate is None:
                raise ValueError("minor braucht birthdate")
            grenze = eighteenth_birthday(birthdate)
            exp = grenze if exp is None else min(exp, grenze)
        if exp is None:
            raise ValueError("exp fehlt")
        return self.issue(
            {
                "kind": "meta",
                "mode": mode,
                "holder": {"role": role},
                "principal": principal,
                "cnf": {"jwk": holder_key.public_jwk()},
                "scope": scope,
                "evidence_ref": evidence_ref,
                "exp": exp,
                "depth_max": depth_max,
            }
        )

    # --- Status nach außen -----------------------------------------------------------------

    def status_list_token(self, name: str) -> str:
        with self._lock:
            liste = self._liste(name)
        return make_list_token(
            liste, self.list_uri(name), self.key, iat=self.clock(), ttl=LIST_TTL_S
        )

    def point_token(self, mandate_id: str) -> str:
        with self._lock:
            row = self.db.execute(
                "SELECT p.last_confirmed, p.capacity FROM mandates m JOIN principals p"
                " ON p.id_ref = m.principal_ref WHERE m.mandate_id = ?",
                (mandate_id,),
            ).fetchone()
            wert = self.status_of(mandate_id)
        puls = {"last_confirmed": row[0], "capacity": row[1]} if row else {}
        return make_point_token(
            mandate_id, NAMES[wert], puls, self.key, iat=self.clock(), ttl=POINT_TTL_S
        )

    # --- Steuernachrichten -----------------------------------------------------------------

    def _principal_key(self, id_ref: str) -> Key:
        if not isinstance(id_ref, str):
            raise ControlError("malformed")
        row = self.db.execute("SELECT jwk FROM principals WHERE id_ref = ?", (id_ref,)).fetchone()
        if row is None:
            raise ControlError("principal_unknown", 404)
        return Key.from_jwk(json.loads(row[0]))

    def _pruefe_nachricht(self, token: str, keys: list[Key]) -> dict[str, Any]:
        try:
            jws = parse_jws(token)
        except JoseError as exc:
            raise ControlError("malformed") from exc
        if jws.header.get("typ") != TYP_CONTROL:
            raise ControlError("typ_invalid")
        if not any(k.verify(jws.signing_input.encode("ascii"), jws.signature) for k in keys):
            raise ControlError("signature_invalid", 403)
        p = jws.payload
        jetzt, iat, jti = self.clock(), p.get("iat"), p.get("jti")
        if not isinstance(iat, int) or abs(jetzt - iat) > CONTROL_MAX_AGE_S:
            raise ControlError("control_stale")
        if not isinstance(jti, str) or not 8 <= len(jti) <= 128:
            raise ControlError("malformed")
        self.db.execute("DELETE FROM seen_jti WHERE exp < ?", (jetzt,))
        try:
            self.db.execute("INSERT INTO seen_jti VALUES (?, ?)", (jti, iat + CONTROL_MAX_AGE_S))
        except sqlite3.IntegrityError as exc:
            raise ControlError("replay", 409) from exc
        return p

    def control(self, token: str) -> dict[str, Any]:
        """Führt eine signierte Steuernachricht aus (spec § 7)."""
        try:
            op = parse_jws(token).payload.get("op")
        except JoseError as exc:
            raise ControlError("malformed") from exc
        with self._lock:
            if op in ("revoke", "suspend", "resume"):
                return self._einzeln(token, op)
            if op == "pulse":
                return self._puls(token)
            if op in ("suspend_all", "extinguish_all", "resume_all"):
                return self._sammel(token, op)
        raise ControlError("op_unknown")

    def _einzeln(self, token: str, op: str) -> dict[str, Any]:
        mid = parse_jws(token).payload.get("mandate_id")
        if not isinstance(mid, str):
            raise ControlError("malformed")
        row = self.db.execute(
            "SELECT principal_ref, suspended_by FROM mandates WHERE mandate_id = ?", (mid,)
        ).fetchone()
        if row is None:
            raise ControlError("mandate_unknown", 404)
        self._pruefe_nachricht(token, [self._principal_key(row[0])])
        jetzt = self.status_of(mid)
        if op == "revoke":
            if jetzt in (REVOKED, EXTINGUISHED):
                raise ControlError("status_final", 409)
            self._setze(mid, REVOKED)
        elif op == "suspend":
            if jetzt != VALID:
                raise ControlError("status_not_valid", 409)
            self._setze(mid, SUSPENDED, "principal")
        else:
            if jetzt != SUSPENDED or row[1] != "principal":
                raise ControlError("status_not_suspended_by_principal", 409)
            self._setze(mid, VALID)
        return {"mandate_id": mid, "status": NAMES[self.status_of(mid)]}

    def _puls(self, token: str) -> dict[str, Any]:
        ref = parse_jws(token).payload.get("principal")
        self._pruefe_nachricht(token, [self._principal_key(ref)])
        jetzt = self.clock()
        self.db.execute("UPDATE principals SET last_confirmed = ? WHERE id_ref = ?", (jetzt, ref))
        return {"principal": ref, "last_confirmed": jetzt}

    def _sammel(self, token: str, op: str) -> dict[str, Any]:
        if not self.operator_keys:
            raise ControlError("signature_invalid", 403)
        p = self._pruefe_nachricht(token, self.operator_keys)
        ref, beleg = p.get("principal"), p.get("evidence_ref")
        if not isinstance(beleg, str) or not beleg:
            raise ControlError("evidence_missing")
        self._principal_key(ref)
        if op == "suspend_all":
            ziel, kapazitaet = "kind = 'mandate' AND suspended_by IS NULL", "guardianship"
            vorher, nachher, von = (VALID,), SUSPENDED, "operator"
        elif op == "extinguish_all":
            ziel, kapazitaet = "1 = 1", "succession"
            vorher, nachher, von = (VALID, SUSPENDED), EXTINGUISHED, None
        else:
            ziel, kapazitaet = "suspended_by = 'operator'", "full"
            vorher, nachher, von = (SUSPENDED,), VALID, None
        ids = [
            r[0]
            for r in self.db.execute(
                f"SELECT mandate_id FROM mandates WHERE principal_ref = ? AND {ziel}", (ref,)
            )
        ]
        geaendert = [m for m in ids if self.status_of(m) in vorher]
        for m in geaendert:
            self._setze(m, nachher, von)
        self.db.execute("UPDATE principals SET capacity = ? WHERE id_ref = ?", (kapazitaet, ref))
        return {"principal": ref, "changed": len(geaendert), "capacity": kapazitaet}
