# SPDX-License-Identifier: Apache-2.0
"""HTTP-Dienst: /verify für Gegenparteien, /status und /statuslists ohne Anmeldung, /control.

Protokolliert nur Methode, Routenmuster und Statuscode: keine Adresse, keine Kopfzeilen,
keine Mandatskennung (spec § 10).
"""

from __future__ import annotations

import json
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import IO, Any

from . import PROFILE_VCT, __version__
from .authzen import evaluation_request
from .jose import json_laden
from .scope import Action, Context
from .service import ControlError, Mandatsstelle
from .statuslist import StatusResolver
from .verify import Policy, verify

MAX_KOERPER = 256 * 1024
_STATUS = re.compile(r"^/status/(am:sha256:[A-Za-z0-9_-]{43})$")
_LISTE = re.compile(r"^/statuslists/([0-9]{1,9})$")


class _Fehler(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def make_server(
    *,
    policy: Policy,
    resolver: StatusResolver,
    stelle: Mandatsstelle | None = None,
    host: str = "127.0.0.1",
    port: int = 0,
    log: IO[str] | None = None,
    clock=None,
) -> ThreadingHTTPServer:
    protokoll = log or sys.stderr
    uhr = clock or (stelle.clock if stelle else (lambda: int(time.time())))

    class Handler(BaseHTTPRequestHandler):
        server_version = "agent-mandate"
        sys_version = ""
        _route = "?"

        def log_message(self, format: str, *args: Any) -> None:
            return  # Standardprotokoll enthält die Adresse; eigenes in _antwort

        def _antwort(self, status: int, body: bytes, typ: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", typ)
            self.send_header("Content-Length", str(len(body)))
            cache = "max-age=300" if self._route == "liste" else "no-store"
            self.send_header("Cache-Control", cache)
            self.end_headers()
            self.wfile.write(body)
            protokoll.write(f"{self.command} {self._route} {status}\n")

        def _json(self, status: int, obj: Any) -> None:
            self._antwort(status, json.dumps(obj, ensure_ascii=False).encode(), "application/json")

        def _koerper(self) -> bytes:
            angabe = (self.headers.get("Content-Length") or "0").strip()
            if not angabe.isascii() or not angabe.isdigit():
                raise _Fehler(400, "bad_request")  # auch negativ: sonst liest der Dienst bis EOF
            laenge = int(angabe)
            if laenge > MAX_KOERPER:
                raise _Fehler(413, "too_large")
            return self.rfile.read(laenge)

        def do_GET(self) -> None:
            pfad = self.path.split("?", 1)[0]
            try:
                if pfad == "/gesund":
                    self._route = "/gesund"
                    self._json(200, {"ok": True, "version": __version__, "profile": PROFILE_VCT})
                    return
                if stelle is not None and (m := _STATUS.match(pfad)):
                    self._route = "/status/{id}"
                    try:
                        token = stelle.point_token(m.group(1))
                    except KeyError as exc:
                        raise _Fehler(404, "mandate_unknown") from exc
                    self._antwort(200, token.encode(), "application/jwt")
                    return
                if stelle is not None and (m := _LISTE.match(pfad)):
                    self._route = "liste"
                    try:
                        token = stelle.status_list_token(m.group(1))
                    except KeyError as exc:
                        raise _Fehler(404, "list_unknown") from exc
                    self._antwort(200, token.encode(), "application/statuslist+jwt")
                    return
                self._route = "?"
                raise _Fehler(404, "not_found")
            except _Fehler as f:
                self._json(f.status, {"error": f.code})
            except Exception:  # noqa: BLE001
                # Kein Stacktrace: der Standard druckt die Adresse des Aufrufers (spec § 10).
                self._json(500, {"error": "internal"})

        def do_POST(self) -> None:
            pfad = self.path.split("?", 1)[0]
            try:
                if pfad == "/verify":
                    self._route = "/verify"
                    self._json(200, self._pruefen(self._koerper()))
                    return
                if pfad == "/control" and stelle is not None:
                    self._route = "/control"
                    token = self._koerper().decode("ascii", "replace").strip()
                    try:
                        self._json(200, stelle.control(token))
                    except ControlError as exc:
                        raise _Fehler(exc.http_status, exc.code) from exc
                    return
                self._route = "?"
                raise _Fehler(404, "not_found")
            except _Fehler as f:
                self._json(f.status, {"error": f.code})
            except Exception:  # noqa: BLE001
                # Kein Stacktrace: der Standard druckt die Adresse des Aufrufers (spec § 10).
                self._json(500, {"error": "internal"})

        def _pruefen(self, roh: bytes) -> dict[str, Any]:
            try:
                d = json_laden(roh)
                if not isinstance(d, dict):
                    raise TypeError
                aktion = Action.from_dict(d["action"])
                kontext = Context.from_dict(d.get("context"))
                kette = d.get("chain") or []
                if not isinstance(kette, list) or len(kette) > 8:
                    raise ValueError("chain")
                vorlage, aud, nonce = d["presentation"], d["aud"], d["nonce"]
                if not all(isinstance(x, str) for x in (vorlage, aud, nonce, *kette)):
                    raise TypeError
            except (ValueError, KeyError, TypeError) as exc:
                raise _Fehler(400, "bad_request") from exc
            ergebnis = verify(
                vorlage,
                chain=kette,
                aud=aud,
                nonce=nonce,
                action=aktion,
                context=kontext,
                policy=policy,
                resolver=resolver,
                now=uhr(),
            )
            return {**ergebnis.to_dict(), "authzen": evaluation_request(ergebnis)}

    return _Server((host, port), Handler)


class _Server(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        return  # socketserver druckt sonst Adresse und Stacktrace nach stderr
