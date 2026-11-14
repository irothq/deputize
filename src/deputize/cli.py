# SPDX-License-Identifier: Apache-2.0
"""Befehlszeile `deputize`. `verify` endet mit 0 allow, 1 deny, 2 indeterminate, 3 escalate.

Jeder Befehl endet mit 4, wenn die Eingabe nicht lesbar ist (Datei fehlt, JSON kaputt, Schlüssel
unbrauchbar, Stelle nicht erreichbar): eine kaputte Eingabe darf nicht wie «deny» aussehen.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .delegate import delegieren, glied_claims, ist_delegiert, vorlegen, zerlegen
from .issuer import issue_mandate
from .jose import JoseError, Key, parse_jws
from .resolver import ChainResolver, HttpResolver
from .scope import Action, Context
from .schema import validate_claims
from .sdjwt import issuer_payload, mandate_id, parse, present, resolve
from .service import LocalResolver, Mandatsstelle, control_token
from .statuslist import DictResolver
from .trust import TrustList
from .verify import NOTES, REASONS, Policy, verify

CODES = {"allow": 0, "deny": 1, "indeterminate": 2, "escalate": 3}
EINGABEFEHLER = 4


def _lesen(pfad: str) -> str:
    return sys.stdin.read() if pfad == "-" else Path(pfad).read_text("utf-8")


def _json(pfad: str) -> Any:
    return json.loads(_lesen(pfad))


def _key(pfad: str) -> Key:
    return Key.from_jwk(_json(pfad))


def _liste(text: str | None) -> tuple[str, ...]:
    return tuple(t.strip() for t in text.split(",") if t.strip()) if text else ()


def _aus(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def cmd_keygen(a) -> int:
    ziel = Path(a.out)
    if ziel.exists():
        print(f"{ziel} gibt es schon", file=sys.stderr)
        return 1
    k = Key.generate()
    # Von Anfang an 0600 und nur neu anlegen: kein Augenblick, in dem andere den Schlüssel lesen.
    fd = os.open(ziel, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(k.private_jwk()) + "\n")
    ziel.chmod(0o600)
    _aus({"public_jwk": k.public_jwk(), "jkt": k.thumbprint()})
    return 0


def cmd_issue(a) -> int:
    offen = _liste(a.disclose) if a.disclose else None
    print(issue_mandate(_json(a.claims), _key(a.key), disclosable=offen))
    return 0


def cmd_validate(a) -> int:
    """Claims gegen das Schema prüfen, bevor man ausstellt: jede Abweichung mit Pfad und Text."""
    fehler = validate_claims(_json(a.claims))
    for f in fehler:
        print(f"{f.pfad}: {f.code} – {f.text}", file=sys.stderr)
    if not fehler:
        print("gültig")
    return 1 if fehler else 0


def cmd_reasons(a) -> int:
    """Alle Gründe mit der Entscheidung, zu der sie führen (spec § 8)."""
    gruppen: dict[str, list[str]] = {}
    for grund, entscheidung in REASONS.items():
        gruppen.setdefault(entscheidung, []).append(grund)
    for entscheidung in ("deny", "indeterminate", "escalate"):
        print(f"{entscheidung}: {', '.join(gruppen.get(entscheidung, []))}")
    print(f"Hinweise (ändern nichts): {', '.join(NOTES)}")
    return 0


def cmd_delegate(a) -> int:
    """Untermandat als KB-SD-JWT anhängen (spec § 11); `--key` = Schlüssel des jetzigen Inhabers."""
    vorlage = _lesen(a.sd_jwt).strip()
    claims, key = _json(a.claims), _key(a.key)
    if not isinstance(claims, dict):
        raise ValueError("--claims: JSON-Objekt erwartet")
    selbst = sorted({"iss", "parent"} & claims.keys())
    if selbst:
        print(f"{', '.join(selbst)} ergibt sich aus der Bindung; bitte weglassen", file=sys.stderr)
        return 1
    letztes = zerlegen(vorlage)[-1] if ist_delegiert(vorlage) else parse(vorlage)
    if letztes.kb_jwt:
        print("Vorlage mit KB-JWT: erst ohne KB-JWT delegieren", file=sys.stderr)
        return 1
    voll = {
        "iss": "urn:jkt:" + key.thumbprint(),
        "parent": mandate_id(letztes.issuer_jwt),
        **claims,
    }
    fehler = validate_claims(voll)
    if fehler:
        for f in fehler:
            print(f"{f.code} {f.pfad}: {f.text}", file=sys.stderr)
        return 1
    offen = _liste(a.disclose)
    iat = a.iat if a.iat is not None else int(time.time())
    print(delegieren(vorlage, claims, key, iat=iat, disclosable=offen))
    return 0


def cmd_inspect(a) -> int:
    text = _lesen(a.sd_jwt).strip()
    if ist_delegiert(text):
        glieder = zerlegen(text)
        aus = []
        for i, g in enumerate(glieder):
            claims = (
                resolve(issuer_payload(g), g.disclosures)
                if i == 0
                else glied_claims(g, glieder[i - 1])
            )
            aus.append({"mandate_id": g.mandate_id, "claims": claims})
        _aus({"glieder": aus, "kb_jwt": glieder[-1].kb_jwt is not None, "geprueft": False})
        return 0
    sd = parse(text)
    kopf = parse_jws(sd.issuer_jwt).header
    _aus(
        {
            "header": kopf,
            "mandate_id": sd.mandate_id,
            "claims": resolve(issuer_payload(sd), sd.disclosures),
            "kb_jwt": sd.kb_jwt is not None,
            "geprueft": False,
        }
    )
    return 0


def cmd_present(a) -> int:
    keep = list(_liste(a.keep)) if a.keep is not None else None
    iat = a.iat if a.iat is not None else int(time.time())
    text = _lesen(a.sd_jwt).strip()
    if ist_delegiert(text):
        if keep is not None:
            print("--keep gilt nicht für Delegate SD-JWT", file=sys.stderr)
            return 1
        print(vorlegen(text, _key(a.key), aud=a.aud, nonce=a.nonce, iat=iat))
        return 0
    print(present(text, holder_key=_key(a.key), aud=a.aud, nonce=a.nonce, iat=iat, keep=keep))
    return 0


def _resolver(a):
    quellen = []
    if a.status_file:
        d = _json(a.status_file)
        quellen.append(DictResolver(d.get("lists"), d.get("points")))
    if not a.offline:
        quellen.append(HttpResolver(allow_http=a.allow_http))
    return ChainResolver(*quellen)


def cmd_verify(a) -> int:
    req = _json(a.request)
    if not isinstance(req, dict):
        raise ValueError("--request: JSON-Objekt erwartet")
    fehlt = [k for k in ("presentation", "aud", "nonce", "action") if k not in req]
    if fehlt:
        raise ValueError(f"--request: es fehlt {', '.join(fehlt)}")
    r = verify(
        req["presentation"],
        chain=req.get("chain") or [],
        aud=req["aud"],
        nonce=req["nonce"],
        action=Action.from_dict(req["action"]),
        context=Context.from_dict(req.get("context")),
        policy=Policy(TrustList.load(a.trust)),
        resolver=_resolver(a),
        now=a.now if a.now is not None else int(time.time()),
    )
    _aus(r.to_dict())
    return CODES[r.decision]


def _stelle(a) -> Mandatsstelle:
    betreiber = [_key(p) for p in (a.operator_key or [])]
    return Mandatsstelle(a.db, _key(a.key), iss=a.iss, base_url=a.base_url, operator_keys=betreiber)


def cmd_stelle_register(a) -> int:
    _stelle(a).register_principal(a.id_ref, _key(a.principal_key))
    _aus({"registered": a.id_ref})
    return 0


def cmd_stelle_issue(a) -> int:
    print(_stelle(a).issue(_json(a.claims)))
    return 0


def cmd_serve(a) -> int:
    from .server import make_server

    stelle = _stelle(a)
    trust = TrustList.load(a.trust) if a.trust else TrustList()
    trust.add(a.iss, stelle.key)
    srv = make_server(
        policy=Policy(trust),
        resolver=ChainResolver(LocalResolver(stelle), HttpResolver()),
        stelle=stelle,
        host=a.host,
        port=a.port,
    )
    print(f"Mandatsstelle auf http://{a.host}:{srv.server_address[1]}", file=sys.stderr)
    with contextlib.suppress(KeyboardInterrupt):
        srv.serve_forever()
    return 0


def cmd_control(a) -> int:
    felder = {}
    for name in ("mandate_id", "principal", "evidence_ref"):
        if getattr(a, name):
            felder[name] = getattr(a, name)
    token = control_token(a.op, _key(a.key), iat=int(time.time()), **felder)
    anfrage = urllib.request.Request(
        a.base_url.rstrip("/") + "/control",
        data=token.encode(),
        method="POST",
        headers={"Content-Type": "application/jwt"},
    )
    try:
        with urllib.request.urlopen(anfrage, timeout=10) as antwort:
            _aus(json.loads(antwort.read()))
            return 0
    except urllib.error.HTTPError as exc:
        roh = exc.read() or b"{}"
        try:
            _aus(json.loads(roh))
        except json.JSONDecodeError:
            print(f"Stelle antwortet {exc.code}: {roh[:200]!r}", file=sys.stderr)
        return 1


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="deputize", description="irot Deputize – Agent Mandate")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keygen", help="P-256-Schlüssel als JWK erzeugen")
    s.add_argument("out")
    s.set_defaults(f=cmd_keygen)

    s = sub.add_parser("issue", help="Mandat aus Claims-JSON selbst ausstellen")
    s.add_argument("--key", required=True)
    s.add_argument("--claims", required=True)
    s.add_argument("--disclose", help="offenlegbare Claims, mit Komma")
    s.set_defaults(f=cmd_issue)

    s = sub.add_parser("validate", help="Claims-JSON gegen das Schema prüfen (ohne auszustellen)")
    s.add_argument("--claims", required=True)
    s.set_defaults(f=cmd_validate)

    s = sub.add_parser("reasons", help="alle Gründe einer Prüfung und ihre Entscheidung")
    s.set_defaults(f=cmd_reasons)

    s = sub.add_parser("delegate", help="Untermandat als Delegate SD-JWT anhängen (spec § 11)")
    s.add_argument("sd_jwt")
    s.add_argument("--key", required=True, help="Schlüssel des jetzigen Inhabers")
    s.add_argument("--claims", required=True, help="Claims des Untermandats, ohne iss/parent")
    s.add_argument("--disclose", help="offenlegbare Claims, mit Komma")
    s.add_argument("--iat", type=int)
    s.set_defaults(f=cmd_delegate)

    s = sub.add_parser("inspect", help="SD-JWT lesen (ohne Prüfung)")
    s.add_argument("sd_jwt")
    s.set_defaults(f=cmd_inspect)

    s = sub.add_parser("present", help="Vorlage mit KB-JWT erzeugen")
    s.add_argument("sd_jwt")
    s.add_argument("--key", required=True)
    s.add_argument("--aud", required=True)
    s.add_argument("--nonce", required=True)
    s.add_argument("--iat", type=int)
    s.add_argument("--keep", help="nur diese Disclosures (Komma); leer = keine")
    s.set_defaults(f=cmd_present)

    s = sub.add_parser("verify", help="Anfrage prüfen")
    s.add_argument("--trust", required=True)
    s.add_argument("--request", required=True)
    s.add_argument("--now", type=int)
    s.add_argument("--status-file", help='{"lists": {uri: token}, "points": {url: token}}')
    s.add_argument("--offline", action="store_true")
    s.add_argument("--allow-http", action="store_true")
    s.set_defaults(f=cmd_verify)

    for name, f, hilfe in (
        ("stelle-register", cmd_stelle_register, "Mandanten mit Steuerschlüssel anlegen"),
        ("stelle-issue", cmd_stelle_issue, "Wurzelmandat mit Statusplatz ausstellen"),
        ("serve", cmd_serve, "HTTP-Dienst starten"),
    ):
        s = sub.add_parser(name, help=hilfe)
        s.add_argument("--db", required=True)
        s.add_argument("--key", required=True)
        s.add_argument("--iss", required=True)
        s.add_argument("--base-url", required=True)
        s.add_argument("--operator-key", action="append")
        if name == "stelle-register":
            s.add_argument("--id-ref", required=True)
            s.add_argument("--principal-key", required=True)
        if name == "stelle-issue":
            s.add_argument("--claims", required=True)
        if name == "serve":
            s.add_argument("--trust")
            s.add_argument("--host", default="127.0.0.1")
            s.add_argument("--port", type=int, default=8085)
        s.set_defaults(f=f)

    s = sub.add_parser("control", help="Steuernachricht an eine Stelle senden")
    s.add_argument(
        "op",
        choices=[
            "revoke",
            "suspend",
            "resume",
            "pulse",
            "suspend_all",
            "extinguish_all",
            "resume_all",
        ],
    )
    s.add_argument("--key", required=True)
    s.add_argument("--base-url", required=True)
    s.add_argument("--mandate-id")
    s.add_argument("--principal")
    s.add_argument("--evidence-ref")
    s.set_defaults(f=cmd_control)
    return p


def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    try:
        return a.f(a)
    except FileNotFoundError as exc:
        return _fehler(f"Datei nicht gefunden: {exc.filename}")
    except json.JSONDecodeError as exc:
        return _fehler(f"kein gültiges JSON ({exc.msg}, Zeile {exc.lineno})")
    except JoseError as exc:
        return _fehler(f"{exc.code}" + (f" – {exc.detail}" if exc.detail else ""))
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        return _fehler(f"Stelle nicht erreichbar ({getattr(exc, 'reason', exc)})")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return _fehler(str(exc) or type(exc).__name__)


def _fehler(text: str) -> int:
    print(f"deputize: Fehler: {text}", file=sys.stderr)
    return EINGABEFEHLER


if __name__ == "__main__":
    sys.exit(main())
