# SPDX-License-Identifier: Apache-2.0
"""Mutationsprobe: ändert in einer Kopie des letzten Commits je eine Stelle der Prüflogik und
verlangt, dass die Tests rot werden. Läuft in einem Prozess, nacheinander; Kopie unter $TMPDIR.

    .venv/bin/python -u werkzeug/mutationen.py [Teilstring …]   # Teilstrings wählen Mutationen aus
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

WURZEL = Path(__file__).resolve().parent.parent
MUTATIONEN = [
    ("src/deputize/verify.py", 'if c["exp"] <= now:', 'if c["exp"] < now:'),
    (
        "src/deputize/verify.py",
        'if max(c["iat"], c.get("nbf", 0)) > now + policy.skew_s:',
        "if False:",
    ),
    (
        "src/deputize/verify.py",
        'schluessel = policy.trust.keys_for(wurzel.claims["iss"])',
        "schluessel = policy.trust.all_keys()",
    ),
    (
        "src/deputize/verify.py",
        'if len(links) - 1 > wurzel["depth_max"]:',
        'if len(links) - 1 > wurzel["depth_max"] + 1:',
    ),
    ("src/deputize/verify.py", 'if kind["principal"] != eltern["principal"]:', "if False:"),
    (
        "src/deputize/verify.py",
        "elif ctx.actions_used >= min(grenzen):",
        "elif ctx.actions_used > min(grenzen):",
    ),
    (
        "src/deputize/verify.py",
        "now - zuletzt > min(pulse_fristen)",
        "now - zuletzt > max(pulse_fristen)",
    ),
    ("src/deputize/scope.py", 'if Decimal(cl["amount"]) > Decimal(pl["amount"]):', "if False:"),
    ("src/deputize/scope.py", "if betrag > grenze:", "if betrag >= grenze:"),
    ("src/deputize/scope.py", 'if child["exp"] > parent["exp"]:', "if False:"),
    (
        "src/deputize/scope.py",
        "return min(ergebnisse, key=lambda r: len(r[0]))",
        "return max(ergebnisse, key=lambda r: len(r[0]))",
    ),
    (
        "src/deputize/scope.py",
        'Decimal(a.amount) > Decimal(esc["amount"])',
        'Decimal(a.amount) >= Decimal(esc["amount"])',
    ),
    ("src/deputize/scope.py", "return art in c and set(c[art]) <= set(p[art])", "return True"),
    ("src/deputize/sdjwt.py", 'if p.get("aud") != aud:', "if False:"),
    ("src/deputize/sdjwt.py", 'if p.get("nonce") != nonce:', "if False:"),
    ("src/deputize/sdjwt.py", 'if p.get("sd_hash") != sha256_b64(sd.without_kb()):', "if False:"),
    ("src/deputize/sdjwt.py", "if digest not in digests:", "if False:"),
    ("src/deputize/jose.py", "if len(sig) != 64:", "if False:"),
    ("src/deputize/jose.py", 'if header.get("alg") != ALG:', "if False:"),
    (
        "src/deputize/jose.py",
        "if priv.public_key().public_numbers() != pub.public_numbers():",
        "if False:",
    ),
    ("src/deputize/statuslist.py", "if isinstance(exp, int) and exp <= now:", "if False:"),
    ("src/deputize/statuslist.py", 'if p.get("sub") != uri:', "if False:"),
    ("src/deputize/statuslist.py", "if d.unconsumed_tail:", "if False:"),
    ("src/deputize/delegate.py", 'if jws.header.get("typ") != TYP_KB_SD:', "if False:"),
    ("src/deputize/delegate.py", "if not gebunden:", "if False:"),
    ("src/deputize/service.py", 'raise ControlError("replay", 409) from exc', "pass"),
    ("src/deputize/service.py", "if jetzt in (REVOKED, EXTINGUISHED):", "if False:"),
    ("src/deputize/server.py", "if laenge > MAX_KOERPER:", "if False:"),
    ("src/deputize/cli.py", "return CODES[r.decision]", "return 0"),
    ("src/deputize/wache.py", "return self._offen.pop(nonce, None) is not None", "return True"),
    ("src/deputize/wache.py", "if not isinstance(nonce, str):", "if False:"),
    (
        "src/deputize/wache.py",
        "for n in [n for n, bis in self._offen.items() if bis <= jetzt]:",
        "for n in []:",
    ),
    ("src/deputize/wache.py", "while len(self._offen) >= self.max_offen:", "while False:"),
    ("beispiele/mcp_lieferant.py", 'if r.decision != "allow":', "if False:"),
    (
        "beispiele/mcp_lieferant.py",
        "if not isinstance(kette, list)",
        "if False and not isinstance(kette, list)",
    ),
    ("src/deputize/service.py", "if eigene:", "if False:"),
    (
        "src/deputize/scope.py",
        "if n is not None and (not isinstance(n, int)",
        "if n is not None and (False and not isinstance(n, int)",
    ),
    (
        "src/deputize/scope.py",
        'if not isinstance(self.counterparty.get("id", ""), str):',
        "if False:",
    ),
    ("src/deputize/statuslist.py", "if not isinstance(puls, dict) or not (", "if False or not ("),
    (
        "src/deputize/resolver.py",
        "if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:",
        "if False:",
    ),
    ("src/deputize/cli.py", "except FileNotFoundError as exc:", "except KeyboardInterrupt as exc:"),
]
LAUF = [
    "-m",
    "pytest",
    "-p",
    "no:cacheprovider",
    "-q",
    "-x",
    "--ignore=tests/test_haertung.py",
    "--ignore=tests/test_ts.py",
    "--ignore=tests/test_pruefstand_runner.py",
]


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="mut-05-", dir=os.environ.get("TMPDIR")))
    try:
        archiv = subprocess.run(
            ["git", "archive", "HEAD"], cwd=WURZEL, capture_output=True, check=True
        )
        subprocess.run(["tar", "-x", "-C", str(tmp)], input=archiv.stdout, check=True)
        lebt = []
        auswahl = [m for m in MUTATIONEN if all(w in m[0] + m[1] for w in sys.argv[1:])]
        for datei, alt, neu in auswahl:
            pfad = tmp / datei
            text = pfad.read_text("utf-8")
            if text.count(alt) != 1:
                print(f"?? {datei}: Stelle nicht eindeutig: {alt[:50]}")
                lebt.append((datei, alt))
                continue
            pfad.write_text(text.replace(alt, neu), "utf-8")
            r = subprocess.run(
                [sys.executable, *LAUF],
                cwd=tmp,
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(tmp / "src")},
            )
            pfad.write_text(text, "utf-8")
            ok = r.returncode != 0
            print(("tot  " if ok else "LEBT ") + f"{datei}: {alt[:60]}")
            if not ok:
                lebt.append((datei, alt))
        print(f"{len(auswahl) - len(lebt)} von {len(auswahl)} Mutationen von den Tests getötet")
        return 1 if lebt else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
