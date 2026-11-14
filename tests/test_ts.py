# SPDX-License-Identifier: Apache-2.0
"""Der TypeScript-Port läuft mit: dieselben 71 Korpusfälle und 31 Schemaregeln (node --test)."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

TS = Path(__file__).resolve().parent.parent / "ts"


@pytest.mark.skipif(shutil.which("node") is None, reason="node fehlt – TS-Port nicht geprüft")
def test_typescript_port_besteht_korpus_und_schema():
    dateien = sorted(str(p) for p in (TS / "test").glob("*.test.ts"))
    lauf = subprocess.run(["node", "--test", *dateien], capture_output=True, text=True, timeout=120)
    bestanden = re.search(r"^# pass (\d+)$", lauf.stdout, re.M)
    durchgefallen = re.search(r"^# fail (\d+)$", lauf.stdout, re.M)
    assert lauf.returncode == 0, lauf.stdout[-3000:] + lauf.stderr[-2000:]
    assert durchgefallen and durchgefallen.group(1) == "0"
    assert bestanden and int(bestanden.group(1)) >= 100
