# SPDX-License-Identifier: Apache-2.0
"""Vertrauensliste der Gegenpartei: welche Aussteller (iss) mit welchen Schlüsseln Wurzelmandate
und Statuslisten signieren dürfen. Datei: {"issuers": {"<iss>": [<JWK>, ...]}}."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .jose import Key


@dataclass
class TrustList:
    issuers: dict[str, list[Key]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TrustList:
        return cls({iss: [Key.from_jwk(j) for j in jwks] for iss, jwks in data["issuers"].items()})

    @classmethod
    def load(cls, path: str | Path) -> TrustList:
        return cls.from_dict(json.loads(Path(path).read_text("utf-8")))

    def to_dict(self) -> dict[str, Any]:
        return {"issuers": {iss: [k.public_jwk() for k in ks] for iss, ks in self.issuers.items()}}

    def add(self, iss: str, key: Key) -> None:
        self.issuers.setdefault(iss, []).append(Key(key.public))

    def keys_for(self, iss: str) -> list[Key]:
        return self.issuers.get(iss, [])

    def all_keys(self) -> list[Key]:
        return [k for ks in self.issuers.values() for k in ks]
