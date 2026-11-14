# SPDX-License-Identifier: Apache-2.0
"""Prüft aufgelöste Claims gegen das JSON Schema v1 und die Regeln, die das Schema nicht fasst."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator


@dataclass(frozen=True)
class Fehler:
    code: str
    pfad: str
    text: str


@cache
def schema() -> dict[str, Any]:
    text = (
        resources.files("deputize")
        .joinpath("schema/agent-mandate-1.schema.json")
        .read_text("utf-8")
    )
    return json.loads(text)


@cache
def _validator() -> Draft202012Validator:
    Draft202012Validator.check_schema(schema())
    return Draft202012Validator(schema())


def _pfad(teile) -> str:
    return "/" + "/".join(str(t) for t in teile)


def validate_claims(claims: Any) -> list[Fehler]:
    fehler = [
        Fehler("schema_invalid", _pfad(e.absolute_path), f"{e.validator}: {e.message}")
        for e in sorted(_validator().iter_errors(claims), key=lambda e: list(e.absolute_path))
    ]
    if fehler or not isinstance(claims, dict):
        return fehler
    iat, exp = claims["iat"], claims["exp"]
    if exp <= iat:
        fehler.append(Fehler("exp_not_after_iat", "/exp", "exp muss nach iat liegen"))
    nbf = claims.get("nbf")
    if nbf is not None and nbf >= exp:
        fehler.append(Fehler("nbf_not_before_exp", "/nbf", "nbf muss vor exp liegen"))
    for i, eintrag in enumerate(claims["scope"]):
        bis = eintrag.get("valid_until")
        if bis is not None and not iat < bis <= exp:
            fehler.append(
                Fehler(
                    "valid_until_outside_lifetime",
                    f"/scope/{i}/valid_until",
                    "iat < valid_until ≤ exp",
                )
            )
    if claims["kind"] == "meta" and "parent" in claims:
        fehler.append(
            Fehler("meta_must_be_root", "/parent", "ein Meta-Mandat hat keinen Elternteil")
        )
    return fehler
