"""Reject secret-bearing arguments (4E-2B: no SecretRef materialization)."""

from __future__ import annotations

from typing import Any

_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "auth",
        "credential",
        "private_key",
        "secret_ref",
        "secretref",
    }
)


class SecretArgumentError(ValueError):
    """Raised when a secret-bearing field is present in 4E-2B intents."""


def assert_no_secrets(obj: Any, path: str = "args") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_l = str(k).lower().replace("-", "_")
            if key_l in _SECRET_KEYS or key_l.endswith("_secret") or key_l.endswith("_token"):
                raise SecretArgumentError(
                    f"secret-bearing argument rejected in 4E-2B: {path}.{k}"
                )
            if isinstance(v, str) and v.startswith("${secret:"):
                raise SecretArgumentError(
                    f"secret placeholder rejected in 4E-2B: {path}.{k}"
                )
            assert_no_secrets(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            assert_no_secrets(v, f"{path}[{i}]")
