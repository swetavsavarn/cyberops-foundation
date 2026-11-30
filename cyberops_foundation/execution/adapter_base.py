"""ToolAdapter protocol."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from .intent import ExecutionIntent


@dataclass
class BuiltInvocation:
    argv: list[str]
    args_canonical: dict[str, Any]
    tool_version_resolved: str


class ToolAdapter(Protocol):
    tool_id: str
    adapter_id: str
    adapter_version: str

    def validate(self, intent: ExecutionIntent) -> None: ...

    def build(self, intent: ExecutionIntent, executable_abs: str) -> BuiltInvocation: ...
