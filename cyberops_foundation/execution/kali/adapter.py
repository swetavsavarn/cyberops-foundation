"""Kali Nmap adapter — identical S1-B schema/policy gates, remote target marker."""

from __future__ import annotations

from ..adapter_base import BuiltInvocation
from ..adapters.nmap_host import NmapHostAdapter
from ..adapters.nmap_schema import (
    NmapSchemaError,
    assert_policy_method_allows_risk_tier,
    parse_nmap_args,
)
from ..intent import ExecutionIntent


class NmapKaliAdapter:
    tool_id = "nmap_kali"
    adapter_id = "nmap_kali"
    adapter_version = "1.0.0"

    def __init__(self) -> None:
        # Reuse host target resolution helpers without registering host tool_id.
        self._host = NmapHostAdapter()

    def validate(self, intent: ExecutionIntent) -> None:
        if intent.tool_id != self.tool_id:
            raise ValueError("tool_id mismatch for NmapKaliAdapter")
        intent.validate_no_secrets()
        target, ipv6 = self._host._resolve_target(intent)
        if not target:
            raise ValueError("nmap_kali requires target hostname, ip/CIDR, or url host")
        try:
            cfg = parse_nmap_args(dict(intent.args or {}), target=target, ipv6=ipv6)
            assert_policy_method_allows_risk_tier(intent.policy_method, cfg.risk_tier)
        except NmapSchemaError as exc:
            raise ValueError(str(exc)) from exc

    def build(
        self,
        intent: ExecutionIntent,
        remote_executable: str = "/usr/bin/nmap",
    ) -> BuiltInvocation:
        """
        Construct remote argv only. Does not launch SSH or Nmap.

        remote_executable must be an absolute allowlisted path (default /usr/bin/nmap).
        """
        self.validate(intent)
        if not str(remote_executable).startswith("/"):
            raise ValueError("remote_executable must be absolute")
        target, ipv6 = self._host._resolve_target(intent)
        try:
            cfg = parse_nmap_args(dict(intent.args or {}), target=target, ipv6=ipv6)
            assert_policy_method_allows_risk_tier(intent.policy_method, cfg.risk_tier)
        except NmapSchemaError as exc:
            raise ValueError(str(exc)) from exc
        argv = cfg.build_argv(remote_executable)
        canonical = cfg.args_canonical()
        canonical = {
            **canonical,
            "execution_target": "kali_ssh",
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
        }
        if cfg.scan_types == ("-sn",) and cfg.output_mode == "normal":
            canonical = {**canonical, "scan_type": "-sn"}
        return BuiltInvocation(
            argv=argv,
            args_canonical=canonical,
            tool_version_resolved="kali:unprobed",
        )
