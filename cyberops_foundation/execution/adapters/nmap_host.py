"""Host-local Nmap adapter (S1-B) — typed args only, no shell, no pre-authz probes."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from ..adapter_base import BuiltInvocation
from ..intent import ExecutionIntent
from .nmap_schema import (
    NmapSchemaError,
    assert_policy_method_allows_risk_tier,
    parse_nmap_args,
    validate_hostname,
)


class NmapHostAdapter:
    tool_id = "nmap"
    adapter_id = "nmap_host"
    adapter_version = "2.0.0"

    def validate(self, intent: ExecutionIntent) -> None:
        if intent.tool_id != self.tool_id:
            raise ValueError("tool_id mismatch for NmapHostAdapter")
        intent.validate_no_secrets()
        target, _ipv6 = self._resolve_target(intent)
        if not target:
            raise ValueError("nmap requires target hostname, ip/CIDR, or url host")
        try:
            cfg = parse_nmap_args(dict(intent.args or {}), target=target, ipv6=_ipv6)
            assert_policy_method_allows_risk_tier(intent.policy_method, cfg.risk_tier)
        except NmapSchemaError as exc:
            raise ValueError(str(exc)) from exc

    def build(self, intent: ExecutionIntent, executable_abs: str) -> BuiltInvocation:
        """
        Construct argv only. Does not launch the executable.

        tool_version_resolved is a placeholder; the router fills identity from
        content hash after authorization (no pre-authz subprocess probes).
        """
        self.validate(intent)
        target, ipv6 = self._resolve_target(intent)
        try:
            cfg = parse_nmap_args(dict(intent.args or {}), target=target, ipv6=ipv6)
            assert_policy_method_allows_risk_tier(intent.policy_method, cfg.risk_tier)
        except NmapSchemaError as exc:
            raise ValueError(str(exc)) from exc
        argv = cfg.build_argv(executable_abs)
        canonical = cfg.args_canonical()
        # Preserve legacy key for -sn-only digests where useful for humans.
        if cfg.scan_types == ("-sn",) and cfg.output_mode == "normal":
            canonical = {
                **canonical,
                "scan_type": "-sn",
            }
        return BuiltInvocation(
            argv=argv,
            args_canonical=canonical,
            tool_version_resolved="unprobed",
        )

    def _resolve_target(self, intent: ExecutionIntent) -> tuple[str, bool]:
        """
        Return (target_string, ipv6_flag).

        Supports IPv4, IPv6, CIDR (via TargetRef.ip), hostname, and URL hostname.
        """
        t = intent.target
        if t.ip:
            return self._resolve_ip_or_cidr(t.ip)
        if t.hostname:
            validate_hostname(t.hostname)
            if t.hostname.startswith("-"):
                raise ValueError("unsafe hostname rejected")
            return t.hostname, False
        if t.url:
            host = urlparse(t.url).hostname
            if not host:
                raise ValueError("url missing hostname")
            # Bracketed IPv6 literals from urls come without brackets from urlparse.
            try:
                return self._resolve_ip_or_cidr(host)
            except ValueError:
                validate_hostname(host)
                if host.startswith("-"):
                    raise ValueError("unsafe hostname rejected")
                return host, False
        return "", False

    def _resolve_ip_or_cidr(self, value: str) -> tuple[str, bool]:
        raw = str(value).strip()
        if not raw or raw.startswith("-") or any(c.isspace() for c in raw):
            raise ValueError("unsafe ip/CIDR target rejected")
        # Strip zone id for validation (keep original for return if unicast).
        base = raw.split("%", 1)[0]
        try:
            net = ipaddress.ip_network(base, strict=False)
            # Single-address networks still OK; return compressed form without host bits weirdness.
            if net.prefixlen in (net.max_prefixlen,):
                # Exact host
                addr = ipaddress.ip_address(base)
                return (str(addr), isinstance(addr, ipaddress.IPv6Address))
            return (str(net), isinstance(net, ipaddress.IPv6Network))
        except ValueError:
            pass
        try:
            addr = ipaddress.ip_address(base)
            # Preserve original including zone id if present.
            return (raw, isinstance(addr, ipaddress.IPv6Address))
        except ValueError as exc:
            raise ValueError("invalid ip/CIDR target") from exc
