"""Host-local Nmap adapter — typed args only, no shell, no pre-authz probes."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from ..adapter_base import BuiltInvocation
from ..intent import ExecutionIntent

_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

# Phase 4E-2B: only host-discovery ping scan is supported as the initial mode.
ALLOWED_SCAN_TYPES = frozenset({"-sn"})


class NmapHostAdapter:
    tool_id = "nmap"
    adapter_id = "nmap_host"
    adapter_version = "1.0.0"

    def validate(self, intent: ExecutionIntent) -> None:
        if intent.tool_id != self.tool_id:
            raise ValueError("tool_id mismatch for NmapHostAdapter")
        intent.validate_no_secrets()
        target = self._resolve_target(intent)
        if not target:
            raise ValueError("nmap requires target hostname, ip, or url host")
        args = intent.args or {}
        if "scan_type" not in args or args.get("scan_type") in (None, ""):
            raise ValueError("scan_type is required (supported: -sn)")
        scan_type = args.get("scan_type")
        if not isinstance(scan_type, str) or scan_type not in ALLOWED_SCAN_TYPES:
            raise ValueError(
                f"unsupported or unsafe scan_type; allowed: {sorted(ALLOWED_SCAN_TYPES)}"
            )
        ports = args.get("ports", "")
        if ports is None:
            ports = ""
        if ports != "":
            raise ValueError("ports not supported for initial -sn-only adapter")
        if "additional_args" in args and args["additional_args"]:
            raise ValueError("additional_args not supported; use typed fields only")

    def build(self, intent: ExecutionIntent, executable_abs: str) -> BuiltInvocation:
        """
        Construct argv only. Does not launch the executable.

        tool_version_resolved is a placeholder; the router fills identity from
        content hash after authorization (no pre-authz subprocess probes).
        """
        self.validate(intent)
        target = self._resolve_target(intent)
        args = dict(intent.args or {})
        scan_type = str(args["scan_type"])
        argv = [executable_abs, scan_type, target]
        canonical = {
            "scan_type": scan_type,
            "ports": "",
            "target": target,
        }
        return BuiltInvocation(
            argv=argv,
            args_canonical=canonical,
            tool_version_resolved="unprobed",
        )

    def _resolve_target(self, intent: ExecutionIntent) -> str:
        t = intent.target
        if t.ip:
            ipaddress.ip_address(t.ip.split("%", 1)[0])
            return t.ip
        if t.hostname:
            self._validate_hostname(t.hostname)
            return t.hostname
        if t.url:
            host = urlparse(t.url).hostname
            if not host:
                raise ValueError("url missing hostname")
            self._validate_hostname(host)
            return host
        return ""

    def _validate_hostname(self, hostname: str) -> None:
        if hostname == "localhost":
            return
        # Allow dotted-decimal mistaken as hostname only via ip branch.
        if not _HOSTNAME.match(hostname):
            raise ValueError("invalid hostname")
