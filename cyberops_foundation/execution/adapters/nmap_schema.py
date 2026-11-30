"""
Typed Nmap configuration schema (S1-B).

Deterministic validation and argv/canonical construction. No shell, no probes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

# --- Allowlists ----------------------------------------------------------------

TCP_SCAN_TYPES = frozenset(
    {"-sT", "-sS", "-sA", "-sW", "-sM", "-sF", "-sN", "-sX"}
)
UDP_SCAN_TYPE = "-sU"
DISCOVERY_SCAN_TYPE = "-sn"
ALL_SCAN_TYPES = TCP_SCAN_TYPES | {UDP_SCAN_TYPE, DISCOVERY_SCAN_TYPE}

DISCOVERY_PROBE_FLAGS = frozenset(
    {"-PE", "-PP", "-PM", "-PR", "-PS", "-PA", "-PU"}
)
PROBES_WITH_PORTS = frozenset({"-PS", "-PA", "-PU"})

TIMING_TEMPLATES = frozenset({f"T{i}" for i in range(6)})
OUTPUT_MODES = frozenset({"xml_file", "xml_stdout", "normal"})
DNS_MODES = frozenset({"default", "never", "always"})

# NSE: names/categories / safe prefix wildcards (e.g. http-*) — no paths/metas.
# Optional single trailing '*' only; bare '*' rejected.
_NSE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,126}\*?$")
_NSE_INTRUSIVE = frozenset(
    {"vuln", "brute", "exploit", "intrusive", "dos", "malware"}
)
_NSE_INTRUSIVE_PREFIXES = ("vuln", "brute", "intrusive", "malware")
_NSE_EXPLOIT_PREFIXES = ("exploit", "dos")
_NSE_SAFEISH = frozenset(
    {"safe", "default", "discovery", "version", "auth", "external", "broadcast"}
)

# Port / duration / script-arg value patterns (strict).
_PORT_SPEC = re.compile(
    r"^(?:"
    r"-|"  # all ports
    r"(?:[TU]:)?(?:\d{1,5}(?:-\d{1,5})?)(?:,(?:[TU]:)?(?:\d{1,5}(?:-\d{1,5})?))*"
    r")$"
)
_DURATION = re.compile(r"^[1-9]\d{0,5}(?:ms|s|m|h)$")
_SCRIPT_ARG_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_SCRIPT_ARG_VAL = re.compile(r"^[A-Za-z0-9._:/=+\-@%]{0,256}$")
_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

_SHELL_META = re.compile(r"[`$;&|<>(){}\\'\"\n\r\t\0 ]")

KNOWN_ARG_KEYS = frozenset(
    {
        "scan_type",
        "scan_types",
        "udp_scan",
        "skip_discovery",
        "discovery_probes",
        "ports",
        "fast_scan",
        "top_ports",
        "exclude_ports",
        "service_version",
        "version_intensity",
        "version_light",
        "version_all",
        "os_detection",
        "osscan_limit",
        "osscan_guess",
        "default_scripts",
        "scripts",
        "script_args",
        "timing_template",
        "max_retries",
        "host_timeout",
        "min_rate",
        "max_rate",
        "min_hostgroup",
        "max_hostgroup",
        "min_parallelism",
        "max_parallelism",
        "initial_rtt_timeout",
        "max_rtt_timeout",
        "scan_delay",
        "defeat_rst_ratelimit",
        "fragment_packets",
        "source_port",
        "data_length",
        "output_mode",
        "reason",
        "open_only",
        "verbosity",
        "dns_resolution",
        "profile",
    }
)


class RiskTier(str, Enum):
    PASSIVE = "passive"
    ACTIVE_SAFE = "active_safe"
    ACTIVE_INTRUSIVE = "active_intrusive"
    EXPLOITATION = "exploitation"


class NmapSchemaError(ValueError):
    """Invalid or unsafe Nmap configuration."""


# --- Profiles ------------------------------------------------------------------

NMAP_PROFILES: dict[str, dict[str, Any]] = {
    "host_discovery": {
        "scan_type": "-sn",
        "output_mode": "normal",
    },
    "quick_tcp": {
        "scan_type": "-sT",
        "fast_scan": True,
        "skip_discovery": True,
        "output_mode": "xml_file",
    },
    "standard_service": {
        "scan_type": "-sT",
        "top_ports": 1000,
        "service_version": True,
        "default_scripts": True,
        "skip_discovery": True,
        "output_mode": "xml_file",
    },
    "full_tcp": {
        "scan_type": "-sS",
        "ports": "-",
        "skip_discovery": True,
        "output_mode": "xml_file",
        "timing_template": "T4",
    },
    "udp_top": {
        "scan_type": "-sU",
        "top_ports": 100,
        "skip_discovery": True,
        "output_mode": "xml_file",
    },
    "safe_scripts": {
        "scan_type": "-sT",
        "top_ports": 100,
        "scripts": ["safe", "default"],
        "skip_discovery": True,
        "output_mode": "xml_file",
    },
    "vuln_assessment": {
        "scan_type": "-sT",
        "top_ports": 1000,
        "service_version": True,
        "scripts": ["vuln", "safe"],
        "skip_discovery": True,
        "output_mode": "xml_file",
    },
    "firewall_evasion_audit": {
        "scan_type": "-sS",
        "ports": "80,443",
        "fragment_packets": True,
        "skip_discovery": True,
        "timing_template": "T2",
        "output_mode": "xml_file",
    },
    "comprehensive_active": {
        "scan_types": ["-sS", "-sU"],
        "top_ports": 1000,
        "service_version": True,
        "os_detection": True,
        "default_scripts": True,
        "skip_discovery": True,
        "timing_template": "T4",
        "output_mode": "xml_file",
    },
}


@dataclass(frozen=True)
class NmapConfig:
    """Canonical, validated Nmap intent after profile merge."""

    scan_types: tuple[str, ...]
    skip_discovery: bool = False
    discovery_probes: tuple[str, ...] = ()
    ports: str = ""
    fast_scan: bool = False
    top_ports: Optional[int] = None
    exclude_ports: str = ""
    service_version: bool = False
    version_intensity: Optional[int] = None
    version_light: bool = False
    version_all: bool = False
    os_detection: bool = False
    osscan_limit: bool = False
    osscan_guess: bool = False
    default_scripts: bool = False
    scripts: tuple[str, ...] = ()
    script_args: tuple[tuple[str, str], ...] = ()
    timing_template: Optional[str] = None
    max_retries: Optional[int] = None
    host_timeout: Optional[str] = None
    min_rate: Optional[int] = None
    max_rate: Optional[int] = None
    min_hostgroup: Optional[int] = None
    max_hostgroup: Optional[int] = None
    min_parallelism: Optional[int] = None
    max_parallelism: Optional[int] = None
    initial_rtt_timeout: Optional[str] = None
    max_rtt_timeout: Optional[str] = None
    scan_delay: Optional[str] = None
    defeat_rst_ratelimit: bool = False
    fragment_packets: bool = False
    source_port: Optional[int] = None
    data_length: Optional[int] = None
    output_mode: str = "xml_file"
    reason: bool = False
    open_only: bool = False
    verbosity: int = 0
    dns_resolution: str = "default"
    profile: Optional[str] = None
    risk_tier: str = RiskTier.PASSIVE.value
    requires_privileges: bool = False
    ipv6: bool = False
    target: str = ""

    def args_canonical(self) -> dict[str, Any]:
        """Stable dict for digests / fingerprints (sorted nested structures)."""
        return {
            "scan_types": list(self.scan_types),
            "skip_discovery": self.skip_discovery,
            "discovery_probes": list(self.discovery_probes),
            "ports": self.ports,
            "fast_scan": self.fast_scan,
            "top_ports": self.top_ports,
            "exclude_ports": self.exclude_ports,
            "service_version": self.service_version,
            "version_intensity": self.version_intensity,
            "version_light": self.version_light,
            "version_all": self.version_all,
            "os_detection": self.os_detection,
            "osscan_limit": self.osscan_limit,
            "osscan_guess": self.osscan_guess,
            "default_scripts": self.default_scripts,
            "scripts": list(self.scripts),
            "script_args": {k: v for k, v in self.script_args},
            "timing_template": self.timing_template,
            "max_retries": self.max_retries,
            "host_timeout": self.host_timeout,
            "min_rate": self.min_rate,
            "max_rate": self.max_rate,
            "min_hostgroup": self.min_hostgroup,
            "max_hostgroup": self.max_hostgroup,
            "min_parallelism": self.min_parallelism,
            "max_parallelism": self.max_parallelism,
            "initial_rtt_timeout": self.initial_rtt_timeout,
            "max_rtt_timeout": self.max_rtt_timeout,
            "scan_delay": self.scan_delay,
            "defeat_rst_ratelimit": self.defeat_rst_ratelimit,
            "fragment_packets": self.fragment_packets,
            "source_port": self.source_port,
            "data_length": self.data_length,
            "output_mode": self.output_mode,
            "reason": self.reason,
            "open_only": self.open_only,
            "verbosity": self.verbosity,
            "dns_resolution": self.dns_resolution,
            "profile": self.profile,
            "risk_tier": self.risk_tier,
            "requires_privileges": self.requires_privileges,
            "ipv6": self.ipv6,
            "target": self.target,
        }

    def build_argv(self, executable_abs: str) -> list[str]:
        """Deterministic argv order. Target is always last."""
        argv: list[str] = [executable_abs]
        if self.ipv6:
            argv.append("-6")
        for st in self.scan_types:
            argv.append(st)
        if self.skip_discovery:
            argv.append("-Pn")
        for probe in self.discovery_probes:
            # probe may be "-PS22" or "-PE"
            argv.append(probe)
        if self.fast_scan:
            argv.append("-F")
        if self.top_ports is not None:
            argv.extend(["--top-ports", str(self.top_ports)])
        if self.ports:
            argv.extend(["-p", self.ports])
        if self.exclude_ports:
            argv.extend(["--exclude-ports", self.exclude_ports])
        if self.service_version:
            argv.append("-sV")
        if self.version_intensity is not None:
            argv.extend(["--version-intensity", str(self.version_intensity)])
        if self.version_light:
            argv.append("--version-light")
        if self.version_all:
            argv.append("--version-all")
        if self.os_detection:
            argv.append("-O")
        if self.osscan_limit:
            argv.append("--osscan-limit")
        if self.osscan_guess:
            argv.append("--osscan-guess")
        if self.default_scripts:
            argv.append("-sC")
        if self.scripts:
            argv.extend(["--script", ",".join(self.scripts)])
        if self.script_args:
            joined = ",".join(f"{k}={v}" for k, v in self.script_args)
            argv.extend(["--script-args", joined])
        if self.timing_template:
            argv.append(f"-{self.timing_template}")
        if self.max_retries is not None:
            argv.extend(["--max-retries", str(self.max_retries)])
        if self.host_timeout:
            argv.extend(["--host-timeout", self.host_timeout])
        if self.min_rate is not None:
            argv.extend(["--min-rate", str(self.min_rate)])
        if self.max_rate is not None:
            argv.extend(["--max-rate", str(self.max_rate)])
        if self.min_hostgroup is not None:
            argv.extend(["--min-hostgroup", str(self.min_hostgroup)])
        if self.max_hostgroup is not None:
            argv.extend(["--max-hostgroup", str(self.max_hostgroup)])
        if self.min_parallelism is not None:
            argv.extend(["--min-parallelism", str(self.min_parallelism)])
        if self.max_parallelism is not None:
            argv.extend(["--max-parallelism", str(self.max_parallelism)])
        if self.initial_rtt_timeout:
            argv.extend(["--initial-rtt-timeout", self.initial_rtt_timeout])
        if self.max_rtt_timeout:
            argv.extend(["--max-rtt-timeout", self.max_rtt_timeout])
        if self.scan_delay:
            argv.extend(["--scan-delay", self.scan_delay])
        if self.defeat_rst_ratelimit:
            argv.append("--defeat-rst-ratelimit")
        if self.fragment_packets:
            argv.append("-f")
        if self.source_port is not None:
            argv.extend(["--source-port", str(self.source_port)])
        if self.data_length is not None:
            argv.extend(["--data-length", str(self.data_length)])
        if self.output_mode == "xml_file":
            argv.extend(["-oX", "nmap.xml"])
        elif self.output_mode == "xml_stdout":
            argv.extend(["-oX", "-"])
        if self.reason:
            argv.append("--reason")
        if self.open_only:
            argv.append("--open")
        if self.verbosity == 1:
            argv.append("-v")
        elif self.verbosity >= 2:
            argv.append("-vv")
        if self.dns_resolution == "never":
            argv.append("-n")
        elif self.dns_resolution == "always":
            argv.append("-R")
        argv.append(self.target)
        return argv


def _reject_unknown_keys(args: dict[str, Any]) -> None:
    if "additional_args" in args and args["additional_args"]:
        raise NmapSchemaError("additional_args not supported; use typed fields only")
    if "additional_args" in args:
        # present but empty — still reject the key as untyped surface
        raise NmapSchemaError("additional_args not supported; use typed fields only")
    unknown = sorted(set(args) - KNOWN_ARG_KEYS)
    if unknown:
        raise NmapSchemaError(f"unknown or untyped nmap args keys: {unknown}")


def _as_bool(v: Any, name: str) -> bool:
    if not isinstance(v, bool):
        raise NmapSchemaError(f"{name} must be bool")
    return v


def _opt_int(v: Any, name: str, lo: int, hi: int) -> Optional[int]:
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int):
        raise NmapSchemaError(f"{name} must be int")
    if v < lo or v > hi:
        raise NmapSchemaError(f"{name} out of range {lo}..{hi}")
    return v


def _opt_duration(v: Any, name: str) -> Optional[str]:
    if v is None or v == "":
        return None
    if not isinstance(v, str) or not _DURATION.fullmatch(v):
        raise NmapSchemaError(f"invalid {name} duration (use e.g. 30s, 5m, 1h)")
    return v


def _validate_port_spec(spec: str, name: str) -> str:
    if not isinstance(spec, str):
        raise NmapSchemaError(f"{name} must be str")
    if not spec:
        return ""
    if _SHELL_META.search(spec) or spec.startswith("-") and spec != "-":
        # allow lone "-" for all ports; reject other dash-leading flags
        if spec != "-":
            raise NmapSchemaError(f"unsafe {name}")
    if not _PORT_SPEC.fullmatch(spec):
        raise NmapSchemaError(f"invalid {name} syntax")
    # Bound numeric segments.
    for part in spec.split(","):
        p = part
        if p.startswith(("T:", "U:")):
            p = p[2:]
        if p == "-":
            continue
        if "-" in p:
            a, b = p.split("-", 1)
            for x in (a, b):
                n = int(x)
                if n < 0 or n > 65535:
                    raise NmapSchemaError(f"{name} port out of range")
            if int(a) > int(b):
                raise NmapSchemaError(f"{name} range inverted")
        else:
            n = int(p)
            if n < 0 or n > 65535:
                raise NmapSchemaError(f"{name} port out of range")
    return spec


def _nse_base_token(script: str) -> str:
    """Strip a single trailing wildcard marker for classification."""
    return script[:-1] if script.endswith("*") else script


def _validate_nse_scripts(scripts: Any) -> tuple[str, ...]:
    if scripts is None:
        return ()
    if not isinstance(scripts, list) or not all(isinstance(s, str) for s in scripts):
        raise NmapSchemaError("scripts must be list[str]")
    out: list[str] = []
    for s in scripts:
        if s == "*":
            raise NmapSchemaError("bare NSE wildcard '*' rejected")
        if "/" in s or "\\" in s or ".." in s or _SHELL_META.search(s):
            raise NmapSchemaError(f"NSE script path/metachar rejected: {s!r}")
        if not _NSE_TOKEN.fullmatch(s):
            raise NmapSchemaError(f"invalid NSE script/category token: {s!r}")
        # Reject '*' anywhere except a single trailing wildcard.
        if "*" in s[:-1]:
            raise NmapSchemaError(f"invalid NSE wildcard placement: {s!r}")
        out.append(s)
    return tuple(sorted(set(out)))


def _validate_script_args(raw: Any) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise NmapSchemaError("script_args must be dict[str,str]")
    items: list[tuple[str, str]] = []
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise NmapSchemaError("script_args keys/values must be str")
        if not _SCRIPT_ARG_KEY.fullmatch(k):
            raise NmapSchemaError(f"invalid script_args key: {k!r}")
        if not _SCRIPT_ARG_VAL.fullmatch(v):
            raise NmapSchemaError(f"invalid script_args value for {k}")
        if any(ch in v for ch in ",=\n\r"):
            raise NmapSchemaError(f"script_args value inject chars rejected: {k}")
        items.append((k, v))
    items.sort(key=lambda kv: kv[0])
    return tuple(items)


def _parse_discovery_probes(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise NmapSchemaError("discovery_probes must be list[str]")
    out: list[str] = []
    for item in raw:
        if _SHELL_META.search(item) or ".." in item or "/" in item:
            raise NmapSchemaError(f"unsafe discovery probe: {item!r}")
        # Forms: -PE | -PS22 | -PS22,80 | -PU53
        flag = item[:3] if len(item) >= 3 else item
        if flag not in DISCOVERY_PROBE_FLAGS:
            # also allow exact flag without ports
            if item not in DISCOVERY_PROBE_FLAGS:
                raise NmapSchemaError(f"unsupported discovery probe: {item!r}")
            out.append(item)
            continue
        if item in DISCOVERY_PROBE_FLAGS:
            out.append(item)
            continue
        if flag not in PROBES_WITH_PORTS:
            raise NmapSchemaError(f"probe does not take ports: {item!r}")
        ports = item[3:]
        if not ports or not re.fullmatch(r"\d{1,5}(?:,\d{1,5})*", ports):
            raise NmapSchemaError(f"invalid probe port list: {item!r}")
        for p in ports.split(","):
            n = int(p)
            if n < 1 or n > 65535:
                raise NmapSchemaError("probe port out of range")
        out.append(item)
    return tuple(out)


def _resolve_scan_types(merged: dict[str, Any]) -> tuple[str, ...]:
    types: list[str] = []
    if "scan_types" in merged and merged["scan_types"] is not None:
        st = merged["scan_types"]
        if not isinstance(st, list) or not st or not all(isinstance(x, str) for x in st):
            raise NmapSchemaError("scan_types must be non-empty list[str]")
        types.extend(st)
    if "scan_type" in merged and merged["scan_type"] not in (None, ""):
        if not isinstance(merged["scan_type"], str):
            raise NmapSchemaError("scan_type must be str")
        types.append(merged["scan_type"])
    if merged.get("udp_scan") is True:
        types.append(UDP_SCAN_TYPE)
    elif merged.get("udp_scan") not in (None, False):
        raise NmapSchemaError("udp_scan must be bool")

    if not types:
        raise NmapSchemaError("scan_type is required (or scan_types / profile)")

    # Deduplicate preserving order.
    seen: set[str] = set()
    ordered: list[str] = []
    for t in types:
        if t not in seen:
            seen.add(t)
            ordered.append(t)

    for t in ordered:
        if t not in ALL_SCAN_TYPES:
            raise NmapSchemaError(
                f"unsupported or unsafe scan_type {t!r}; "
                f"allowed: {sorted(ALL_SCAN_TYPES)}"
            )

    tcp = [t for t in ordered if t in TCP_SCAN_TYPES]
    if len(tcp) > 1:
        raise NmapSchemaError(f"incompatible TCP scan types: {tcp}")
    if DISCOVERY_SCAN_TYPE in ordered and (
        tcp or UDP_SCAN_TYPE in ordered
    ):
        raise NmapSchemaError("-sn cannot combine with port-scan types")
    return tuple(ordered)


def _scripts_exploitation(scripts: set[str]) -> bool:
    for s in scripts:
        base = _nse_base_token(s)
        if any(base == p or base.startswith(p) for p in _NSE_EXPLOIT_PREFIXES):
            return True
        if base.endswith("-exploit") or s.endswith("-exploit"):
            return True
    return False


def _scripts_intrusive(scripts: set[str]) -> bool:
    for s in scripts:
        base = _nse_base_token(s)
        if base in _NSE_INTRUSIVE:
            return True
        if any(base.startswith(p) for p in _NSE_INTRUSIVE_PREFIXES):
            return True
    return False


def compute_risk_tier(cfg_partial: dict[str, Any], scan_types: tuple[str, ...]) -> str:
    scripts = set(cfg_partial.get("scripts") or ())
    if _scripts_exploitation(scripts):
        return RiskTier.EXPLOITATION.value
    if _scripts_intrusive(scripts):
        return RiskTier.ACTIVE_INTRUSIVE.value
    if cfg_partial.get("fragment_packets") or cfg_partial.get("source_port") is not None:
        return RiskTier.ACTIVE_INTRUSIVE.value
    if cfg_partial.get("data_length") is not None and int(cfg_partial.get("data_length") or 0) > 0:
        return RiskTier.ACTIVE_INTRUSIVE.value
    intrusive_scans = TCP_SCAN_TYPES - {"-sT"} | {UDP_SCAN_TYPE}
    if any(t in intrusive_scans for t in scan_types) or cfg_partial.get("os_detection"):
        return RiskTier.ACTIVE_INTRUSIVE.value
    if (
        any(t == "-sT" for t in scan_types)
        or cfg_partial.get("service_version")
        or cfg_partial.get("default_scripts")
        or (scripts & _NSE_SAFEISH)
        or scripts
    ):
        return RiskTier.ACTIVE_SAFE.value
    if scan_types == (DISCOVERY_SCAN_TYPE,):
        return RiskTier.PASSIVE.value
    return RiskTier.ACTIVE_SAFE.value


def assert_policy_method_allows_risk_tier(policy_method: str, risk_tier: str) -> None:
    """
    Prevent policy-method smuggling: intent.policy_method must be strong enough
    for the computed scan risk_tier.
    """
    method = str(policy_method or "").strip()
    tier = str(risk_tier or "").strip()
    if tier == RiskTier.EXPLOITATION.value:
        if method != "exploitation":
            raise NmapSchemaError(
                f"risk_tier=exploitation requires policy_method='exploitation' "
                f"(got {method!r})"
            )
        return
    if tier in (
        RiskTier.ACTIVE_SAFE.value,
        RiskTier.ACTIVE_INTRUSIVE.value,
    ):
        if method == "passive_recon":
            raise NmapSchemaError(
                f"risk_tier={tier} cannot use policy_method='passive_recon'"
            )
        return
    # passive: passive_recon and stronger methods are allowed
    if tier == RiskTier.PASSIVE.value:
        return
    raise NmapSchemaError(f"unknown risk_tier {tier!r}")


def compute_requires_privileges(scan_types: tuple[str, ...], cfg: dict[str, Any]) -> bool:
    priv_scans = TCP_SCAN_TYPES - {"-sT"} | {UDP_SCAN_TYPE}
    if any(t in priv_scans for t in scan_types):
        return True
    if cfg.get("os_detection") or cfg.get("fragment_packets"):
        return True
    for probe in cfg.get("discovery_probes") or ():
        flag = probe[:3]
        if flag in {"-PE", "-PP", "-PM", "-PR"} or probe in {"-PE", "-PP", "-PM", "-PR"}:
            return True
    return False


def _legacy_sn_minimal(merged: dict[str, Any], scan_types: tuple[str, ...]) -> bool:
    if scan_types != (DISCOVERY_SCAN_TYPE,):
        return False
    # Only allow a few harmless keys besides scan_type / profile / output_mode.
    significant = {
        k
        for k, v in merged.items()
        if k
        not in {
            "scan_type",
            "scan_types",
            "udp_scan",
            "profile",
            "output_mode",
            "ports",
        }
        and v not in (None, "", False, (), [], {})
    }
    if merged.get("ports"):
        return False
    return not significant


def parse_nmap_args(raw_args: dict[str, Any], *, target: str, ipv6: bool) -> NmapConfig:
    if not isinstance(raw_args, dict):
        raise NmapSchemaError("args must be a dict")
    args = dict(raw_args)
    _reject_unknown_keys(args)

    profile_name = args.get("profile")
    merged: dict[str, Any] = {}
    if profile_name is not None:
        if not isinstance(profile_name, str) or profile_name not in NMAP_PROFILES:
            raise NmapSchemaError(
                f"unknown profile {profile_name!r}; allowed: {sorted(NMAP_PROFILES)}"
            )
        merged.update(NMAP_PROFILES[profile_name])
    # Explicit overrides win.
    for k, v in args.items():
        if k == "profile":
            continue
        if v is not None:
            merged[k] = v

    scan_types = _resolve_scan_types(merged)

    ports = _validate_port_spec(str(merged.get("ports") or ""), "ports")
    exclude_ports = _validate_port_spec(
        str(merged.get("exclude_ports") or ""), "exclude_ports"
    )
    fast_scan = (
        _as_bool(merged["fast_scan"], "fast_scan") if "fast_scan" in merged else False
    )
    top_ports = _opt_int(merged.get("top_ports"), "top_ports", 1, 65535)

    # Mutual exclusions for ports.
    port_selectors = sum(
        1 for x in (bool(ports), fast_scan, top_ports is not None) if x
    )
    if port_selectors > 1:
        raise NmapSchemaError("ports, fast_scan (-F), and top_ports are mutually exclusive")
    if DISCOVERY_SCAN_TYPE in scan_types and (
        ports or fast_scan or top_ports is not None or exclude_ports
    ):
        raise NmapSchemaError("port options incompatible with -sn")

    skip_discovery = (
        _as_bool(merged["skip_discovery"], "skip_discovery")
        if "skip_discovery" in merged
        else False
    )
    discovery_probes = _parse_discovery_probes(merged.get("discovery_probes"))
    if DISCOVERY_SCAN_TYPE not in scan_types and discovery_probes and skip_discovery:
        # -Pn with discovery probes is contradictory but nmap allows; we reject.
        raise NmapSchemaError("discovery_probes incompatible with skip_discovery (-Pn)")

    service_version = (
        _as_bool(merged["service_version"], "service_version")
        if "service_version" in merged
        else False
    )
    version_intensity = _opt_int(merged.get("version_intensity"), "version_intensity", 0, 9)
    version_light = (
        _as_bool(merged["version_light"], "version_light")
        if "version_light" in merged
        else False
    )
    version_all = (
        _as_bool(merged["version_all"], "version_all")
        if "version_all" in merged
        else False
    )
    if version_light and version_all:
        raise NmapSchemaError("version_light and version_all are mutually exclusive")
    if (version_intensity is not None or version_light or version_all) and not service_version:
        raise NmapSchemaError("version_* options require service_version=true")
    if service_version and DISCOVERY_SCAN_TYPE in scan_types:
        raise NmapSchemaError("service_version incompatible with -sn")

    os_detection = (
        _as_bool(merged["os_detection"], "os_detection")
        if "os_detection" in merged
        else False
    )
    osscan_limit = (
        _as_bool(merged["osscan_limit"], "osscan_limit")
        if "osscan_limit" in merged
        else False
    )
    osscan_guess = (
        _as_bool(merged["osscan_guess"], "osscan_guess")
        if "osscan_guess" in merged
        else False
    )
    if (osscan_limit or osscan_guess) and not os_detection:
        raise NmapSchemaError("osscan_* requires os_detection=true")
    if os_detection and DISCOVERY_SCAN_TYPE in scan_types:
        raise NmapSchemaError("os_detection incompatible with -sn")

    default_scripts = (
        _as_bool(merged["default_scripts"], "default_scripts")
        if "default_scripts" in merged
        else False
    )
    scripts = _validate_nse_scripts(merged.get("scripts"))
    script_args = _validate_script_args(merged.get("script_args"))
    if script_args and not (scripts or default_scripts):
        raise NmapSchemaError("script_args require scripts or default_scripts")
    if (default_scripts or scripts) and DISCOVERY_SCAN_TYPE in scan_types:
        raise NmapSchemaError("NSE options incompatible with -sn")

    timing_template = merged.get("timing_template")
    if timing_template is not None:
        if not isinstance(timing_template, str) or timing_template not in TIMING_TEMPLATES:
            raise NmapSchemaError("timing_template must be T0..T5")

    max_retries = _opt_int(merged.get("max_retries"), "max_retries", 0, 10)
    host_timeout = _opt_duration(merged.get("host_timeout"), "host_timeout")
    min_rate = _opt_int(merged.get("min_rate"), "min_rate", 1, 10_000_000)
    max_rate = _opt_int(merged.get("max_rate"), "max_rate", 1, 10_000_000)
    if min_rate is not None and max_rate is not None and min_rate > max_rate:
        raise NmapSchemaError("min_rate cannot exceed max_rate")
    min_hostgroup = _opt_int(merged.get("min_hostgroup"), "min_hostgroup", 1, 1_000_000)
    max_hostgroup = _opt_int(merged.get("max_hostgroup"), "max_hostgroup", 1, 1_000_000)
    if (
        min_hostgroup is not None
        and max_hostgroup is not None
        and min_hostgroup > max_hostgroup
    ):
        raise NmapSchemaError("min_hostgroup cannot exceed max_hostgroup")
    min_parallelism = _opt_int(merged.get("min_parallelism"), "min_parallelism", 1, 1_000_000)
    max_parallelism = _opt_int(merged.get("max_parallelism"), "max_parallelism", 1, 1_000_000)
    if (
        min_parallelism is not None
        and max_parallelism is not None
        and min_parallelism > max_parallelism
    ):
        raise NmapSchemaError("min_parallelism cannot exceed max_parallelism")

    initial_rtt_timeout = _opt_duration(
        merged.get("initial_rtt_timeout"), "initial_rtt_timeout"
    )
    max_rtt_timeout = _opt_duration(merged.get("max_rtt_timeout"), "max_rtt_timeout")
    scan_delay = _opt_duration(merged.get("scan_delay"), "scan_delay")

    defeat_rst_ratelimit = (
        _as_bool(merged["defeat_rst_ratelimit"], "defeat_rst_ratelimit")
        if "defeat_rst_ratelimit" in merged
        else False
    )
    fragment_packets = (
        _as_bool(merged["fragment_packets"], "fragment_packets")
        if "fragment_packets" in merged
        else False
    )
    source_port = _opt_int(merged.get("source_port"), "source_port", 1, 65535)
    data_length = _opt_int(merged.get("data_length"), "data_length", 0, 1400)

    output_mode = merged.get("output_mode")
    if output_mode is None:
        output_mode = (
            "normal"
            if _legacy_sn_minimal(merged, scan_types)
            else "xml_file"
        )
    if output_mode not in OUTPUT_MODES:
        raise NmapSchemaError(f"output_mode must be one of {sorted(OUTPUT_MODES)}")

    reason = _as_bool(merged["reason"], "reason") if "reason" in merged else False
    open_only = (
        _as_bool(merged["open_only"], "open_only") if "open_only" in merged else False
    )
    verbosity = merged.get("verbosity", 0)
    if isinstance(verbosity, bool) or not isinstance(verbosity, int) or not 0 <= verbosity <= 2:
        raise NmapSchemaError("verbosity must be int 0..2")
    dns_resolution = merged.get("dns_resolution", "default")
    if dns_resolution not in DNS_MODES:
        raise NmapSchemaError(f"dns_resolution must be one of {sorted(DNS_MODES)}")

    risk_inputs = {
        "scripts": scripts,
        "fragment_packets": fragment_packets,
        "source_port": source_port,
        "data_length": data_length,
        "os_detection": os_detection,
        "service_version": service_version,
        "default_scripts": default_scripts,
    }
    risk_tier = compute_risk_tier(risk_inputs, scan_types)
    requires_privileges = compute_requires_privileges(
        scan_types,
        {
            "os_detection": os_detection,
            "fragment_packets": fragment_packets,
            "discovery_probes": discovery_probes,
        },
    )

    if not target or not isinstance(target, str):
        raise NmapSchemaError("target required")
    if target.startswith("-") or _SHELL_META.search(target) or ".." in target:
        raise NmapSchemaError(f"unsafe target rejected: {target!r}")

    return NmapConfig(
        scan_types=scan_types,
        skip_discovery=skip_discovery,
        discovery_probes=discovery_probes,
        ports=ports,
        fast_scan=fast_scan,
        top_ports=top_ports,
        exclude_ports=exclude_ports,
        service_version=service_version,
        version_intensity=version_intensity,
        version_light=version_light,
        version_all=version_all,
        os_detection=os_detection,
        osscan_limit=osscan_limit,
        osscan_guess=osscan_guess,
        default_scripts=default_scripts,
        scripts=scripts,
        script_args=script_args,
        timing_template=timing_template,
        max_retries=max_retries,
        host_timeout=host_timeout,
        min_rate=min_rate,
        max_rate=max_rate,
        min_hostgroup=min_hostgroup,
        max_hostgroup=max_hostgroup,
        min_parallelism=min_parallelism,
        max_parallelism=max_parallelism,
        initial_rtt_timeout=initial_rtt_timeout,
        max_rtt_timeout=max_rtt_timeout,
        scan_delay=scan_delay,
        defeat_rst_ratelimit=defeat_rst_ratelimit,
        fragment_packets=fragment_packets,
        source_port=source_port,
        data_length=data_length,
        output_mode=output_mode,
        reason=reason,
        open_only=open_only,
        verbosity=verbosity,
        dns_resolution=dns_resolution,
        profile=profile_name if isinstance(profile_name, str) else None,
        risk_tier=risk_tier,
        requires_privileges=requires_privileges,
        ipv6=ipv6,
        target=target,
    )


def validate_hostname(hostname: str) -> None:
    if hostname == "localhost":
        return
    if not _HOSTNAME.match(hostname):
        raise NmapSchemaError("invalid hostname")
