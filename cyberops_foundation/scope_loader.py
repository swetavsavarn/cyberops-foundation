"""Load and validate versioned scope configuration (YAML/JSON)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

import yaml

from .scope_exceptions import ScopeConfigError
from .scope_matcher import (
    default_port,
    fix_domain_rule,
    normalize_config_path_pattern,
    normalize_hostname,
    normalize_ip,
    parse_cidr,
)
from .scope_schema import (
    HTTP_METHODS,
    SCOPE_SCHEMA_VERSION,
    WEEKDAYS,
    ApprovalRequirements,
    EndpointRule,
    ExclusionSet,
    MethodPermission,
    RateLimits,
    ScopeConfig,
    TimeWindow,
    UrlIncludeRule,
    compute_config_hash,
)


def load_scope_file(path: Path | str) -> ScopeConfig:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in {".yaml", ".yml"}:
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    return load_scope_dict(data)


def load_scope_dict(data: Any) -> ScopeConfig:
    if not isinstance(data, dict):
        raise ScopeConfigError("scope config must be a mapping")
    _reject_unknown_top(data)

    if "time_windows" not in data:
        raise ScopeConfigError("time_windows field is required (use [] for unrestricted)")

    schema_version = str(data.get("schema_version") or SCOPE_SCHEMA_VERSION)
    engagement_id = str(data.get("engagement_id") or "").strip()
    if not engagement_id:
        raise ScopeConfigError("engagement_id required")
    try:
        config_version = int(data["config_version"])
    except Exception as exc:
        raise ScopeConfigError("config_version required int") from exc
    name = str(data.get("name") or engagement_id)

    targets = data.get("targets") or {}
    if not isinstance(targets, dict):
        raise ScopeConfigError("targets must be a mapping")

    domains = []
    for i, d in enumerate(targets.get("domains") or []):
        domains.append(fix_domain_rule(f"domain:{i}:{d}", str(d)))

    ipv4 = [parse_cidr(f"ipv4:{i}:{v}", str(v)) for i, v in enumerate(targets.get("ipv4") or [])]
    ipv6 = [parse_cidr(f"ipv6:{i}:{v}", str(v)) for i, v in enumerate(targets.get("ipv6") or [])]

    urls = []
    for i, u in enumerate(targets.get("urls") or []):
        urls.append(_parse_url_include(f"url:{i}", u))

    endpoints = []
    for i, e in enumerate(data.get("endpoints") or []):
        endpoints.append(_parse_endpoint(f"endpoint:{i}", e))

    excl_raw = data.get("exclusions") or {}
    if not isinstance(excl_raw, dict):
        raise ScopeConfigError("exclusions must be a mapping")
    exclusions = ExclusionSet(
        domains=[
            fix_domain_rule(f"excl_domain:{i}:{d}", str(d))
            for i, d in enumerate(excl_raw.get("domains") or [])
        ],
        ipv4=[
            parse_cidr(f"excl_ipv4:{i}:{v}", str(v))
            for i, v in enumerate(excl_raw.get("ipv4") or [])
        ],
        ipv6=[
            parse_cidr(f"excl_ipv6:{i}:{v}", str(v))
            for i, v in enumerate(excl_raw.get("ipv6") or [])
        ],
        paths=[
            normalize_config_path_pattern(str(p))
            for p in (excl_raw.get("paths") or [])
        ],
    )

    methods_raw = data.get("methods") or {}
    if not isinstance(methods_raw, dict) or not methods_raw:
        raise ScopeConfigError("methods mapping required")
    methods: dict[str, MethodPermission] = {}
    for k, v in methods_raw.items():
        try:
            methods[str(k)] = MethodPermission(str(v))
        except ValueError as exc:
            raise ScopeConfigError(f"invalid method permission for {k}: {v}") from exc

    rl = data.get("rate_limits") or {}
    rate_limits = RateLimits(
        requests_per_second=_opt_int(rl.get("requests_per_second")),
        max_concurrency=_opt_int(rl.get("max_concurrency")),
    )

    tw_raw = data["time_windows"]
    if not isinstance(tw_raw, list):
        raise ScopeConfigError("time_windows must be a list")
    time_windows = [_parse_time_window(w) for w in tw_raw]

    ar = data.get("approval_requirements") or {}
    approval_requirements = ApprovalRequirements(
        default_ttl_seconds=int(ar.get("default_ttl_seconds") or 3600),
        required_for=[str(x) for x in (ar.get("required_for") or [])],
    )

    # Canonical object for hashing: drop config_hash if present; stable dump of input
    canonical = json_ready(data)
    canonical.pop("config_hash", None)
    config_hash = compute_config_hash(canonical)

    return ScopeConfig(
        schema_version=schema_version,
        engagement_id=engagement_id,
        config_version=config_version,
        name=name,
        domains=domains,
        ipv4=ipv4,
        ipv6=ipv6,
        urls=urls,
        endpoints=endpoints,
        exclusions=exclusions,
        methods=methods,
        rate_limits=rate_limits,
        time_windows=time_windows,
        approval_requirements=approval_requirements,
        config_hash=config_hash,
        raw_canonical=canonical,
    )


_TOP_KEYS = frozenset(
    {
        "schema_version",
        "engagement_id",
        "config_version",
        "name",
        "targets",
        "exclusions",
        "endpoints",
        "methods",
        "rate_limits",
        "time_windows",
        "approval_requirements",
        "config_hash",
    }
)


def _reject_unknown_top(data: dict[str, Any]) -> None:
    unknown = set(data.keys()) - _TOP_KEYS
    if unknown:
        raise ScopeConfigError(f"unknown top-level fields: {sorted(unknown)}")


def _opt_int(v: Any) -> Optional[int]:
    if v is None:
        return None
    return int(v)


def _parse_hhmm(value: str) -> None:
    parts = value.split(":")
    if len(parts) != 2:
        raise ScopeConfigError(f"invalid time HH:MM: {value}")
    h, m = int(parts[0]), int(parts[1])
    if not (0 <= h <= 23 and 0 <= m <= 59):
        raise ScopeConfigError(f"invalid time HH:MM: {value}")


def _parse_time_window(w: Any) -> TimeWindow:
    if not isinstance(w, dict):
        raise ScopeConfigError("time window must be mapping")
    start = str(w["start"])
    end = str(w["end"])
    _parse_hhmm(start)
    _parse_hhmm(end)
    if start == end:
        raise ScopeConfigError("time window start must not equal end")
    tz = str(w.get("timezone") or "UTC")
    days = [str(d).lower() for d in (w.get("days") or [])]
    for d in days:
        if d not in WEEKDAYS:
            raise ScopeConfigError(f"invalid weekday: {d}")
    if not days:
        raise ScopeConfigError("time window days required")
    return TimeWindow(start=start, end=end, timezone=tz, days=days)


def _parse_url_include(rule_id: str, u: Any) -> UrlIncludeRule:
    if not isinstance(u, dict):
        raise ScopeConfigError("url include must be mapping")
    pattern = str(u["pattern"])
    parts = urlsplit(pattern)
    if parts.username or parts.password:
        raise ScopeConfigError("url pattern must not contain userinfo")
    if parts.query or parts.fragment:
        raise ScopeConfigError("url pattern must not contain query/fragment")
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ScopeConfigError(f"url pattern unsupported scheme: {scheme}")
    if not parts.hostname:
        raise ScopeConfigError("url pattern missing host")
    host = parts.hostname
    try:
        host_n = normalize_ip(host)
    except Exception:
        host_n = normalize_hostname(host)
    eff_port = parts.port if parts.port is not None else default_port(scheme)
    path = normalize_config_path_pattern(parts.path or "/")
    protocols = [str(x).lower() for x in (u.get("protocols") or [scheme])]
    ports = [int(x) for x in (u.get("ports") or [eff_port])]
    if not protocols or not ports:
        raise ScopeConfigError("url include protocols/ports cannot be empty lists")
    if scheme not in protocols:
        raise ScopeConfigError("url include protocols must contain pattern scheme")
    if eff_port not in ports:
        raise ScopeConfigError("url include ports must contain pattern effective port")
    return UrlIncludeRule(
        rule_id=rule_id,
        scheme=scheme,
        host=host_n,
        effective_port=eff_port,
        path=path,
        protocols=protocols,
        ports=ports,
    )


def _parse_endpoint(rule_id: str, e: Any) -> EndpointRule:
    if not isinstance(e, dict):
        raise ScopeConfigError("endpoint must be mapping")
    hm = str(e.get("http_method") or e.get("method") or "").upper()
    if "method" in e and "http_method" not in e:
        raise ScopeConfigError("endpoint field 'method' renamed to http_method")
    if hm not in HTTP_METHODS:
        raise ScopeConfigError(f"invalid http_method: {hm}")
    path = normalize_config_path_pattern(str(e["path"]))

    hostname = e.get("hostname")
    ip = e.get("ip")
    url = e.get("url")
    present = sum(x is not None for x in (hostname, ip, url))
    if present != 1:
        raise ScopeConfigError("endpoint requires exactly one of hostname|ip|url")

    protocols = None
    if "protocols" in e:
        protocols = [str(x).lower() for x in e["protocols"]]
        if not protocols or any(p not in ("http", "https") for p in protocols):
            raise ScopeConfigError("invalid endpoint protocols")
    ports = None
    if "ports" in e:
        ports = [int(x) for x in e["ports"]]
        if not ports or any(not (1 <= p <= 65535) for p in ports):
            raise ScopeConfigError("invalid endpoint ports")

    url_origin = None
    host_out = None
    ip_out = None
    if hostname is not None:
        host_out = normalize_hostname(str(hostname))
    elif ip is not None:
        ip_out = normalize_ip(str(ip))
    else:
        parts = urlsplit(str(url))
        if parts.username or parts.password:
            raise ScopeConfigError("endpoint url binding must not contain userinfo")
        if parts.query or parts.fragment:
            raise ScopeConfigError("endpoint url binding must not contain query/fragment")
        path_part = parts.path or ""
        if path_part not in ("", "/"):
            raise ScopeConfigError("endpoint url binding must be origin-only (no path)")
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise ScopeConfigError("endpoint url binding unsupported scheme")
        if not parts.hostname:
            raise ScopeConfigError("endpoint url binding missing host")
        eff = parts.port if parts.port is not None else default_port(scheme)
        try:
            ip_lit = normalize_ip(parts.hostname)
            url_origin = {"scheme": scheme, "host": ip_lit, "effective_port": eff, "ip": ip_lit}
        except Exception:
            hn = normalize_hostname(parts.hostname)
            url_origin = {"scheme": scheme, "host": hn, "effective_port": eff, "hostname": hn}
        if protocols is not None and scheme not in protocols:
            raise ScopeConfigError(
                "endpoint protocols must contain binding URL scheme"
            )
        if ports is not None and eff not in ports:
            raise ScopeConfigError(
                "endpoint ports must contain binding URL effective port"
            )

    return EndpointRule(
        rule_id=rule_id,
        http_method=hm,
        path=path,
        hostname=host_out,
        ip=ip_out,
        url_origin=url_origin,
        protocols=protocols,
        ports=ports,
    )


def json_ready(obj: Any) -> Any:
    """Convert to JSON-serializable structure with stable types."""
    if isinstance(obj, dict):
        return {str(k): json_ready(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [json_ready(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)
