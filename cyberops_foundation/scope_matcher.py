"""Deterministic target/path/domain/IP matching (Phase 4E-1)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import unquote_to_bytes, urlsplit

from .scope_exceptions import ScopeAmbiguityError, ScopeConfigError, ScopeError
from .scope_schema import (
    CidrRule,
    DomainRule,
    EndpointRule,
    PathPattern,
    TargetRef,
    UrlIncludeRule,
    WildcardMode,
)

_HEX = re.compile(r"^[0-9a-fA-F]{2}$")


@dataclass
class EffectiveOrigin:
    scheme: Optional[str]
    port: Optional[int]
    hostname: Optional[str]
    ip: Optional[str]
    path: Optional[str]
    canonical_path: Optional[str]


def normalize_hostname(host: str) -> str:
    h = host.strip().rstrip(".").lower()
    if not h:
        raise ScopeError("empty hostname")
    try:
        return h.encode("idna").decode("ascii")
    except Exception as exc:
        raise ScopeError(f"invalid hostname: {host}") from exc


def _reject_encoded_separators(raw: str) -> None:
    i = 0
    while i < len(raw):
        if raw[i] != "%":
            i += 1
            continue
        if i + 2 >= len(raw):
            raise ScopeError("malformed_target:percent")
        hx = raw[i + 1 : i + 3]
        if not _HEX.match(hx):
            raise ScopeError("malformed_target:percent")
        if hx.upper() in ("2F", "5C"):
            raise ScopeAmbiguityError("ambiguous_path:encoded_separator")
        i += 3


def normalize_request_path(raw_path: Optional[str]) -> str:
    if raw_path is None or raw_path == "":
        path = "/"
    else:
        path = raw_path

    if "\x00" in path:
        raise ScopeAmbiguityError("ambiguous_path:NUL")
    if "\\" in path:
        raise ScopeAmbiguityError("ambiguous_path:backslash")

    _reject_encoded_separators(path)

    try:
        decoded = unquote_to_bytes(path).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScopeError("malformed_target:utf8") from exc
    except Exception as exc:
        raise ScopeError("malformed_target:percent") from exc

    if "%" in decoded:
        raise ScopeAmbiguityError("ambiguous_path:residual_percent")
    if "\\" in decoded:
        raise ScopeAmbiguityError("ambiguous_path:backslash")

    if decoded == "/":
        return "/"
    if decoded.endswith("/"):
        raise ScopeAmbiguityError("ambiguous_path:trailing_slash")
    if not decoded.startswith("/"):
        raise ScopeError("malformed_target:relative_path")

    parts = decoded.split("/")
    if parts[0] != "":
        raise ScopeError("malformed_target:relative_path")
    segments = parts[1:]
    if any(s == "" for s in segments):
        raise ScopeAmbiguityError("ambiguous_path:repeated_separator")
    for seg in segments:
        if seg in (".", ".."):
            raise ScopeAmbiguityError("ambiguous_path:dot_segment")
        if "/" in seg or "\\" in seg:
            raise ScopeAmbiguityError("ambiguous_path:separator_in_segment")

    return "/" + "/".join(segments)


def normalize_config_path_pattern(raw: str) -> PathPattern:
    if not isinstance(raw, str) or not raw:
        raise ScopeConfigError("path pattern must be non-empty string")
    star_count = raw.count("*")
    if star_count > 1 or ("*" in raw and not raw.endswith("/*")):
        raise ScopeConfigError(f"unsupported wildcard syntax: {raw}")
    if "?" in raw:
        raise ScopeConfigError(f"unsupported wildcard syntax: {raw}")

    wildcard = WildcardMode.EXACT
    base = raw
    if raw == "/*":
        wildcard = WildcardMode.CHILDREN_ONLY
        base = "/"
    elif raw.endswith("/*"):
        wildcard = WildcardMode.CHILDREN_ONLY
        base = raw[:-2]
        if not base:
            raise ScopeConfigError(f"invalid path pattern: {raw}")

    try:
        canonical = normalize_request_path(base)
    except (ScopeAmbiguityError, ScopeError) as exc:
        raise ScopeConfigError(str(exc)) from exc

    return PathPattern(canonical_base=canonical, wildcard_mode=wildcard, raw=raw)


def path_matches(pattern: PathPattern, canonical_request_path: str) -> bool:
    if pattern.wildcard_mode == WildcardMode.EXACT:
        return canonical_request_path == pattern.canonical_base
    base = pattern.canonical_base
    if base == "/":
        return canonical_request_path != "/"
    return canonical_request_path.startswith(base + "/")


def fix_domain_rule(rule_id: str, pattern: str) -> DomainRule:
    p = pattern.strip().lower().rstrip(".")
    if not p:
        raise ScopeConfigError("empty domain pattern")
    if "*" in p:
        if not p.startswith("*.") or p.count("*") != 1:
            raise ScopeConfigError(f"invalid wildcard domain: {pattern}")
        suffix = normalize_hostname(p[2:])
        return DomainRule(rule_id=rule_id, pattern=f"*.{suffix}", is_wildcard=True)
    return DomainRule(rule_id=rule_id, pattern=normalize_hostname(p), is_wildcard=False)


def domain_matches(rule: DomainRule, hostname: str) -> bool:
    host = normalize_hostname(hostname)
    if not rule.is_wildcard:
        return host == rule.pattern
    suffix = rule.pattern[2:]
    if host == suffix:
        return False
    return host.endswith("." + suffix)


def parse_cidr(rule_id: str, value: str) -> CidrRule:
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ScopeConfigError(f"invalid CIDR/IP: {value}") from exc
    return CidrRule(rule_id=rule_id, network=str(net))


def normalize_ip(ip_str: str) -> str:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise ScopeError(f"malformed_target:ip:{ip_str}") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ip)


def ip_in_cidr(rule: CidrRule, ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    net = ipaddress.ip_network(rule.network, strict=False)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        mapped = ip.ipv4_mapped
        if isinstance(net, ipaddress.IPv4Network) and mapped in net:
            return True
        if mapped in net:
            return True
    try:
        return ip in net
    except TypeError:
        return False


def default_port(scheme: str) -> int:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    raise ScopeError(f"unsupported_scheme:{scheme}")


def derive_effective_origin(target: TargetRef) -> EffectiveOrigin:
    """Deterministic scheme/port/host extraction with identity consistency checks."""
    scheme: Optional[str] = None
    port: Optional[int] = None
    hostname: Optional[str] = None
    ip: Optional[str] = None
    path: Optional[str] = None
    canonical_path: Optional[str] = None

    explicit_protocol = target.protocol.lower().strip() if target.protocol else None
    explicit_port = target.port
    explicit_host = normalize_hostname(target.hostname) if target.hostname else None
    explicit_ip = normalize_ip(target.ip) if target.ip else None

    if explicit_host and explicit_ip:
        raise ScopeError("host_ip_unverified")

    if target.url:
        parts = urlsplit(target.url)
        if parts.username is not None or parts.password is not None:
            raise ScopeError("malformed_target:userinfo")
        url_scheme = (parts.scheme or "").lower()
        if url_scheme not in ("http", "https"):
            raise ScopeError(f"unsupported_scheme:{url_scheme or 'missing'}")
        if not parts.hostname:
            raise ScopeError("malformed_target:url_host")
        url_host_raw = parts.hostname
        # IP-literal hostname?
        url_ip = None
        url_hostname = None
        try:
            url_ip = normalize_ip(url_host_raw)
        except ScopeError:
            url_hostname = normalize_hostname(url_host_raw)

        url_port = parts.port if parts.port is not None else default_port(url_scheme)

        if explicit_protocol is not None and explicit_protocol != url_scheme:
            raise ScopeError("target_identity_conflict")
        if explicit_port is not None and int(explicit_port) != int(url_port):
            raise ScopeError("target_identity_conflict")
        if explicit_host is not None:
            if url_hostname is None or explicit_host != url_hostname:
                raise ScopeError("target_identity_conflict")
        if explicit_ip is not None:
            if url_ip is None:
                # hostname URL + IP → unverified
                raise ScopeError("host_ip_unverified")
            if explicit_ip != url_ip:
                raise ScopeError("target_identity_conflict")

        scheme = url_scheme
        port = url_port
        hostname = url_hostname
        ip = url_ip
        path = parts.path or "/"
        if parts.query or parts.fragment:
            # query ignored for matching but path still normalized
            pass
        canonical_path = normalize_request_path(path)
    else:
        scheme = explicit_protocol
        port = int(explicit_port) if explicit_port is not None else None
        hostname = explicit_host
        ip = explicit_ip
        if scheme is not None and scheme not in ("http", "https"):
            raise ScopeError(f"unsupported_scheme:{scheme}")

    return EffectiveOrigin(
        scheme=scheme,
        port=port,
        hostname=hostname,
        ip=ip,
        path=path,
        canonical_path=canonical_path,
    )


def url_include_matches(rule: UrlIncludeRule, origin: EffectiveOrigin) -> bool:
    if origin.scheme is None or origin.hostname is None and origin.ip is None:
        return False
    if origin.scheme != rule.scheme:
        return False
    host = origin.hostname or origin.ip
    if host is None:
        return False
    if origin.hostname and normalize_hostname(origin.hostname) != rule.host:
        # rule.host may be IP string
        if origin.ip and origin.ip == rule.host:
            pass
        elif rule.host != (origin.hostname and normalize_hostname(origin.hostname)):
            try:
                if normalize_hostname(rule.host) != normalize_hostname(origin.hostname or ""):
                    if not (origin.ip and origin.ip == rule.host):
                        return False
            except ScopeError:
                return False
    elif origin.ip and not origin.hostname:
        if origin.ip != rule.host:
            return False
    if origin.port is None or origin.port not in rule.ports:
        # rule always has ports list from loader
        if origin.port != rule.effective_port and origin.port not in rule.ports:
            return False
    if origin.scheme not in rule.protocols:
        return False
    if origin.canonical_path is None:
        return False
    return path_matches(rule.path, origin.canonical_path)


def endpoint_path_applicable(
    rule: EndpointRule,
    *,
    http_method: str,
    origin: EffectiveOrigin,
    hostname: Optional[str],
    ip: Optional[str],
) -> bool:
    """Binding + http_method + path (ignore protocols/ports)."""
    if rule.http_method != "*" and rule.http_method != http_method.upper():
        return False
    if origin.canonical_path is None:
        # need a path for endpoint matching
        return False
    if not path_matches(rule.path, origin.canonical_path):
        return False

    if rule.hostname:
        if not hostname:
            return False
        return normalize_hostname(hostname) == normalize_hostname(rule.hostname)
    if rule.ip:
        if not ip:
            return False
        return normalize_ip(ip) == normalize_ip(rule.ip)
    if rule.url_origin:
        o = rule.url_origin
        if origin.scheme != o["scheme"]:
            return False
        if origin.port != o["effective_port"]:
            return False
        if o.get("hostname"):
            if not hostname or normalize_hostname(hostname) != o["hostname"]:
                return False
        if o.get("ip"):
            if not ip or normalize_ip(ip) != o["ip"]:
                return False
        return True
    return False


def endpoint_constraints_ok(rule: EndpointRule, origin: EffectiveOrigin) -> tuple[bool, Optional[str]]:
    """
    Returns (ok, fail_reason_code).
    fail_reason: endpoint_protocol_unverified | endpoint_port_unverified | endpoint_constraint_mismatch
    """
    if rule.protocols is not None:
        if origin.scheme is None:
            return False, "endpoint_protocol_unverified"
        if origin.scheme not in rule.protocols:
            return False, "endpoint_constraint_mismatch"
    if rule.ports is not None:
        if origin.port is None:
            return False, "endpoint_port_unverified"
        if origin.port not in rule.ports:
            return False, "endpoint_constraint_mismatch"
    return True, None


def specificity_tuple(rule_class: int, path: PathPattern, host_labels: int, prefixlen: int) -> tuple:
    path_len = len(path.canonical_base)
    literal = 0 if path.wildcard_mode == WildcardMode.CHILDREN_ONLY else path.canonical_base.count("/") 
    return (rule_class, path_len, literal, host_labels, prefixlen)
