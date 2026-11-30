"""Pure deterministic scope evaluator (Phase 4E-1). Never reads system clock."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from zoneinfo import ZoneInfo

from .scope_exceptions import ScopeAmbiguityError, ScopeError
from .scope_matcher import (
    derive_effective_origin,
    domain_matches,
    endpoint_constraints_ok,
    endpoint_path_applicable,
    ip_in_cidr,
    normalize_hostname,
    normalize_ip,
    normalize_request_path,
    path_matches,
    specificity_tuple,
    url_include_matches,
)
from .scope_schema import (
    HTTP_METHODS,
    EndpointRule,
    EvaluateRequest,
    MethodPermission,
    PolicyDecision,
    PolicyDecisionType,
    ScopeConfig,
    WildcardMode,
)


def evaluate(config: ScopeConfig, request: EvaluateRequest) -> PolicyDecision:
    """
    Pure deterministic scope evaluation. Never reads the system clock.

    This function does not authorize approvals. Caller-supplied ApprovalGrant,
    VerifiedApproval, ApprovalRecord, or MAC keys cannot produce ALLOW.
    Use FoundationStore.evaluate_and_record (or authorize_approval + merge) for
    trusted approval verification against persisted records.
    """
    base_kwargs = dict(
        engagement_id=config.engagement_id,
        config_version=config.config_version,
        config_hash=config.config_hash,
        policy_method=request.policy_method,
        http_method=request.http_method,
        evaluation_time=request.evaluation_time,
    )

    def deny(reason: str, **extra: Any) -> PolicyDecision:
        return PolicyDecision(
            decision=PolicyDecisionType.DENY,
            reason_code=reason,
            **base_kwargs,
            **extra,
        )

    # --- evaluation_time must be aware ---
    if request.evaluation_time.tzinfo is None:
        return deny("malformed_request")

    # --- HTTP-shaped vs non-HTTP ---
    http_shaped = _is_http_shaped(request)
    if http_shaped:
        hm = request.http_method
        if hm is None or not str(hm).strip():
            return deny("malformed_request")
        hm_u = str(hm).upper()
        if hm_u not in HTTP_METHODS or hm_u == "*":
            return deny("malformed_request")
        request_http = hm_u
    else:
        if request.http_method is not None:
            return deny("malformed_request")
        request_http = None

    pm = (request.policy_method or "").strip()
    if not pm or pm not in config.methods:
        return deny("method_not_permitted")

    # --- identity + origin ---
    try:
        origin = derive_effective_origin(request.target)
    except ScopeAmbiguityError as exc:
        code = str(exc).split(":")[0]
        return deny(code if code.startswith("ambiguous") else "ambiguous_path")
    except ScopeError as exc:
        msg = str(exc)
        if msg.startswith("host_ip_unverified"):
            return deny("host_ip_unverified")
        if msg.startswith("target_identity_conflict"):
            return deny("target_identity_conflict")
        if msg.startswith("unsupported_scheme"):
            return deny("unsupported_scheme")
        if msg.startswith("malformed_target") or msg.startswith("ambiguous_path"):
            return deny(msg.split(":")[0])
        return deny("malformed_target")

    # Ensure path for HTTP URL targets
    canonical_path = origin.canonical_path
    if http_shaped and canonical_path is None and request.target.url is None:
        # hostname/ip only HTTP-shaped — path required for endpoint governance; treat as missing path "/"
        try:
            canonical_path = normalize_request_path("/")
            origin.canonical_path = canonical_path
        except Exception:
            return deny("malformed_target")

    normalized_target = {
        "scheme": origin.scheme,
        "port": origin.port,
        "hostname": origin.hostname,
        "ip": origin.ip,
        "path": origin.canonical_path,
        "http_shaped": http_shaped,
    }

    # --- time windows ---
    tw_ok, tw_reason = _time_windows_pass(config, request.evaluation_time)
    if not tw_ok:
        return deny(tw_reason, normalized_target=normalized_target)

    # --- exclusions ---
    if _exclusion_hit(config, origin):
        return deny("exclusion_precedence", normalized_target=normalized_target)

    # --- inclusions with endpoint governance ---
    path_applicable: list[EndpointRule] = []
    if http_shaped and request_http and origin.canonical_path is not None:
        for ep in config.endpoints:
            if endpoint_path_applicable(
                ep,
                http_method=request_http,
                origin=origin,
                hostname=origin.hostname,
                ip=origin.ip,
            ):
                path_applicable.append(ep)

    fully: list[tuple[tuple, str, str]] = []  # specificity, rule_id, kind

    if path_applicable:
        broader_suppressed = True
        full_eps: list[tuple[tuple, str]] = []
        block_reason: Optional[str] = None
        for ep in path_applicable:
            ok, fail = endpoint_constraints_ok(ep, origin)
            if ok:
                spec = specificity_tuple(
                    3,
                    ep.path,
                    _host_labels(ep),
                    0,
                )
                full_eps.append((spec, ep.rule_id))
            else:
                # prefer protocol unverified over port if both relevant
                if fail and block_reason is None:
                    block_reason = fail
                elif fail == "endpoint_protocol_unverified":
                    block_reason = fail
                elif fail == "endpoint_constraint_mismatch" and block_reason not in {
                    "endpoint_protocol_unverified",
                    "endpoint_port_unverified",
                }:
                    block_reason = fail

        if not full_eps:
            return deny(
                block_reason or "endpoint_constraint_mismatch",
                normalized_target=normalized_target,
                path_applicable_endpoint_ids=[e.rule_id for e in path_applicable],
                broader_inclusion_suppressed=True,
            )
        # use fully matching endpoints only (governance suppresses broader)
        for spec, rid in full_eps:
            fully.append((spec, rid, "endpoint"))
    else:
        broader_suppressed = False
        # domain / ip / url includes
        if origin.hostname:
            for d in config.domains:
                if domain_matches(d, origin.hostname):
                    labels = d.pattern.count(".") + (0 if d.is_wildcard else 1)
                    spec = (2 if not d.is_wildcard else 1, 0, 0, labels, 0)
                    fully.append((spec, d.rule_id, "domain"))
        if origin.ip:
            for net in list(config.ipv4) + list(config.ipv6):
                if ip_in_cidr(net, origin.ip):
                    import ipaddress

                    prefix = ipaddress.ip_network(net.network).prefixlen
                    fully.append(((0, 0, 0, 0, prefix), net.rule_id, "cidr"))
        if origin.canonical_path is not None:
            for u in config.urls:
                if url_include_matches(u, origin):
                    spec = specificity_tuple(4, u.path, u.host.count(".") + 1, 0)
                    fully.append((spec, u.rule_id, "url"))

    if not fully:
        return deny(
            "out_of_scope",
            normalized_target=normalized_target,
            path_applicable_endpoint_ids=[e.rule_id for e in path_applicable],
            broader_inclusion_suppressed=broader_suppressed,
        )

    # pick unique max specificity; tie → DENY
    fully.sort(key=lambda x: x[0], reverse=True)
    best = fully[0][0]
    winners = [x for x in fully if x[0] == best]
    if len(winners) > 1:
        return deny(
            "rule_specificity_conflict",
            normalized_target=normalized_target,
            path_applicable_endpoint_ids=[e.rule_id for e in path_applicable],
            broader_inclusion_suppressed=broader_suppressed,
        )
    matched_rule_id = winners[0][1]
    specificity = winners[0][0]

    # --- method permission ---
    perm = config.methods[pm]
    if perm == MethodPermission.DENY:
        return deny(
            "method_denied",
            normalized_target=normalized_target,
            matched_rule_id=matched_rule_id,
            specificity=specificity,
            path_applicable_endpoint_ids=[e.rule_id for e in path_applicable],
            broader_inclusion_suppressed=broader_suppressed,
        )

    needs_approval = (
        perm == MethodPermission.REQUIRE_APPROVAL
        or pm in config.approval_requirements.required_for
    )

    constraints = {
        "requests_per_second": config.rate_limits.requests_per_second,
        "max_concurrency": config.rate_limits.max_concurrency,
        "source": "scope_config",
        "config_hash": config.config_hash,
    }

    if not needs_approval:
        return PolicyDecision(
            decision=PolicyDecisionType.ALLOW,
            reason_code="in_scope_method_allowed",
            normalized_target=normalized_target,
            matched_rule_id=matched_rule_id,
            specificity=specificity,
            constraints=constraints,
            path_applicable_endpoint_ids=[e.rule_id for e in path_applicable],
            broader_inclusion_suppressed=broader_suppressed,
            **base_kwargs,
        )

    # Pure evaluate never authorizes. Caller-supplied grant/record/id/key cannot ALLOW.
    if (
        request.approval_grant is not None
        or request.verified_approval is not None
        or request.approval is not None
        or request.approval_id is not None
    ):
        return PolicyDecision(
            decision=PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL,
            reason_code="approval_unverified",
            normalized_target=normalized_target,
            matched_rule_id=matched_rule_id,
            specificity=specificity,
            constraints=constraints,
            path_applicable_endpoint_ids=[e.rule_id for e in path_applicable],
            broader_inclusion_suppressed=broader_suppressed,
            **base_kwargs,
        )

    return PolicyDecision(
        decision=PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL,
        reason_code="approval_required",
        normalized_target=normalized_target,
        matched_rule_id=matched_rule_id,
        specificity=specificity,
        constraints=constraints,
        path_applicable_endpoint_ids=[e.rule_id for e in path_applicable],
        broader_inclusion_suppressed=broader_suppressed,
        **base_kwargs,
    )


def _is_http_shaped(request: EvaluateRequest) -> bool:
    if request.target.transport == "non_http":
        if request.target.url:
            scheme = (request.target.url.split(":", 1)[0] or "").lower()
            if scheme in ("http", "https"):
                return True
        return False
    if request.target.url:
        scheme = (request.target.url.split(":", 1)[0] or "").lower()
        if scheme in ("http", "https"):
            return True
        # other schemes still HTTP-shaped evaluation path → fail later
        return True
    if (request.target.protocol or "").lower() in ("http", "https"):
        return True
    return request.target.transport == "http"


def _time_windows_pass(config: ScopeConfig, when: datetime) -> tuple[bool, str]:
    if not config.time_windows:
        return True, ""
    for w in config.time_windows:
        try:
            zi = ZoneInfo(w.timezone)
        except Exception:
            return False, "malformed_request"
        local = when.astimezone(zi)
        wd = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"][local.weekday()]
        if wd not in w.days:
            continue
        hhmm = f"{local.hour:02d}:{local.minute:02d}"
        start, end = w.start, w.end
        if start < end:
            if start <= hhmm < end:
                return True, ""
        else:
            # overnight
            if hhmm >= start or hhmm < end:
                return True, ""
    return False, "outside_time_window"


def _exclusion_hit(config: ScopeConfig, origin: Any) -> bool:
    if origin.hostname:
        for d in config.exclusions.domains:
            if domain_matches(d, origin.hostname):
                return True
    if origin.ip:
        for net in list(config.exclusions.ipv4) + list(config.exclusions.ipv6):
            if ip_in_cidr(net, origin.ip):
                return True
    if origin.canonical_path is not None:
        for p in config.exclusions.paths:
            if path_matches(p, origin.canonical_path):
                return True
    return False


def _host_labels(ep: EndpointRule) -> int:
    if ep.hostname:
        return ep.hostname.count(".") + 1
    if ep.url_origin and ep.url_origin.get("hostname"):
        return str(ep.url_origin["hostname"]).count(".") + 1
    return 0

