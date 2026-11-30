"""Hardened streaming Nmap XML parser (XXE-immune, partial-scan tolerant)."""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, BinaryIO, Optional, Union

from .models import (
    RESULTS_SCHEMA_VERSION,
    HostRecord,
    NormalizedScanResult,
    OSMatchRecord,
    PortRecord,
    ScanMetadata,
    ScriptResultRecord,
    ServiceRecord,
)

_FORBIDDEN_DECL = re.compile(
    rb"<!DOCTYPE\b|<!ENTITY\b",
    re.IGNORECASE,
)
_CHUNK = 1024 * 1024


class XmlSecurityError(ValueError):
    """Raised when XML contains forbidden DTD / entity constructs."""


def _scan_for_forbidden_decls(stream: BinaryIO) -> None:
    """Fail closed if DOCTYPE or ENTITY declarations appear (XXE / expansion)."""
    # Keep a small overlap so a split token across chunk boundaries is still seen.
    overlap = 32
    prev = b""
    while True:
        chunk = stream.read(_CHUNK)
        if not chunk:
            break
        window = prev + chunk
        if _FORBIDDEN_DECL.search(window):
            raise XmlSecurityError(
                "XML security: DOCTYPE/ENTITY declarations are forbidden (XXE/entity expansion)"
            )
        prev = window[-overlap:] if len(window) >= overlap else window
    try:
        stream.seek(0)
    except (OSError, io.UnsupportedOperation):
        pass


def _attr(elem: ET.Element, name: str, default: str = "") -> str:
    return str(elem.attrib.get(name, default) or default)


def _parse_elem_table(node: ET.Element) -> Any:
    """Parse nested <elem> / <table> structures into dict/list/scalar."""
    tables = [c for c in list(node) if c.tag == "table"]
    elems = [c for c in list(node) if c.tag == "elem"]
    if not tables and not elems:
        text = (node.text or "").strip()
        return text

    out: dict[str, Any] = {}
    anon_tables: list[Any] = []
    anon_elems: list[Any] = []

    for child in list(node):
        if child.tag == "elem":
            key = child.attrib.get("key")
            value = (child.text or "").strip()
            if key:
                out[key] = value
            else:
                anon_elems.append(value)
        elif child.tag == "table":
            key = child.attrib.get("key")
            parsed = _parse_elem_table(child)
            if key:
                out[key] = parsed
            else:
                anon_tables.append(parsed)

    if anon_elems and not out and not anon_tables:
        return anon_elems
    if anon_tables and not out and not anon_elems:
        return anon_tables
    if anon_elems:
        out["_elems"] = anon_elems
    if anon_tables:
        out["_tables"] = anon_tables
    return out


def _parse_script(elem: ET.Element, *, scope: str) -> ScriptResultRecord:
    elements: dict[str, Any] = {}
    for child in list(elem):
        if child.tag == "elem":
            key = child.attrib.get("key") or f"elem_{len(elements)}"
            elements[key] = (child.text or "").strip()
        elif child.tag == "table":
            key = child.attrib.get("key") or f"table_{len(elements)}"
            elements[key] = _parse_elem_table(child)
    return ScriptResultRecord(
        script_id=_attr(elem, "id"),
        output=_attr(elem, "output"),
        elements=elements,
        scope=scope,
    )


def _parse_service(svc: ET.Element) -> ServiceRecord:
    cpes = [((c.text or "").strip()) for c in svc.findall("cpe") if (c.text or "").strip()]
    conf_raw = _attr(svc, "conf", "0")
    try:
        conf = int(conf_raw)
    except ValueError:
        conf = 0
    conf = max(0, min(10, conf))
    return ServiceRecord(
        name=_attr(svc, "name"),
        product=_attr(svc, "product"),
        version=_attr(svc, "version"),
        extrainfo=_attr(svc, "extrainfo"),
        tunnel=_attr(svc, "tunnel"),
        method=_attr(svc, "method"),
        conf=conf,
        cpes=cpes,
    )


def _parse_port(port_elem: ET.Element) -> Optional[PortRecord]:
    try:
        port_id = int(_attr(port_elem, "portid", "0"))
    except ValueError:
        return None
    protocol = _attr(port_elem, "protocol", "tcp").lower()
    if protocol not in ("tcp", "udp"):
        protocol = "tcp"
    state_elem = port_elem.find("state")
    state = _attr(state_elem, "state") if state_elem is not None else ""
    reason = _attr(state_elem, "reason") if state_elem is not None else ""
    reason_ttl: Optional[int] = None
    if state_elem is not None and state_elem.attrib.get("reason_ttl"):
        try:
            reason_ttl = int(state_elem.attrib["reason_ttl"])
        except ValueError:
            reason_ttl = None
    service = None
    svc = port_elem.find("service")
    if svc is not None:
        service = _parse_service(svc)
    scripts = [
        _parse_script(s, scope="port") for s in port_elem.findall("script") if _attr(s, "id")
    ]
    return PortRecord(
        protocol=protocol,
        port_id=port_id,
        state=state,
        reason=reason,
        reason_ttl=reason_ttl,
        service=service,
        scripts=scripts,
    )


def _parse_os_match(match: ET.Element) -> OSMatchRecord:
    try:
        accuracy = int(_attr(match, "accuracy", "0"))
    except ValueError:
        accuracy = 0
    accuracy = max(0, min(100, accuracy))
    os_classes: list[dict[str, Any]] = []
    for oc in match.findall("osclass"):
        os_classes.append(
            {
                "type": _attr(oc, "type"),
                "vendor": _attr(oc, "vendor"),
                "osfamily": _attr(oc, "osfamily"),
                "osgen": _attr(oc, "osgen"),
                "accuracy": _attr(oc, "accuracy"),
                "cpes": [
                    ((c.text or "").strip())
                    for c in oc.findall("cpe")
                    if (c.text or "").strip()
                ],
            }
        )
    cpes = [((c.text or "").strip()) for c in match.findall("cpe") if (c.text or "").strip()]
    # Also flatten class CPEs
    for oc in os_classes:
        for c in oc.get("cpes") or []:
            if c not in cpes:
                cpes.append(c)
    return OSMatchRecord(
        name=_attr(match, "name"),
        accuracy=accuracy,
        os_classes=os_classes,
        cpes=cpes,
    )


def _parse_host(host_elem: ET.Element) -> HostRecord:
    addresses: list[dict[str, str]] = []
    for addr in host_elem.findall("address"):
        addresses.append(
            {
                "addr": _attr(addr, "addr"),
                "addrtype": _attr(addr, "addrtype"),
                "vendor": _attr(addr, "vendor"),
            }
        )
    primary = ""
    for pref in ("ipv4", "ipv6"):
        for a in addresses:
            if a.get("addrtype") == pref and a.get("addr"):
                primary = a["addr"]
                break
        if primary:
            break
    if not primary and addresses:
        primary = addresses[0].get("addr") or ""

    hostnames: list[str] = []
    hn_parent = host_elem.find("hostnames")
    if hn_parent is not None:
        for hn in hn_parent.findall("hostname"):
            name = _attr(hn, "name")
            if name:
                hostnames.append(name)

    status_elem = host_elem.find("status")
    status = _attr(status_elem, "state") if status_elem is not None else ""
    status_reason = _attr(status_elem, "reason") if status_elem is not None else ""

    ports: list[PortRecord] = []
    ports_parent = host_elem.find("ports")
    if ports_parent is not None:
        for p in ports_parent.findall("port"):
            rec = _parse_port(p)
            if rec is not None:
                ports.append(rec)

    os_matches: list[OSMatchRecord] = []
    os_parent = host_elem.find("os")
    if os_parent is not None:
        for m in os_parent.findall("osmatch"):
            os_matches.append(_parse_os_match(m))

    host_scripts: list[ScriptResultRecord] = []
    # hostscript container (common) and direct host/script
    hs = host_elem.find("hostscript")
    if hs is not None:
        for s in hs.findall("script"):
            if _attr(s, "id"):
                host_scripts.append(_parse_script(s, scope="host"))
    for s in host_elem.findall("script"):
        if _attr(s, "id"):
            host_scripts.append(_parse_script(s, scope="host"))

    return HostRecord(
        addresses=addresses,
        primary_address=primary,
        hostnames=hostnames,
        status=status,
        status_reason=status_reason,
        ports=ports,
        os_matches=os_matches,
        host_scripts=host_scripts,
    )


def _apply_runstats(meta: ScanMetadata, runstats: ET.Element) -> None:
    finished = runstats.find("finished")
    hosts = runstats.find("hosts")
    if finished is not None:
        meta.end_time = _attr(finished, "timestr") or _attr(finished, "time")
        meta.exit_status = _attr(finished, "exit")
        meta.summary_text = _attr(finished, "summary")
    if hosts is not None:
        try:
            meta.hosts_up = int(_attr(hosts, "up", "0") or "0")
        except ValueError:
            meta.hosts_up = 0
        try:
            meta.hosts_down = int(_attr(hosts, "down", "0") or "0")
        except ValueError:
            meta.hosts_down = 0
        try:
            meta.hosts_total = int(_attr(hosts, "total", "0") or "0")
        except ValueError:
            meta.hosts_total = 0


def _parse_stream(stream: BinaryIO, *, execution_id: str) -> NormalizedScanResult:
    _scan_for_forbidden_decls(stream)
    try:
        stream.seek(0)
    except (OSError, io.UnsupportedOperation) as exc:
        raise XmlSecurityError(f"XML stream is not seekable after security scan: {exc}") from exc

    metadata = ScanMetadata()
    hosts: list[HostRecord] = []
    warnings: list[str] = []
    errors: list[str] = []
    incomplete = False
    saw_finished = False
    saw_nmaprun_end = False

    try:
        for event, elem in ET.iterparse(stream, events=("start", "end")):
            tag = elem.tag
            # Strip namespace if present
            if "}" in tag:
                tag = tag.rsplit("}", 1)[-1]

            if event == "start" and tag == "nmaprun":
                metadata.scanner = _attr(elem, "scanner")
                metadata.args = _attr(elem, "args")
                metadata.start_time = _attr(elem, "startstr") or _attr(elem, "start")
                metadata.version = _attr(elem, "version")
                metadata.xml_output_version = _attr(elem, "xmloutputversion")

            if event != "end":
                continue

            if tag == "host":
                try:
                    hosts.append(_parse_host(elem))
                except Exception as exc:  # noqa: BLE001 — retain prior hosts
                    warnings.append(f"failed to parse host element: {exc}")
                elem.clear()
            elif tag == "runstats":
                _apply_runstats(metadata, elem)
                if elem.find("finished") is not None:
                    saw_finished = True
                elem.clear()
            elif tag == "nmaprun":
                saw_nmaprun_end = True
                # keep root attrs if start missed them
                if not metadata.scanner:
                    metadata.scanner = _attr(elem, "scanner")
                elem.clear()
    except ET.ParseError as exc:
        incomplete = True
        msg = f"XML truncated or malformed during parse: {exc}"
        warnings.append(msg)
        errors.append(msg)
    except XmlSecurityError:
        raise

    if not saw_finished:
        incomplete = True
        warnings.append("incomplete_scan: missing <runstats><finished> (scan may be truncated/cancelled)")
    if not saw_nmaprun_end and not incomplete:
        incomplete = True
        warnings.append("incomplete_scan: missing closing </nmaprun>")

    if metadata.hosts_total == 0 and hosts:
        metadata.hosts_total = len(hosts)
        if metadata.hosts_up == 0:
            metadata.hosts_up = sum(1 for h in hosts if h.status == "up")

    return NormalizedScanResult(
        schema_version=RESULTS_SCHEMA_VERSION,
        execution_id=execution_id,
        metadata=metadata,
        hosts=hosts,
        incomplete_scan=incomplete,
        warnings=warnings,
        errors=errors,
        raw_evidence_id=None,
    )


def parse_nmap_xml_file(
    path: Union[Path, str],
    *,
    execution_id: str = "",
) -> NormalizedScanResult:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"nmap XML not found: {p}")
    # Empty file
    if p.stat().st_size == 0:
        return NormalizedScanResult(
            schema_version=RESULTS_SCHEMA_VERSION,
            execution_id=execution_id,
            metadata=ScanMetadata(),
            hosts=[],
            incomplete_scan=True,
            warnings=["empty XML file"],
            errors=["empty XML file"],
        )
    with p.open("rb") as f:
        return _parse_stream(f, execution_id=execution_id)


def parse_nmap_xml_bytes(
    data: bytes,
    *,
    execution_id: str = "",
) -> NormalizedScanResult:
    if not data:
        return NormalizedScanResult(
            schema_version=RESULTS_SCHEMA_VERSION,
            execution_id=execution_id,
            metadata=ScanMetadata(),
            hosts=[],
            incomplete_scan=True,
            warnings=["empty XML bytes"],
            errors=["empty XML bytes"],
        )
    return _parse_stream(io.BytesIO(data), execution_id=execution_id)
