"""S1-C Results & Evidence Engine — streaming Nmap XML → findings + reports."""

from .ingestor import IngestionResult, ResultsEngine
from .models import (
    HostRecord,
    NormalizedScanResult,
    OSMatchRecord,
    PortRecord,
    ScanMetadata,
    ScriptResultRecord,
    ServiceRecord,
)
from .nmap_xml_parser import XmlSecurityError, parse_nmap_xml_bytes, parse_nmap_xml_file
from .reporter import render_json_report, render_markdown_report

__all__ = [
    "HostRecord",
    "IngestionResult",
    "NormalizedScanResult",
    "OSMatchRecord",
    "PortRecord",
    "ResultsEngine",
    "ScanMetadata",
    "ScriptResultRecord",
    "ServiceRecord",
    "XmlSecurityError",
    "parse_nmap_xml_bytes",
    "parse_nmap_xml_file",
    "render_json_report",
    "render_markdown_report",
]
