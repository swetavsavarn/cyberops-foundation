"""S1-C Results & Evidence Engine tests (no live network scans)."""

from __future__ import annotations

import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path

from cyberops_foundation.results import (
    ResultsEngine,
    XmlSecurityError,
    parse_nmap_xml_bytes,
    parse_nmap_xml_file,
    render_json_report,
    render_markdown_report,
)
from cyberops_foundation.schema import FindingStatus
from cyberops_foundation.store import FoundationStore

_FULL_NMAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sU -sV -O --script=default,vuln 127.0.0.1" start="1700000000" startstr="Mon Jan 1 00:00:00 2024" version="7.94" xmloutputversion="1.05">
  <host starttime="1700000001" endtime="1700000010">
    <status state="up" reason="localhost-response"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac" vendor="TestNIC"/>
    <hostnames>
      <hostname name="localhost" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="ssh" product="OpenSSH" version="9.0" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:9.0</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="https" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10">
          <cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe>
        </service>
        <script id="ssl-cert" output="Subject: commonName=localhost">
          <table key="subject">
            <elem key="commonName">localhost</elem>
          </table>
          <elem key="pem">DUMMY</elem>
        </script>
        <script id="http-title" output="Welcome">
          <elem key="title">Welcome</elem>
        </script>
        <script id="http-vuln-cve2017-1001000" output="VULNERABLE: Sample advisory">
          <table key="CVE-2017-1001000">
            <elem key="title">Sample</elem>
            <elem key="state">VULNERABLE</elem>
          </table>
        </script>
      </port>
      <port protocol="udp" portid="53">
        <state state="open" reason="udp-response" reason_ttl="64"/>
        <service name="domain" product="dnsmasq" version="2.89" method="probed" conf="8">
          <cpe>cpe:/a:thekelleys:dnsmasq:2.89</cpe>
        </service>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.15" accuracy="95">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="95">
          <cpe>cpe:/o:linux:linux_kernel:5.15</cpe>
        </osclass>
      </osmatch>
      <osmatch name="Linux 4.x" accuracy="70">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="4.X" accuracy="70"/>
      </osmatch>
    </os>
    <hostscript>
      <script id="smb-os-discovery" output="OS: Windows">
        <elem key="os">Windows</elem>
      </script>
    </hostscript>
  </host>
  <host starttime="1700000011" endtime="1700000015">
    <status state="up" reason="echo-reply"/>
    <address addr="2001:db8::1" addrtype="ipv6"/>
    <hostnames>
      <hostname name="v6.example.test" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack" reason_ttl="58"/>
        <service name="http" product="Apache" version="2.4.57" method="probed" conf="10">
          <cpe>cpe:/a:apache:http_server:2.4.57</cpe>
        </service>
        <script id="http-server-header" output="Apache/2.4.57">
          <elem>Apache/2.4.57</elem>
        </script>
      </port>
    </ports>
  </host>
  <runstats>
    <finished time="1700000020" timestr="Mon Jan 1 00:00:20 2024" summary="Nmap done" exit="success"/>
    <hosts up="2" down="0" total="2"/>
  </runstats>
</nmaprun>
"""

_PARTIAL_NMAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT 10.0.0.0/24" start="1700000100" startstr="partial" version="7.94" xmloutputversion="1.05">
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" conf="10"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="10.0.0.6" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
"""


class ParserUnit(unittest.TestCase):
    def test_full_fixture_parses_hosts_ports_os_nse(self):
        result = parse_nmap_xml_bytes(_FULL_NMAP_XML, execution_id="exec-full")
        self.assertFalse(result.incomplete_scan)
        self.assertEqual(len(result.hosts), 2)
        self.assertEqual(result.metadata.scanner, "nmap")
        self.assertEqual(result.metadata.hosts_up, 2)
        self.assertEqual(result.metadata.exit_status, "success")

        h4 = result.hosts[0]
        self.assertEqual(h4.primary_address, "127.0.0.1")
        self.assertIn("localhost", h4.hostnames)
        self.assertTrue(any(a["addrtype"] == "mac" for a in h4.addresses))
        ports = {(p.protocol, p.port_id): p for p in h4.ports}
        self.assertIn(("tcp", 22), ports)
        self.assertIn(("tcp", 443), ports)
        self.assertIn(("udp", 53), ports)
        ssh = ports[("tcp", 22)]
        self.assertEqual(ssh.service.name, "ssh")
        self.assertIn("cpe:/a:openbsd:openssh:9.0", ssh.service.cpes)
        https = ports[("tcp", 443)]
        script_ids = {s.script_id for s in https.scripts}
        self.assertIn("ssl-cert", script_ids)
        self.assertIn("http-vuln-cve2017-1001000", script_ids)
        ssl = next(s for s in https.scripts if s.script_id == "ssl-cert")
        self.assertIn("subject", ssl.elements)
        self.assertEqual(ssl.elements["subject"]["commonName"], "localhost")
        self.assertTrue(any(o.accuracy >= 80 for o in h4.os_matches))
        self.assertTrue(any(s.script_id == "smb-os-discovery" for s in h4.host_scripts))

        h6 = result.hosts[1]
        self.assertEqual(h6.primary_address, "2001:db8::1")
        self.assertIn("v6.example.test", h6.hostnames)

    def test_partial_truncated_xml(self):
        result = parse_nmap_xml_bytes(_PARTIAL_NMAP_XML, execution_id="exec-partial")
        self.assertTrue(result.incomplete_scan)
        self.assertGreaterEqual(len(result.hosts), 1)
        self.assertEqual(result.hosts[0].primary_address, "10.0.0.5")
        self.assertTrue(any("incomplete" in w.lower() or "truncat" in w.lower() for w in result.warnings))

    def test_xxe_doctype_rejected(self):
        evil = (
            b'<?xml version="1.0"?>'
            b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b"<nmaprun><host/></nmaprun>"
        )
        with self.assertRaises(XmlSecurityError):
            parse_nmap_xml_bytes(evil, execution_id="x")

    def test_entity_declaration_rejected(self):
        evil = (
            b'<?xml version="1.0"?>'
            b'<!ENTITY boom "aaaaaaaa">'
            b"<nmaprun></nmaprun>"
        )
        with self.assertRaises(XmlSecurityError):
            parse_nmap_xml_bytes(evil, execution_id="x")

    def test_empty_and_malformed(self):
        empty = parse_nmap_xml_bytes(b"", execution_id="e")
        self.assertTrue(empty.incomplete_scan)
        malformed = parse_nmap_xml_bytes(b"<nmaprun><host></nmaprun>", execution_id="m")
        self.assertTrue(malformed.incomplete_scan)


class VaultStreaming(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1c-vault-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_store_file_reference_streams_large_fixture(self):
        from cyberops_foundation.schema import EvidenceKind

        src = self.tmp / "large.xml"
        # ~2.5 MiB — forces multi-chunk streaming without huge RAM pressure
        body = _FULL_NMAP_XML + (b"<!--pad-->" * 200000)
        src.write_bytes(body)
        expected = hashlib.sha256(body).hexdigest()
        meta = self.store.vault.store_file_reference(
            src,
            kind=EvidenceKind.RAW_TOOL_OUTPUT,
            source_tool="nmap",
            media_type="application/xml",
            run_id="stream-1",
        )
        self.assertEqual(meta.sha256, expected)
        self.assertTrue(self.store.vault.verify(meta))
        self.assertEqual(meta.metadata.get("original_filename"), "large.xml")


class IngestAndReport(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1c-ingest-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()
        self.xml_path = self.tmp / "scan.xml"
        self.xml_path.write_bytes(_FULL_NMAP_XML)
        self.engine = ResultsEngine()

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_end_to_end_ingest_dedup_and_reports(self):
        first = self.engine.ingest_nmap_xml(
            self.store,
            execution_id="exec-1",
            xml_path=self.xml_path,
            engagement_id="eng_s1c",
        )
        self.assertTrue(self.store.vault.verify(first.evidence_meta))
        self.assertEqual(
            first.evidence_meta.sha256,
            hashlib.sha256(_FULL_NMAP_XML).hexdigest(),
        )
        self.assertEqual(first.scan_result.raw_evidence_id, first.evidence_meta.evidence_id)
        self.assertFalse(first.scan_result.incomplete_scan)
        self.assertGreater(len(first.findings), 0)
        for f in first.findings:
            self.assertIn(f.status, (FindingStatus.OBSERVED, FindingStatus.SUSPECTED))
            self.assertNotEqual(f.status, FindingStatus.CONFIRMED)
            self.assertNotEqual(f.status, FindingStatus.VALIDATED)
            self.assertIn(first.evidence_meta.evidence_id, f.evidence_ids)
            self.assertEqual(f.extra.get("source_kind"), "tool_observed_fact")

        suspected = [f for f in first.findings if f.status == FindingStatus.SUSPECTED]
        self.assertTrue(any("vuln" in f.subtype for f in suspected))
        open_ports = [
            f for f in first.findings if f.category == "network_service" and f.subtype == "open_port"
        ]
        self.assertGreaterEqual(len(open_ports), 4)  # 22,443,53 + v6:80

        second = self.engine.ingest_nmap_xml(
            self.store,
            execution_id="exec-2",
            xml_path=self.xml_path,
            engagement_id="eng_s1c",
        )
        self.assertNotEqual(first.evidence_meta.evidence_id, second.evidence_meta.evidence_id)
        self.assertGreater(second.deduplicated_count, 0)
        # Canonical open_port findings should retain both evidence ids
        listed = self.store.list_findings()
        open_canonical = [
            f
            for f in listed
            if f.category == "network_service"
            and f.subtype == "open_port"
            and f.status != FindingStatus.DUPLICATE
        ]
        matched = [
            f
            for f in open_canonical
            if first.evidence_meta.evidence_id in f.evidence_ids
            and second.evidence_meta.evidence_id in f.evidence_ids
        ]
        self.assertGreaterEqual(len(matched), 1)

        md = render_markdown_report(
            first.scan_result, first.findings, evidence_meta=first.evidence_meta
        )
        self.assertIn(first.evidence_meta.sha256, md)
        self.assertIn("tool-observed", md.lower())
        self.assertIn("127.0.0.1", md)

        # Incomplete banner path
        partial_path = self.tmp / "partial.xml"
        partial_path.write_bytes(_PARTIAL_NMAP_XML)
        partial = self.engine.ingest_nmap_xml(
            self.store,
            execution_id="exec-partial",
            xml_path=partial_path,
        )
        self.assertTrue(partial.scan_result.incomplete_scan)
        md_partial = render_markdown_report(
            partial.scan_result, partial.findings, evidence_meta=partial.evidence_meta
        )
        self.assertIn("Incomplete scan", md_partial)

        js = render_json_report(
            first.scan_result, first.findings, evidence_meta=first.evidence_meta
        )
        self.assertIn(first.evidence_meta.evidence_id, js)
        self.assertIn('"confirmed": 0', js)

    def test_parse_file_path_api(self):
        result = parse_nmap_xml_file(self.xml_path, execution_id="file-api")
        self.assertEqual(len(result.hosts), 2)

    def test_nse_secret_like_element_keys_sanitized(self):
        xml = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT" start="1" startstr="t" version="7.94" xmloutputversion="1.05">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.9" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" conf="10"/>
        <script id="http-cookie-flags" output="Cookie flags observed">
          <elem key="cookie">sess=123</elem>
          <elem key="authorization">Bearer x</elem>
          <elem key="title">ok</elem>
        </script>
      </port>
    </ports>
  </host>
  <runstats>
    <finished time="2" timestr="t" summary="done" exit="success"/>
    <hosts up="1" down="0" total="1"/>
  </runstats>
</nmaprun>
"""
        path = self.tmp / "secrets.xml"
        path.write_bytes(xml)
        result = self.engine.ingest_nmap_xml(
            self.store,
            execution_id="exec-secrets",
            xml_path=path,
            engagement_id="eng_s1c",
        )
        nse = [
            f
            for f in result.findings
            if f.category == "nse_script" and f.subtype == "http-cookie-flags"
        ]
        self.assertEqual(len(nse), 1)
        elements = nse[0].extra.get("script_elements") or {}
        self.assertNotIn("cookie", elements)
        self.assertNotIn("authorization", elements)
        blob = str(elements)
        self.assertNotIn("sess=123", blob)
        self.assertNotIn("Bearer x", blob)
        self.assertIn("[REDACTED]", blob)
        self.assertEqual(elements.get("title"), "ok")

    def test_rescan_skips_closed_findings_and_continues(self):
        first = self.engine.ingest_nmap_xml(
            self.store,
            execution_id="exec-closed-1",
            xml_path=self.xml_path,
            engagement_id="eng_s1c",
        )
        open_ports = [
            f
            for f in first.findings
            if f.category == "network_service" and f.subtype == "open_port"
        ]
        self.assertGreaterEqual(len(open_ports), 2)
        closed = open_ports[0]
        self.store.transition_finding(closed.finding_id, FindingStatus.REJECTED)

        second = self.engine.ingest_nmap_xml(
            self.store,
            execution_id="exec-closed-2",
            xml_path=self.xml_path,
            engagement_id="eng_s1c",
        )
        self.assertGreaterEqual(second.skipped_closed_count, 1)
        self.assertTrue(
            any("skipped closed finding" in w for w in second.scan_result.warnings)
        )
        # Other open ports still deduplicate / ingest without aborting
        self.assertGreater(second.deduplicated_count, 0)
        still_rejected = self.store.get_finding(closed.finding_id)
        self.assertIsNotNone(still_rejected)
        self.assertEqual(still_rejected.status, FindingStatus.REJECTED)


if __name__ == "__main__":
    unittest.main()
