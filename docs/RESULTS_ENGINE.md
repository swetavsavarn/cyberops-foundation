# Results & Evidence Engine (S1-C)

Streaming Nmap XML → immutable vault evidence → normalized models → tool-observed findings → JSON/Markdown reports.

## Fact vs AI boundary

- Ingested findings use **only** `FindingStatus.OBSERVED` or `FindingStatus.SUSPECTED`.
- Never `VALIDATED` or `CONFIRMED` on ingest (`FoundationStore.upsert_finding` enforces this).
- NSE outputs containing `VULNERABLE` become `SUSPECTED` with `extra.severity=high` — still **not** operator-confirmed.
- Every finding carries `extra.source_kind=tool_observed_fact` and links `evidence_ids` to the raw XML object.

## Evidence integrity

- Raw XML is preserved via `EvidenceVault.store_file_reference` (streamed 1 MiB chunks + SHA-256) as `EvidenceKind.RAW_TOOL_OUTPUT`.
- Indexed with `FoundationStore.add_evidence` after vault integrity verification.
- Repeat ingestions create new evidence IDs; dedup merges `evidence_ids` onto the canonical finding.

## Parser security

- Fail closed on `<!DOCTYPE` / `<!ENTITY` (XXE / entity expansion).
- Streaming `xml.etree.ElementTree.iterparse` with `elem.clear()` after each `<host>`.
- Truncated/cancelled scans: keep complete hosts parsed before the error, set `incomplete_scan=True`, append warnings (also when `<runstats><finished>` is missing).

## Package layout

| Module | Role |
|--------|------|
| `results/models.py` | `HostRecord`, `PortRecord`, `NormalizedScanResult`, … |
| `results/nmap_xml_parser.py` | Secure streaming parse (`parse_nmap_xml_file` / `_bytes`) |
| `results/ingestor.py` | `ResultsEngine.ingest_nmap_xml` |
| `results/reporter.py` | `render_json_report` / `render_markdown_report` |

## Correlation / dedup

Findings use `compute_canonical_key` over category/subtype/asset/location (e.g. `tcp/80`). Re-scanning the same open port merges evidence without data loss.

## Reporting

Reports surface scan metadata, incomplete-scan banner, evidence ID + SHA-256, host/port/service table, NSE highlights, and findings labeled as tool-observed.
