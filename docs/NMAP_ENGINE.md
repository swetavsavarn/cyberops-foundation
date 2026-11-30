# Nmap Engine (S1-B)

Typed, deterministic host-local Nmap adapter (`NmapHostAdapter` **2.0.0**).

## Security boundaries

- `shell=False` only; no string-concatenated shells.
- No pre-authorization subprocess probes (`nmap --version`, etc.).
- `additional_args` and unknown keys are rejected.
- NSE values cannot contain `/`, `\`, `..`, whitespace, or shell metacharacters.
- Safe NSE prefix wildcards (`http-*`, `ssl-*`, `smb-*`) are allowed; bare `*` is rejected.
- `intent.policy_method` must be strong enough for computed `risk_tier` (no passive_recon smuggling for active/exploit scans).
- User-supplied output/input paths (`-oN`, `-iL`, `--datadir`, …) are not accepted.
- XML file mode writes only `-oX nmap.xml` relative to the supervisor confined `work/` directory.
- Owner scope authorization, approvals, and rate limits remain authoritative (adapter never bypasses them).

## Scan types

| Type | Flag | Notes |
|------|------|-------|
| Discovery | `-sn` | No port options / NSE / version / OS |
| TCP Connect | `-sT` | Unprivileged |
| TCP SYN / ACK / Window / Maimon / FIN / Null / Xmas | `-sS` … | Privileged |
| UDP | `-sU` | Privileged; may combine with one TCP type via `scan_types` or `udp_scan` |

Invalid combinations (e.g. `-sn` + `-p`, `-sT` + `-sS`) are rejected.

## Profiles (`profile`)

`host_discovery`, `quick_tcp`, `standard_service`, `full_tcp`, `udp_top`, `safe_scripts`, `vuln_assessment`, `firewall_evasion_audit`, `comprehensive_active`.

Profiles expand deterministically; explicit typed fields override profile defaults when valid.

## Risk tiers

| Tier | Typical triggers |
|------|------------------|
| `passive` | `-sn` only |
| `active_safe` | `-sT`, `-sV`, safe/default NSE |
| `active_intrusive` | SYN/UDP/OS, vuln/brute/intrusive NSE, `-f` / source-port / data-length |
| `exploitation` | `exploit` / `dos` NSE categories (incl. `exploit*` / `dos*` wildcards) |

`risk_tier`, `requires_privileges`, `output_mode`, and `profile` are bound into `args_canonical` for digests and audit. `vuln*` / `brute*` / `intrusive*` wildcards classify as `active_intrusive`.

## Output modes

| Mode | Behavior |
|------|----------|
| `normal` | No `-oX` (legacy `-sn`-only default when `output_mode` omitted) |
| `xml_file` | `-oX nmap.xml` in supervisor `work/` (enterprise default) |
| `xml_stdout` | `-oX -` |

## Targets

IPv4, IPv6 (emits `-6`), CIDR in `TargetRef.ip`, hostname, URL hostname. Targets starting with `-` or containing whitespace/metacharacters are rejected.

## Privilege metadata

`requires_privileges=true` for raw TCP types (except `-sT`), `-sU`, `-O`, `-f`, and raw discovery probes (`-PE`/`-PP`/`-PM`/`-PR`).
