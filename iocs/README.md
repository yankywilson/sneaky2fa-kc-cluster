# IOC Inventory — Sneaky2FA Kansas City Operator

Indicators of compromise (IOCs) for the operator cluster documented in this analysis. **Read the freshness disclaimer below before using any of these for blocking decisions.**

## Files

| File | Contents | Freshness |
|---|---|---|
| [`origin-ips.csv`](origin-ips.csv) | 117 operator origin servers with tier annotations | Durable — stable through analysis window |
| [`cloudflare-frontends.csv`](cloudflare-frontends.csv) | Cloudflare anycast IPs observed serving operator FQDNs | **Do not block** — shared with thousands of unrelated tenants |
| [`tier1-parent-zones.csv`](tier1-parent-zones.csv) | Current-window disposable parent zones | Ephemeral — rotates every 24-72 hours |
| [`tier1-historical-zones.csv`](tier1-historical-zones.csv) | Historical parent zones from passive DNS (2023-2026) | Reference only — operator history |
| [`tier2-lure-domains.csv`](tier2-lure-domains.csv) | Operator-controlled `.com` lure domains with subdomain inventory | Moderate freshness — longer-lived than tier-1 |
| [`kit-file-hashes.csv`](kit-file-hashes.csv) | SHA-256 hashes of kit-served files from public sandboxes | Long-lived — kit binary artifacts |

## Freshness disclaimer

**Tier-1 disposable FQDNs rotate every 24-72 hours.** The tier-1 list in this repository will be partially or fully stale within days of publication. Treat tier-1 IOCs as historical reference, not current blocklists.

**Tier-2 lure domains are longer-lived** (months to years) but the operator may rotate them after this publication burns them. Re-check via the methodology in `methodology/pivot-methodology.md` before incorporating into long-term blocklists.

**Origin IPs are durable** but the operator may rotate hosts within their reseller account. Re-running the Censys cert pivot from `queries/censys.md` produces a current-state list.

**The deployment cert SHA-256, the credential-exfil tier IPs, and the rDNS sibling cluster strings are the most durable** elements of this analysis. These have remained stable across the full 2+ year observation window.

## Confidence levels

| IOC type | Confidence | False-positive risk |
|---|---|---|
| Origin IPs from cert pivot | High | Low — Censys cert match is precise |
| Cloudflare frontend IPs | Cluster-attribution low | **Very high if used for blocking** — shared anycast |
| Tier-1 parent zones | High (during observation window) | Low — operator naming pattern is distinctive |
| Tier-2 lure domains | High | Very low — manually verified WHOIS + cert pattern |
| Kit file hashes | High | Low — file hashes from sandbox-captured kit serving |
| Deployment cert SHA-256 | Very high | None — exact cryptographic match |

## How to use these IOCs

### For SOC blocking lists

1. **Block tier-2 lure domains** (`emcoo-usa.com`, `digitalscrapbookingfreebies.com`) at DNS layer — highest-confidence, longer-lived
2. **Block tier-1 parent zones** at DNS layer with regular refreshes from your own pivots — operator-rotation matters here
3. **Do NOT block Cloudflare anycast IPs** — collateral damage to legitimate sites
4. **Do NOT block origin IPs at network layer** unless you also block the upstream Cloudflare frontend domains; otherwise victims may still reach operator FQDNs

### For threat-hunt queries

1. Apply detection rules from `detections/` against your environment for last 90 days
2. Hunt for any process or network event matching operator FQDN patterns
3. Pivot from any hit through your normal IR process

### For takedown coordination

1. Provide the deployment cert SHA-256 to NOCIX/WHSI abuse desks as the primary cluster identifier
2. Provide the credential-exfil tier IPs (`173.208.204.194-198`) as priority disruption targets
3. Provide the tier-2 lure domain WHOIS records to registrar abuse desks (NameSilo, NameCheap)

### For STIX-compatible CTI platforms

Use the STIX 2.1 bundle at `stix/sneaky2fa-kc-cluster.json` for direct ingestion. The bundle includes intrusion-set, malware, indicators, observables, and relationships in standards-compliant format.

## What's NOT in these IOCs

Per the responsible-disclosure framing of this analysis:

- Named individual victims targeted by the kit
- Victim organization tenant identifiers
- Internal IR telemetry (any data not derivable from public OSINT)
- Operator identity attribution (none confirmed from public sources)
- Active-probe-derived data (all IOCs are from passive observation)
