# Changelog

All notable changes to this analysis are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows analyst-research versioning rather than software semver.

## [1.0.0] — 2026-05-14

### Initial public release

First public release of the complete Sneaky2FA Kansas City operator cluster analysis. This release consolidates all findings from a multi-day OSINT investigation into a single sanitized public repository.

#### Added

- Full technical analysis (`docs/technical-analysis.md`) — kit attribution, infrastructure, tradecraft, targeting
- Aged-domain acquisition tradecraft deep-dive (`docs/tradecraft-tier2-domains.md`) — headline finding
- Operator activity timeline (`docs/timeline.md`) — 2023-2026 operator continuity
- Responsible disclosure history (`docs/disclosure.md`)
- Reproducible OSINT pivot methodology (`methodology/pivot-methodology.md`)
- Kit-family attribution evidence chain (`methodology/kit-family-attribution.md`)
- Templated host fingerprint documentation (`methodology/operator-fingerprint.md`)
- IOC CSV inventory across origin IPs, Cloudflare frontends, tier-1 parent zones, tier-1 historical zones, tier-2 lure domains, and kit file hashes
- Sigma, YARA-L (Chronicle), Suricata, and KQL detection rules
- Censys, urlscan, ANY.RUN, and passive DNS query documentation
- STIX 2.1 bundle for CTI platform ingestion
- Architecture topology diagram (`assets/architecture-diagram.md`)

#### Key findings in this release

- 117 origin servers identified via single Censys cert pivot
- Multi-tier architecture (5-host credential-exfil backend tier vs 112-host landing tier)
- Aged-domain acquisition tradecraft documented (`digitalscrapbookingfreebies.com`, 9 years of legitimate history before operator takeover)
- Fresh-registration tradecraft documented (`emcoo-usa.com`)
- 20-TLD portfolio inventory
- 2+ years of operator activity timeline reconstructed from passive DNS
- rDNS sibling-cluster pivots extending operator history backward

#### Sanitization applied

- All individual victim names and identifiers excluded
- Victim references generalized to sector descriptors only (UK government department, US state health agency, US municipality, US energy company, US healthcare SMB)
- Internal incident-response telemetry not included
- Operator-detectable methodology details withheld

#### Known limitations

- Tier-1 disposable FQDNs expected to be partially stale within days of publication
- Operator identity, nationality, and physical location not determined from open-source evidence
- Some 117-host cluster IPs not enumerated in CSV (use Censys query for current complete list)

## Pre-publication notes

This repository supersedes earlier draft analyses that had:

- Initially mis-attributed the kit family as "Tycoon 2FA successor" (corrected to Sneaky2FA based on URL parameter schemas)
- Missed the multi-tier architecture (Dovecot delta was identified in subsequent service-stack analysis)
- Treated `digitalscrapbookingfreebies.com` as a fresh registration (corrected to aged-domain acquisition after certificate transparency review)

Earlier drafts are not preserved; this is the canonical public release.
