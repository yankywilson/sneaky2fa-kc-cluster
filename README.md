# Sneaky2FA — Kansas City Operator Cluster

> Independent OSINT analysis of an active Sneaky2FA phishing-as-a-service operator running 117 origin servers from Kansas City, Missouri. The operator uses **aged-domain acquisition** — buying legitimate domains with 9+ years of clean reputation history — to bypass enterprise mail filter reputation systems, in addition to standard disposable-FQDN tradecraft.

**Analysis window**: May 2026
**Kit family**: Sneaky2FA (confirmed by ANY.RUN classifier and URL parameter schema match to Sekoia's January 2025 documentation)
**Operator status**: Active. Anchor infrastructure operational since October 2023.
**Status of this analysis**: Sanitized public release. IOC freshness disclaimer below.

---

## Headline findings

**117 origin servers identified via a single Censys deployment-certificate pivot.** The operator's Webmin admin panels across both NOCIX (AS33387) and WholeSale Internet (AS32097) share a single deployment-cert SHA-256 fingerprint that enumerates the entire cluster in one query.

**Multi-tier hosting architecture.** Five hosts within the cluster run Dovecot in addition to the standard template (`173.208.204.194` through `198`) — these are the operator's credential-exfiltration backend tier, distinct from the AiTM kit-landing tier. Disrupting these 5 hosts severs credential retrieval regardless of how many landing FQDNs the operator rotates.

**Aged-domain acquisition tradecraft.** The operator deploys two distinct strategies for tier-2 lure domains:
- **Fresh registrations** (e.g., `emcoo-usa.com`, registered 2025-10-09) — used where the subdomain naming carries credibility (e.g., `sessionauthfrontend.emcoo-usa.com` mimics a corporate SSO endpoint)
- **Aged-domain acquisitions** (e.g., `digitalscrapbookingfreebies.com`) — 9 years of legitimate cPanel + Let's Encrypt cert history (2016-2025) before operator takeover ~July 2025. Aged domains bypass age-weighted mail-filter reputation systems used by enterprise security stacks

**20-TLD portfolio.** Tier-1 disposable landing FQDNs rotate across `.top`, `.shop`, `.cyou`, `.vu`, `.icu`, `.club`, `.my`, `.click`, `.lol`, `.cfd`, `.pw`, `.sbs`, `.lat`, `.site`, `.xyz`, `.cloud`, `.uno`, `.biz`, and `.beauty`. The operator's naming convention evolved from word-based dictionary names (2023-2024) to pure random 8-character consonant strings (current).

**2+ years operational continuity.** The anchor host (`173.208.194.203`) has been continuously operational since 2023-10-03 per passive DNS records, predating Sneaky2FA's public documentation by Sekoia (January 2025) by 15 months.

**Multi-victim active operation.** Public sandbox detonations reveal the operator's targeting includes UK government, US state health agencies, US municipalities, and US energy sector — not opportunistic consumer phishing.

## Where to start reading

| If you want… | Start here |
|---|---|
| The full technical writeup | [`docs/technical-analysis.md`](docs/technical-analysis.md) |
| How to reproduce the cluster enumeration | [`methodology/pivot-methodology.md`](methodology/pivot-methodology.md) |
| Defender detection rules (Sigma, YARA-L, Suricata, KQL) | [`detections/`](detections/) |
| The IOC lists | [`iocs/`](iocs/) |
| The STIX 2.1 bundle | [`stix/sneaky2fa-kc-cluster.json`](stix/sneaky2fa-kc-cluster.json) |
| Censys / urlscan / ANY.RUN queries | [`queries/`](queries/) |

## Repository contents

```
sneaky2fa-kc-2026/
├── README.md                          ← you are here
├── LICENSE                            ← CC BY 4.0
├── CHANGELOG.md                       ← version history of this analysis
├── docs/
│   ├── technical-analysis.md          ← full writeup (kit attribution, infra, tradecraft)
│   ├── timeline.md                    ← operator activity timeline 2023-2026
│   ├── tradecraft-tier2-domains.md    ← aged-domain acquisition deep dive
│   └── disclosure.md                  ← responsible disclosure history
├── iocs/
│   ├── README.md                      ← IOC freshness and usage guidance
│   ├── origin-ips.csv                 ← 117 origin servers, multi-tier annotated
│   ├── cloudflare-frontends.csv       ← Cloudflare anycast frontends (do not block)
│   ├── tier1-parent-zones.csv         ← disposable landing zones (current window)
│   ├── tier1-historical-zones.csv     ← parent zones from passive DNS (2023-2026)
│   ├── tier2-lure-domains.csv         ← operator-controlled .com lure domains
│   └── kit-file-hashes.csv            ← SHA-256s of kit-served files from sandboxes
├── methodology/
│   ├── pivot-methodology.md           ← reproducible OSINT pivot chain
│   ├── kit-family-attribution.md      ← why this is Sneaky2FA, not Tycoon 2FA
│   └── operator-fingerprint.md        ← templated host stack fingerprint
├── detections/
│   ├── sigma-rules.yml                ← Sigma detection rules
│   ├── yara-l-rules.yml               ← Chronicle YARA-L rules
│   ├── suricata-rules.rules           ← Snort/Suricata signatures
│   └── kql-hunts.md                   ← Microsoft Defender XDR KQL queries
├── queries/
│   ├── censys.md                      ← Censys pivot queries
│   ├── urlscan.md                     ← urlscan.io pivot queries
│   ├── anyrun.md                      ← ANY.RUN TI Lookup queries
│   └── passive-dns.md                 ← passive DNS query patterns
├── stix/
│   └── sneaky2fa-kc-cluster.json      ← STIX 2.1 bundle (operator, infrastructure, indicators)
└── assets/
    └── architecture-diagram.md        ← operator infrastructure topology
```

## IOC freshness disclaimer

The IOCs in this repository represent infrastructure observed during a specific analysis window. **Tier-1 landing FQDNs rotate on 24-72 hour cycles**; expect that list to be stale within days of publication. For current-state operator tracking, re-run the pivots documented in [`methodology/pivot-methodology.md`](methodology/pivot-methodology.md) against fresh Censys / urlscan / passive DNS data.

The most **durable** IOCs are:
- Deployment certificate SHA-256: stable since 2023, valid through 2028
- Credential-exfil tier IPs (`173.208.204.194-198`): newer deployment, stable through analysis window
- Anchor host IP (`173.208.194.203`): stable since October 2023

The most **ephemeral** IOCs are the tier-1 landing FQDNs and tier-2 lure-domain subdomains.

## Confidence levels

| Finding | Confidence | Basis |
|---|---|---|
| Kit family is Sneaky2FA | High | ANY.RUN Suricata classifier + Sekoia URL parameter schema match |
| 117-host cluster membership | High | Single Censys deployment-cert pivot, reproducible |
| Multi-tier architecture | High | Service-stack delta (Dovecot only on 5 hosts) |
| Aged-domain acquisition tradecraft | High | Certificate transparency history shows 9 years of legitimate use before operator takeover |
| 2+ years operational continuity | High | Passive DNS records on anchor host back to 2023-10-03 |
| Operator identity/nationality | Unknown | 0 of 8 ICD-203 attribution axes |
| Operator location | Unknown | Kansas City hosting is procurement choice, not operator location |

## What's NOT in this repository

- **Individual victim names or organizations.** All victim references are generalized to sector descriptors (UK government department, US state health agency, US municipality, US energy company). Named individuals targeted by the kit are not included.
- **Original incident-response data.** Findings are derived only from public OSINT sources (Censys, urlscan, ANY.RUN, certificate transparency, passive DNS, public WHOIS). No proprietary or non-public data is present.
- **Banner-string variations that would burn methodology.** The repo documents the *pattern* of the operator's templated host stack (Webmin on 20000, Postfix on 25/465/587, BIND on 53, Apache+PHP on 80/443) without disclosing specific banner combinations that would let the operator detect this tracking and alter their template.
- **Live phishing URLs in clickable form.** All phishing URLs are defanged.

## Related work

This analysis builds on:

- **Sekoia TDR** — ["Sneaky2FA: An AiTM phishing kit distributed via Telegram"](https://blog.sekoia.io/sneaky2fa-an-aitm-phishing-kit-distributed-via-telegram) (January 2025) — original Sneaky2FA documentation including the operator-side "Sneaky Log" Telegram channel
- **Sekoia TDR** — ["Tycoon 2FA: an in-depth analysis"](https://blog.sekoia.io/tycoon-2fa-an-in-depth-analysis) — Tycoon 2FA kit-family analysis (shares tradecraft with Sneaky2FA)
- **Trend Micro** — ["Tycoon 2FA takedown"](https://trendmicro.com/en_us/research/26/c/tycoon2fa-takedown.html) (March 2026) — disruption pattern reference
- **ANY.RUN** — Suricata classifier rules that provided independent kit-family attribution
- **abuse.ch** — community phishing-feed corroboration via URLhaus and ThreatFox

## License

This analysis is published under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Use, share, and adapt freely — including commercially — with attribution.

## Responsible use

This repository documents real criminal infrastructure for defensive purposes. Do not:

- Interact with the listed phishing URLs in a non-isolated environment
- Submit credentials to any URL listed here
- Use this information to develop or replicate phishing kits
- Engage in active probing of the listed operator infrastructure (passive observation via Censys/urlscan is fine)

## Contact

For corrections, additional findings, or coordination on related infrastructure tracking, open an issue in this repository.

See [`docs/disclosure.md`](docs/disclosure.md) for the responsible-disclosure timeline and which channels were notified prior to public release.

---

*Independent OSINT research. Personal-time work using only publicly available data sources and tools. No commercial or institutional affiliation with any organization referenced. All findings are reproducible from the methodology documented in this repository.*
