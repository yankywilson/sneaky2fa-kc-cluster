# Methodology — Pivoting on the Sneaky2FA Kansas City Operator

This document describes the reproducible OSINT pivot patterns used to enumerate the Sneaky2FA Kansas City operator's infrastructure. Every pivot can be reproduced with free or freemium tools.

## Pivot chain summary

```
Single phishing URL (or sandbox detonation classified as Sneaky2FA)
    ↓ (URL parameter schema analysis → Sekoia documentation match)
Kit-family attribution: Sneaky2FA
    ↓ (Cloudflare frontend resolution + historical DNS-A records pre-Cloudflare-proxy)
Origin IP candidate (NOCIX or WholeSale Internet, Kansas City)
    ↓ (Censys host detail on origin IP → identify Webmin deployment cert)
Deployment certificate SHA-256
    ↓ (Censys cert SHA-256 pivot)
117-host cluster — ALL operator origin servers in a single query
    ↓ (Per-host service-stack analysis)
Multi-tier architecture identified (Dovecot delta → credential-exfil backend tier)
    ↓ (Per-host passive DNS / Censys forward DNS)
Operator FQDN inventory across 20 cheap TLDs
    ↓ (rDNS string analysis on operator IPs)
Sibling cluster identifiers (nationaired.com, grolstackkill.com, headwaystate.com)
    ↓ (urlscan pivot on rDNS strings)
121 additional historical parent zones extending 2+ years backward
    ↓ (Certificate transparency analysis on tier-2 .com domains)
Aged-domain acquisition tradecraft documented
```

## Pivot 1 — Kit-family attribution by URL parameter schema

Sneaky2FA kit URLs use two distinctive parameter schemas (per Sekoia, January 2025):

```
?link={hex}&tag={hex}&weight={int}&age={unixtime}&brand={chars}&build={semver}&fingerprint={hex}
?space={hex}&map={hex}&layer={int}&projection={chars}&synced={unixtime}&lib={semver}&nonce={hex}
```

Any defender observing these parameter patterns in proxy logs should investigate as suspected Sneaky2FA AiTM phishing.

**Free-tier corroboration**: ANY.RUN's Suricata rules fire on these patterns with the message `PHISHING [ANY.RUN] Sneaky2FA related URL pattern observed`. Submitting a candidate URL to ANY.RUN (or finding an existing detonation via ANY.RUN TI Lookup) provides independent third-party classifier attribution.

## Pivot 2 — Frontend resolution to origin IPs

Tier-1 operator FQDNs resolve through Cloudflare anycast (AS13335). Direct frontend IPs are shared across hundreds of unrelated tenants and are not actionable IOCs by themselves.

The pivot from frontend to origin requires **historical DNS-A records from before the operator placed the FQDN behind Cloudflare proxy**. Passive DNS sources (Hunt.io, SecurityTrails, PassiveTotal, DNSDB, urlscan historical scans) often capture the brief DNS-leak window during operator deployment, before Cloudflare's orange-cloud proxy is enabled.

For this cluster, the operator's pre-Cloudflare origin IPs are in NOCIX (AS33387) and WholeSale Internet (AS32097) ranges in Kansas City, MO. Once a single origin IP is identified, proceed to Pivot 3.

## Pivot 3 — Origin host → deployment cert

Query Censys for full service detail on a single confirmed origin IP. The operator's hosts run a templated stack:

| Port | Service |
|---|---|
| 22 (randomized high port) | OpenSSH 8.0 |
| 25, 465, 587 | Postfix |
| 53 | ISC BIND 9.11 |
| 80, 443 | Apache 2.4 + PHP 7.4.33 |
| 20000 | Webmin/Usermin MiniServ/1.861 |

The Webmin instance on port 20000 presents a distinctive self-signed deployment certificate. Note its SHA-256:

```
SHA-256: a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067
Subject: CN=*.a4-localhostfour.com
         emailAddress=localhostfour@s208396.wholesaleinternet.net
Validity: 2023-05-09 to 2028-05-07
```

This cert appears to be a provisioning artifact from the upstream hosting reseller — likely copied onto every server during operator account setup, persisting for 5 years. The cert is the operator's highest-value cluster identifier.

## Pivot 4 — Cert SHA-256 → full cluster enumeration

Single Censys query enumerates all 117 operator hosts:

```
host.services.cert.fingerprint_sha256:
  "a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067"
```

This is the most reproducible single query in the methodology. As long as the operator keeps using this hosting reseller's provisioning template, the cert pivot enumerates the full cluster.

Wider query catches deployment-cert variants where the operator may have used different reseller subaccounts:

```
host.services.cert.parsed.subject.email_address=~
  "localhostfour@s\d+\.wholesaleinternet\.net"
```

Returns the 117-host set with three deployment-cert SHA-256 variants observed (`s208396`, `s208161`, `s224822` subaccount prefixes).

## Pivot 5 — Service-template verification

Sanity-check that a candidate host matches the full operator template (not a coincidental cert match):

```
ip: <candidate_ip>
AND services.port: 25
AND services.port: 53
AND services.port: 587
AND services.port: 443
AND services.port: 20000
AND services.software.product: "Webmin"
AND services.software.product: "Postfix"
AND services.software.product: "BIND"
```

A host that matches the cert pivot but NOT this full service template is probably a false positive (legitimate WHSI/NOCIX customer that happened to receive a similar deployment cert from a different campaign on the same reseller subaccount).

## Pivot 6 — Multi-tier identification via service delta

Within the 117-host cluster, identify the credential-exfiltration backend tier (5 hosts running Dovecot):

```
host.services.cert.fingerprint_sha256:
  "a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067"
AND services.software.product: "Dovecot"
```

Returns hosts `173.208.204.194` through `173.208.204.198`. These also have BIND build delta from the landing tier (newer `el8_10` vs older `el8_8`), consistent with more recent deployment.

**Generalizable technique**: within a cluster identified by a template-fingerprint pivot, look for **service-stack deltas** that identify tier boundaries. Operators rarely run perfectly homogeneous infrastructure — credential aggregators, C2 nodes, and staging hosts almost always have distinguishing service signatures.

## Pivot 7 — rDNS string clustering for sibling-cluster identification

Operator IPs frequently have rDNS strings that look unrelated to the kit hostname. For this cluster:

```
173.208.155.123  → nationaired.com
192.187.101.243  → grolstackkill.com
69.197.191.91    → headwaystate.com
```

These rDNS names are not random — they're operator-attributable identifiers (likely artifacts from earlier operator deployments or hosting reseller account naming). Pivoting on each rDNS name in urlscan returns hundreds of historical operator FQDN submissions:

```
urlscan: domain:nationaired.com      → 53 results
urlscan: domain:grolstackkill.com    → 156 results (100 visible on free tier)
urlscan: domain:headwaystate.com     → 22 results
```

This extends the operator's documented FQDN portfolio backward by 2+ years and reveals **previously-unknown operator parent zones on `.top` TLD** that don't appear in current-window observations.

## Pivot 8 — Certificate transparency for tier-2 domain analysis

The operator's tier-2 `.com` lure domains have observable certificate transparency footprints. Two distinct patterns are observable:

### Pattern A — Aged-domain acquisition

```
https://crt.sh/?Identity=digitalscrapbookingfreebies.com
```

Returns ~70 certs over 9+ years (2016 onward):

- 2016-2025: Continuous legitimate cPanel + Let's Encrypt cert pattern
- April-July 2025: Transition period (GoDaddy certs appear, original pattern stops)
- December 2025 onward: Operator-deployed subdomain certs with thematically-unrelated naming

This cert-history pattern is the signature of **operator takeover of an aged legitimate domain** — high-value tradecraft for enterprise mail-filter bypass.

### Pattern B — Fresh registration

```
https://crt.sh/?Identity=emcoo-usa.com
```

Returns 6 certs over 6 months, all DigiCert Encryption Everywhere DV, bare-domain only:

- 2025-10-10: First cert (day after WHOIS creation 2025-10-09)
- 90-day renewal cycle through analysis date

No pre-2025 history. Fresh-registration tradecraft for opportunistic targeting where subdomain naming carries the credibility load.

## Pivot 9 — ANY.RUN ecosystem pivot

ANY.RUN's TI Lookup tool supports URL parameter searches across all submitted sandbox tasks. Searching:

```
url:"?link=*&tag=*&weight=*&age=*&brand=*&fingerprint=*"
  OR url:"?space=*&map=*&layer=*&projection=*&nonce=*"
```

Returns the **global Sneaky2FA ecosystem** — during analysis window: 341 distinct domains and 603 distinct IPs across 60 sandbox detonations. The Kansas City cluster is one tenant within this ecosystem; other Sneaky2FA subscribers / operators have their own clusters.

Filter the 341-domain result set by:

- IP overlap with the 117-host Kansas City cluster's IPs
- FQDN naming pattern overlap with operator zones
- Cert SHA-256 overlap with operator deployment cert

to isolate the Kansas City operator's portion from other Sneaky2FA subscribers.

## What this methodology costs

All pivots above are reproducible with **free or freemium tools**:

| Tool | Tier needed | Purpose |
|---|---|---|
| Censys | Free | Cert pivots, service-stack verification |
| urlscan.io | Free | rDNS pivots, FQDN history |
| crt.sh | Free, unlimited | Certificate transparency for tier-2 analysis |
| ANY.RUN | Free TI Lookup tier | Kit-pattern queries, ecosystem context |
| abuse.ch ThreatFox/URLhaus | Free | Community IOC corroboration |
| Hurricane Electric BGP | Free | Reverse-NS and AS lookup |
| Hunt.io | Freemium | Passive DNS resolution history |

Paid tiers (DomainTools Iris, SilentPush enterprise, Microsoft Defender Threat Intelligence) provide depth and result-set filtering that accelerate the work but are not required for the core methodology.

## Operational caveats

1. **The cert pivot burns fast once published.** The deployment cert SHA-256 documented here can be revoked and re-issued in days once the operator becomes aware. Future cluster enumeration would require re-deriving the new cert fingerprint by following Pivot 3 (origin host fingerprint → new cert) from a fresh kit detonation.

2. **rDNS strings can be changed** if the operator updates hosting reseller PTR records. The three sibling-cluster identifiers documented here may go stale.

3. **Tier-2 domain attribution requires manual review.** Cert transparency patterns are interpretable signal, not automated classification. Each candidate aged-domain or fresh-registration tier-2 domain requires human review against the operator's known infrastructure footprint before being added as a confirmed IOC.

4. **Cloudflare frontend pivots are intentionally weak.** Cloudflare shares anycast IPs across millions of tenants by design. The Cloudflare NS pair (`collins.ns.cloudflare.com` + `luke.ns.cloudflare.com`) is shared across hundreds of thousands of accounts. Cloudflare-level pivots are not exploitable for clustering without combining with at least one stronger pivot (cert SHA-256, deployment-email pattern, rDNS string).

5. **Do not actively probe operator hosts.** All pivots above are passive (Censys data, urlscan submissions, passive DNS, public WHOIS, certificate transparency logs). Active scanning or probing alerts the operator and may trigger faster infrastructure rotation. The investigation can be conducted entirely passively.

## When pivots fail

If the cert pivot returns zero results, the operator has rotated their deployment cert. To re-derive:

1. Get a fresh phishing URL (sample from public sandbox detonations of `sneaky2fa`-tagged URLs)
2. Resolve through Cloudflare to find a current origin IP via passive DNS
3. Query Censys for the new origin host's Webmin cert
4. Use the new cert SHA-256 for cluster enumeration

If the operator changes the hosting provider entirely (out of NOCIX/WHSI), the methodology still works but the host details and ASN signatures will change. The kit family is Sneaky2FA regardless of which provider hosts the operator's infrastructure; tier-1 disposable FQDNs, the URL parameter schemas, and the ANY.RUN classifier remain valid attribution signals.

If passive DNS shows no origin IP (operator has improved OpSec), the cluster must be enumerated through alternative pivots: tier-2 domain WHOIS analysis, ANY.RUN kit-classifier IP collection, or community-shared IOCs from abuse.ch.
