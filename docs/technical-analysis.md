# Sneaky2FA Kansas City Cluster — Technical Analysis

## 1. Scope and methodology

This analysis documents an operational Sneaky2FA phishing-as-a-service deployment based in Kansas City, Missouri. The deployment was identified through OSINT research using only publicly available data sources: Censys host search, ANY.RUN sandbox submissions, urlscan.io historical scan database, certificate transparency logs (crt.sh), passive DNS sources, and public WHOIS records.

All findings in this analysis are reproducible from the queries documented in [`methodology/pivot-methodology.md`](../methodology/pivot-methodology.md) and the `queries/` directory. No proprietary, customer-specific, or non-public information is included. Where individual victim emails appeared in public sandbox URLs, they are excluded from this analysis and the IOC inventory — only sector-level descriptors are used.

## 2. Initial sample

A phishing URL was analyzed in mid-May 2026:

```
hxxps://sites.google.com/view/[REDACTED-VICTIM-IDENTIFIER]/home
   ↓ (Google Sites redirect)
hxxps://globlatechronincbountifulharvesthealthfood.sgraphvocics[.]vu/OuTl-FoLdEr-{40-char-base58-token}
```

The lure used Google Sites as an intermediate redirect stage — Google Sites pages are widely trusted by enterprise mail filters and rarely flagged at delivery time, providing the initial click-through. The kit URL is on a `.vu` parent zone with a 12-character nonsense-English subdomain, fronted by Cloudflare anycast (`104.21.17.57`, `172.67.222.176`). The TLS connection used Encrypted Client Hello with outer SNI `cloudflare-ech.com`, defeating SNI-based network-layer detection.

### 2.1 Kill chain

| T+ | Event |
|----|-------|
| 0.0s | Victim clicks lure URL — `sites.google.com/view/[REDACTED]/home` loads in browser |
| 2.6s | Google Sites page redirects to kit URL on `sgraphvocics[.]vu` |
| 9.5s | Browser-fingerprint pre-validation token submitted via `?t={base64-JSON}` |
| 9.6s | Kit returns Microsoft-themed login page templating |
| Variable | Victim enters credentials — AiTM proxy relays to legitimate `login.microsoftonline.com`, captures session cookie |
| Variable | Operator uses captured session cookie to access victim mailbox, bypassing MFA |

Total payload retrieval observed in network capture was approximately 235 KiB down / 28 KiB up, consistent with credential phishing rather than malware delivery. No malicious file download or process injection was observed in process telemetry.

## 3. Kit-family attribution

The deployment is attributed to the **Sneaky2FA kit family** with high confidence based on three corroborating signals.

### 3.1 URL parameter schema match (Sekoia documentation)

Sneaky2FA URLs use two distinctive parameter schemas, both documented by Sekoia TDR in their January 2025 blog post:

```
?link={hex}&tag={hex}&weight={int}&age={unixtime}&brand={chars}&build={semver}&fingerprint={hex}
?space={hex}&map={hex}&layer={int}&projection={chars}&synced={unixtime}&lib={semver}&nonce={hex}
```

Both schemas appear in observed operator URLs across multiple campaigns and target sectors:

```
?link=0bc27a5ea3d3&tag=b3aa45a9e4292994&weight=292879800&age=1778652344
   &brand=mckmhpvce&build=2.13.32&fingerprint=8e635c42601d1b7ae621a30a6eb8615d

?space=195d39db91f312&map=8a1e20f7419f4710de&layer=656771256
   &synced=1778675715&projection=tbtrqb&lib=2.14.46&nonce=175510bc847275ee979cbbb577223ca7
```

These match Sekoia's documented Sneaky2FA URL signature exactly.

### 3.2 ANY.RUN classifier independent attribution

Public sandbox submissions of operator URLs trigger ANY.RUN's commercial Suricata rules:

```
suricataMessage: PHISHING [ANY.RUN] Sneaky2FA related URL pattern observed
suricataMessage: PHISHING [ANY.RUN] Sneaky2FA activity observed related HTTP GET request
suricataMessage: PHISHING [ANY.RUN] Sneaky2FA activity observed related JS
Tags: phishing | sneaky2fa
MITRE: T1566 (Phishing)
```

Multiple distinct submissions trigger these rules consistently, providing third-party classifier attribution independent of URL parameter analysis.

### 3.3 Tradecraft pattern match

| Axis | Sneaky2FA documented | Observed |
|------|----------------------|----------|
| Cloudflare-fronted with ECH | ✓ | ✓ |
| Outlook-themed URL templating | ✓ | ✓ (e.g. `/OuTl-FoLdEr-{token}`) |
| Cheap-TLD parent zones with random naming | ✓ | ✓ (20 TLDs in rotation) |
| Browser-fingerprint pre-validation cloaking token | ✓ | ✓ (`?t={base64-JSON}`) |
| Email-in-URL victim addressing | ✓ | ✓ (base64 and plaintext variants) |

### 3.4 Sneaky2FA vs Tycoon 2FA — why not Tycoon

Sneaky2FA and Tycoon 2FA are operationally distinct kit families with separate operators and infrastructures, but they share substantial AiTM tradecraft. An initial assessment of this cluster as "Tycoon 2FA successor" (following Tycoon's March 2026 takedown by Europol/Microsoft DCU/Trend Micro) was revised based on the more specific URL parameter schema match to Sekoia's January 2025 Sneaky2FA documentation. The schemas observed are documented Sneaky2FA signatures, not Tycoon 2FA. ANY.RUN's classifier independently labels these URLs `sneaky2fa`, not `tycoon2fa`.

Tradecraft overlap means defenders should expect occasional cross-classification — but the attribution evidence here is clear.

## 4. Infrastructure — 117 origin servers

The operator runs **117 origin servers** distributed across two ASNs in Kansas City, Missouri:

- **NOCIX (AS33387)**: 57 hosts
- **WholeSale Internet (AS32097)**: 60 hosts

Both ASNs are bare-metal/VPS resellers based in the Kansas City metro area. The operator likely uses both for procurement diversification — if one provider suspends accounts en masse, the other tier remains operational.

### 4.1 The cert pivot — single query enumerates the full cluster

A single Censys query enumerates the entire operator cluster. Every operator host runs Webmin (MiniServ) on port 20000 with a self-signed deployment certificate sharing this fingerprint:

```
SHA-256: a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067
Subject: CN=*.a4-localhostfour.com
         emailAddress=localhostfour@s208396.wholesaleinternet.net
Validity: 2023-05-09 to 2028-05-07
```

The cert appears to be a provisioning artifact from the upstream hosting reseller — likely copied onto every server during operator account setup, persisting for 5 years.

```
Censys query:
host.services.cert.fingerprint_sha256:
  "a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067"
```

Wider query catches deployment-cert variants where the operator may have used a different reseller subaccount:

```
host.services.cert.parsed.subject.email_address=~
  "localhostfour@s\d+\.wholesaleinternet\.net"
```

Returns the same 117-host set with three deployment-cert variants (`s208396`, `s208161`, `s224822` subaccount prefixes). The cert pivot is the highest-value single query in the entire methodology.

### 4.2 Templated host fingerprint

Each operator host runs an identical templated stack:

| Port | Service | Role |
|------|---------|------|
| 22 (randomized high port) | OpenSSH 8.0 | Operator management; HASSH `686e20b21417c07a18d6311d1e29dacb` (stock RHEL8) |
| 25, 465, 587 | Postfix | Outbound lure mailer |
| 53 | ISC BIND 9.11 | Authoritative DNS for operator zones |
| 80, 443 | Apache 2.4 + PHP 7.4.33 | Phishing kit landing pages |
| 20000 | Webmin/Usermin MiniServ/1.861 | Operator admin panel |

The combination of these specific software versions in this specific port configuration is the operator's full fingerprint. The cert pivot alone is sufficient for enumeration; the service template provides independent verification that a candidate host is operator-controlled and not a coincidental cert match on a legitimate WHSI/NOCIX customer.

### 4.3 Multi-tier architecture

Five hosts within the cluster present a distinguishing additional signal: they run **Dovecot** (POP3 on 110/995, IMAP on 143/993) in addition to the standard template:

```
173.208.204.194  (Dovecot backend)
173.208.204.195  (Dovecot backend)
173.208.204.196  (Dovecot backend)
173.208.204.197  (Dovecot backend)
173.208.204.198  (Dovecot backend)
```

These hosts form a **credential-exfiltration backend tier** distinct from the AiTM kit-landing tier. Captured credentials and session cookies from the landing tier are likely exfiltrated to these dedicated IMAP-accessible backends for operator retrieval.

Two further distinguishing properties of the backend tier:

- **Single FQDN binding per host** (e.g., `xzy.hbfsojlo.cyou` → `173.208.204.198`) versus the landing tier's hundreds of rotating FQDNs
- **Newer BIND build** (`9.11.36-RedHat-9.11.36-16.el8_10.6`) versus the landing tier's older `el8_8.1`, consistent with the backend tier being a more recent operational addition

Passive DNS records show one of these IPs (`173.208.204.198`) was the legitimate `clipartmax.com` host from 2021, went dormant until late 2021, then was stood up by the operator in early March 2026 as backend infrastructure. The operator is **rebuilding their architecture** with separate credential-aggregation tier, not just adding more landing hosts.

**Implication for disruption**: targeting these 5 backend hosts severs credential retrieval regardless of how many landing FQDNs the operator rotates. This is a higher-leverage takedown target than the 112 landing hosts.

### 4.4 Operational continuity — 2+ years

The anchor host (`173.208.194.203`) has been continuously operational since **2023-10-03** per passive DNS records, hosting 100+ distinct operator FQDNs across the observation window. This predates Sneaky2FA's public documentation by Sekoia (January 2025) by 15 months.

Two interpretations are possible:

1. The operator was an early Sneaky2FA subscriber (or co-developer) before public attribution
2. The operator ran parallel infrastructure under previous kit families and adopted Sneaky2FA when it became available

Either way, this is a long-running professional operator, not a fresh subscriber to a kit.

The anchor host's historical FQDNs reveal a **naming-convention evolution**:

- **2023-2024**: word-based dictionary names — `ktempowig.top`, `oniongrrq.top`, `picword.top`, `cxjcolony.top`, `cdaquit.top`
- **2024-2025**: transitional period with mixed conventions
- **2025-2026**: pure random 8-character consonant strings — modern DGA-style

The evolution toward unmemorable, untyposquattable names is consistent with operator OpSec maturation over time.

## 5. FQDN portfolio

The operator employs a **two-tier FQDN strategy**.

### 5.1 Tier 1 — Disposable kit landing FQDNs

Tier-1 parent zones are typically 8-character random consonant strings on cheap TLDs, rotated every 24-72 hours per campaign. **20 TLDs** are observed across the operator's portfolio:

```
.top   .shop  .cyou  .vu    .icu
.club  .my    .click .lol   .cfd
.pw    .sbs   .lat   .site  .xyz
.cloud .uno   .biz   .beauty
```

Total parent-zone count across all observation windows: 200+. See [`iocs/tier1-historical-zones.csv`](../iocs/tier1-historical-zones.csv) for the timeline-ordered inventory.

The disposable nature of tier-1 means **any specific tier-1 IOC list will be stale within days**. The value of the historical list is documenting the operator's naming patterns and TLD preferences, not as a current blocklist.

### 5.2 Tier 2 — Credibility lure-host domains

Tier-2 domains are `.com` registrations used for higher-value targeting. The operator employs **two distinct acquisition strategies**:

#### Aged-domain acquisition — `digitalscrapbookingfreebies.com`

Certificate transparency records show this domain had **9 years of continuous legitimate cPanel-hosted history (2016-2025)**:

- cPanel Inc. certs for `cpanel.`, `mail.`, `webdisk.`, `webmail.` subdomains
- Let's Encrypt R3 certs for the apex and `www.`
- Consistent cPanel hosting pattern throughout

In July 2025, the cert pattern changes abruptly:

- GoDaddy certs appear, replacing the cPanel pattern (April 2025)
- Last legitimate-pattern Let's Encrypt cert (July 2025)
- Three-month gap in cert activity
- New Let's Encrypt certs in December 2025 with operator-specific subdomain names having no thematic connection to the original digital-scrapbooking brand:

```
beds.digitalscrapbookingfreebies.com
footboard.digitalscrapbookingfreebies.com
haushafin.digitalscrapbookingfreebies.com
locklear.digitalscrapbookingfreebies.com
nativems-mfl09093004.digitalscrapbookingfreebies.com
```

The pattern suggests either:

1. The original owner let the domain expire and the operator acquired it via drop-catch, or
2. The original owner's registrar account was compromised and the domain hijacked

Either way, the domain entered operator control in mid-2025 with its 9-year legitimate reputation intact — the deliverability advantage the operator is paying for.

The subdomain wordlist (`beds`, `footboard`, `locklear` — furniture-themed; plus `haushafin` which appears meaningless) suggests an unused furniture/e-commerce-themed campaign was staged but not deployed against observed targets.

#### Fresh registration — `emcoo-usa.com`

WHOIS shows NameSilo registration on 2025-10-09 with PrivacyGuardian privacy service. First DigiCert Encryption Everywhere DV cert issued 2025-10-10 (one day post-registration). No pre-2025 cert history. Only the apex and one subdomain are observed:

```
sessionauthfrontend.emcoo-usa.com
```

The subdomain mimics a corporate SSO redirect endpoint — a fresh registration with a plausible-sounding name and an SSO-themed subdomain is sufficient for low-cost campaigns where target context provides credibility.

#### Shared Cloudflare account

Both tier-2 domains use the same Cloudflare Free-tier nameserver pair:

```
collins.ns.cloudflare.com
luke.ns.cloudflare.com
```

This indicates they're managed under the same Cloudflare account. Other operator-controlled tier-2 domains would likely share this NS pair (subject to Cloudflare's account-to-NS-pair hashing, which is many-to-one — the NS pair alone is not a strong-enough cluster identifier without additional filters).

### 5.3 Operational interpretation

The operator selects acquisition strategy based on target sensitivity:

- **Aged domains** for enterprise / government mail-filter bypass (`digitalscrapbookingfreebies.com` deployed with random subdomains where domain reputation does the work)
- **Fresh registrations** for opportunistic targeting where the subdomain naming carries the credibility load (`sessionauthfrontend.emcoo-usa.com` for high-value gov targets where the SSO-mimicking subdomain provides plausibility)

This is more sophisticated than typical PhaaS subscribers who use fresh disposable domains across all campaigns. It indicates the operator either acquires aged domains directly (drop-catch services, brokered purchases) or has access to a domain-acquisition service that does this on their behalf.

## 6. Sibling cluster identification via rDNS

Three rDNS strings on operator IPs serve as durable cluster identifiers:

```
173.208.155.123  → nationaired.com
192.187.101.243  → grolstackkill.com
69.197.191.91    → headwaystate.com
```

These rDNS names appear unrelated to the kit hostnames but are operator-attributable identifiers (likely artifacts from earlier operator deployments or hosting reseller account naming).

Pivoting on each rDNS name in urlscan reveals **121 additional historical parent zones**, predominantly on the `.top` TLD — extending the operator's documented FQDN portfolio backward by 2-3 years and adding `.top` as a significant 14th TLD that wasn't visible in initial Censys host queries.

| rDNS string | urlscan submissions | TLD distribution |
|---|---|---|
| `nationaired.com` | 53 | `.top` dominant, some `.shop` |
| `grolstackkill.com` | 100+ (156 total) | `.top` dominant |
| `headwaystate.com` | 22 | `.top` dominant |

This pivot is reproducible by anyone with a free urlscan account using the queries documented in [`queries/urlscan.md`](../queries/urlscan.md).

## 7. Cloudflare frontend behavior

The operator's tier-1 FQDNs resolve through Cloudflare's anycast network. Observed frontend IPs include:

```
IPv4:
  104.21.17.57
  172.67.222.176
  188.114.96.3
  188.114.97.3
  188.114.96.11
  188.114.97.11

IPv6:
  2606:4700:3030::ac43:814c
  2606:4700:3034::6815:28f
```

The anchor host's FQDN (`nwfi.bkwbuhte.vu`) maps to 18 distinct Cloudflare edge IPs during the analysis window, versus 1-5 for any other operator FQDN. This suggests the anchor serves as a central auth/API endpoint receiving traffic across the operator's full edge POP coverage.

**These Cloudflare frontend IPs are NOT actionable blocklist entries.** Cloudflare assigns these IPs across hundreds of unrelated tenants. Blocking them at L3 will cause collateral damage to legitimate sites. Block at the FQDN or domain layer instead.

## 8. ANY.RUN ecosystem context

ANY.RUN's TI Lookup tool supports URL parameter searches across all submitted sandbox tasks. Searching the Sneaky2FA URL parameter schemas returned the **global Sneaky2FA ecosystem** during the analysis window:

- **341 domains** classified as Sneaky2FA-related
- **603 IPs** seen serving Sneaky2FA URLs
- **48 distinct URLs** in 60 sandbox detonations
- **17 network-threat fires** on Sneaky2FA URL patterns

This is the broader Sneaky2FA subscriber base — not just the Kansas City operator. The Kansas City cluster is one tenant within this ecosystem. Filtering the 341-domain ecosystem set by:

- IP overlap with the 117-host Kansas City inventory
- FQDN parent-zone overlap with operator zones
- Cert SHA-256 overlap with the operator deployment cert

isolates the Kansas City operator's portion from other Sneaky2FA subscribers. Defenders should distinguish between IOCs that apply to **all Sneaky2FA operations** (kit-family IOCs — URL parameter schemas, JavaScript artifacts) and IOCs that apply only to **this operator** (origin IPs, deployment cert SHA-256, anchor host).

## 9. Targeting

Public sandbox submissions (ANY.RUN, urlscan) of operator URLs reveal targeting across sectors:

| Sector | Geography | Evidence |
|---|---|---|
| Government — foreign affairs ministry | UK | URL parameter encoded victim email at `.gov.uk` |
| State health agency | US | URL parameter encoded victim email at `.state.[us-state].us` |
| Municipal government | US | URL parameter encoded victim email at `[city].org` |
| Energy sector enterprise | US | URL parameter encoded victim email at energy company domain |
| Healthcare-adjacent SMB | US | Sample-origin investigation (anonymized in this analysis) |
| Mimecast-protected enterprise | Unknown | Mimecast URL-rewrite presence in detonation |

The combination of:

- **Government and critical-infrastructure targets**
- **Mimecast URL-rewrite presence** (enterprise mail security)
- **Aged-domain acquisition tradecraft** (enterprise mail-filter bypass)

…indicates **targeted enterprise phishing**, not bulk consumer phishing. The operator selects targets deliberately.

## 10. Operator identity

**Operator identity, nationality, and physical location were not determined from open-source evidence** (0 of 8 ICD-203 attribution axes confirmable).

Negative findings:

- Hosting WHOIS registrant names observed are reseller-stamped placeholder identities without operator-attributable signal
- Privacy WHOIS services (PrivacyGuardian.org, Withheld for Privacy ehf) protect tier-2 domain registrant identity
- No operator-attributable strings, language artifacts, timestamps, or identity leaks were observed in kit-served content or HTTP response headers
- No HUMINT, criminal-market intelligence, or law-enforcement-shared information is included in this open-source analysis

The Kansas City hosting choice reflects operator procurement preference (cheap bare-metal VPS providers tolerant of bulletproof-adjacent customers) and **does not imply operator location**. The operator's working hours, language, and nationality remain unknown from public sources.

## 11. Detection and disruption guidance

### 11.1 For SOC teams

Detection recommendations:

1. **Suricata / Snort**: Deploy Sneaky2FA URL parameter schema rules from [`detections/suricata-rules.rules`](../detections/suricata-rules.rules). The two parameter schemas (`?link=*&tag=*&weight=*&age=*&brand=*&fingerprint=*` and `?space=*&map=*&layer=*&projection=*&nonce=*`) are high-confidence kit-family signatures.

2. **Sigma**: Deploy detection rules from [`detections/sigma-rules.yml`](../detections/sigma-rules.yml) into SIEM. The URL parameter schema rule is the highest-confidence detection.

3. **DNS-layer blocking**: Block the tier-2 lure domains documented in [`iocs/tier2-lure-domains.csv`](../iocs/tier2-lure-domains.csv) at DNS layer. These are higher-confidence and longer-lived than tier-1 disposable FQDNs.

4. **Microsoft Defender XDR**: Deploy KQL hunts from [`detections/kql-hunts.md`](../detections/kql-hunts.md).

5. **Mailbox-side detection**: Token-replay anomalies (session originating from anomalous IP within minutes of an AiTM URL click) catch successful AiTM compromises regardless of URL blocking. This is the most reliable detection layer for high-value tenants.

### 11.2 For takedown teams

Higher-value disruption targets, ranked by operator impact:

1. **Credential-exfil backend tier** (`173.208.204.194-198`) — disrupting these 5 hosts severs the operator's credential retrieval pathway. The most efficient takedown target.

2. **Anchor host** (`173.208.194.203`) — 2+ years of continuous operation; likely central to operator coordination.

3. **Tier-2 lure domains** (`digitalscrapbookingfreebies.com`, `emcoo-usa.com`) — affect operator's enterprise-targeting credibility. These are the operator's investment in tradecraft; replacement is non-trivial.

4. **Deployment cert** (`a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067`) — coordinating with NOCIX/WHSI to revoke and re-issue would force operator template rebuild across all 117 hosts.

### 11.3 For policy/legal teams

The operator's infrastructure is entirely US-jurisdiction (Kansas City, Missouri). NOCIX and WholeSale Internet are US entities subject to US legal process without MLAT requirements. The operator's tier-2 domains are registered through US-based registrars (NameSilo HQ Arizona, NameCheap HQ Arizona) with WHOIS privacy services that may be compelled to disclose registrant identity under US legal process.

This matches the disruption pattern Microsoft DCU used successfully against the Tycoon 2FA operator in March 2026 — civil action against US-jurisdiction infrastructure with named victim entities.

## 12. Confidence summary

| Finding | Confidence | Reproducibility |
|---|---|---|
| Kit family is Sneaky2FA | High | ANY.RUN classifier + URL parameter schema |
| 117-host cluster membership | High | Single Censys cert pivot |
| Multi-tier architecture | High | Service-stack delta (Dovecot only on 5 hosts) |
| Aged-domain acquisition tradecraft (`digitalscrapbookingfreebies.com`) | High | Cert transparency history, 9 years |
| Fresh-registration pattern (`emcoo-usa.com`) | High | WHOIS + cert transparency |
| 2+ years operational continuity | High | Passive DNS on anchor host |
| Multi-victim active targeting | High | Public sandbox submissions |
| 20-TLD portfolio | High | Combined Censys + passive DNS + urlscan history |
| Targeting sophistication tier (enterprise/gov) | Medium-high | Mimecast presence + aged-domain tradecraft + observed targets |
| Operator identity/nationality | Unknown | 0 of 8 ICD-203 axes |
| Operator physical location | Unknown | Hosting location is procurement, not residence |
| Single-operator vs subscriber-of-shared-infrastructure | Medium | Cluster homogeneity favors single-operator interpretation |

## 13. Related work and acknowledgments

This analysis builds on:

- **Sekoia TDR** — "Sneaky2FA: An AiTM phishing kit distributed via Telegram" (January 2025): `blog.sekoia.io/sneaky2fa-an-aitm-phishing-kit-distributed-via-telegram` — the original Sneaky2FA documentation
- **Sekoia TDR** — "Tycoon 2FA: an in-depth analysis": `blog.sekoia.io/tycoon-2fa-an-in-depth-analysis` — Tycoon 2FA kit-family analysis (shares tradecraft with Sneaky2FA)
- **Trend Micro** — "Tycoon 2FA takedown" (March 2026): `trendmicro.com/en_us/research/26/c/tycoon2fa-takedown.html` — disruption pattern reference
- **Bridewell** — methodology approaches for AiTM PhaaS cluster tracking
- **ANY.RUN** — Suricata classifier rules providing independent kit-family attribution
- **abuse.ch** — phishing-feed corroboration via URLhaus and ThreatFox

## 14. Disclosure history

See [`docs/disclosure.md`](disclosure.md) for the full responsible-disclosure timeline including which channels were notified prior to public release.

---

*Independent OSINT research. Personal-time work using only publicly available data sources and tools. No commercial or institutional affiliation with any organization referenced. All findings are reproducible from the methodology documented in this repository.*
