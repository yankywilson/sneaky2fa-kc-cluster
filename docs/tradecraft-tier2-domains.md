# Operator Tradecraft: Mixed Tier-2 Lure-Domain Strategy

A focused analysis of the Sneaky2FA Kansas City operator's tier-2 lure-domain acquisition tradecraft. This is the most novel finding in the broader cluster analysis and is documented separately because it generalizes beyond this specific operator — defenders should expect to see this pattern across other AiTM PhaaS operations targeting enterprise.

## The two-track strategy

Phishing-kit operators commonly use disposable domains on cheap TLDs (`.vu`, `.cyou`, `.shop`, etc.) — the tier-1 landing layer. These are cheap, easy to rotate, and acceptable for bulk-volume targeting where individual domain reputation matters less than scale.

For higher-value targets — enterprise email systems with mature security stacks, government departments with mail-filter reputation weighting, organizations using Mimecast/Proofpoint/Microsoft Defender for Office 365 — disposable domains fail. Enterprise mail filters check domain age, registration history, hosting reputation, and SSL/DKIM/SPF setup. Fresh disposable domains get caught at delivery.

This operator addresses the problem by maintaining a **tier-2** layer of credibility lure-host domains, on `.com` TLDs, using **two distinct acquisition strategies**:

1. **Fresh registrations** with credible naming + plausible subdomains
2. **Aged-domain acquisitions** — purchased or hijacked domains with established legitimate cert history

The operator's choice between these strategies appears target-driven, not random. The two known examples illustrate the pattern:

| Aspect | Fresh registration | Aged-domain acquisition |
|---|---|---|
| Domain | `emcoo-usa.com` | `digitalscrapbookingfreebies.com` |
| Registrar | NameSilo | NameCheap |
| Registration / acquisition date | 2025-10-09 (new) | ~July 2025 (operator entry after 9 years legitimate ownership) |
| Privacy WHOIS | PrivacyGuardian.org | Withheld for Privacy ehf (Iceland) |
| Cert authority pre-operator | None (new) | cPanel Inc. + Let's Encrypt R3 (2016-2025) |
| Cert authority operator-era | DigiCert Encryption Everywhere DV | Let's Encrypt R13 |
| Operator subdomain naming | SSO-mimicking (`sessionauthfrontend.`) | Random thematic-unrelated (`beds.`, `footboard.`, `locklear.`, `haushafin.`, `nativems-mfl09093004.`) |
| Observed target | US state government (health agency) | Enterprise / unspecified |
| Estimated cost | ~$10 (registration fee) | $500-5000+ (aged-domain market pricing) |
| Mail-filter reputation advantage | None | 9 years legitimate history |
| Operator role | Plausibility via subdomain naming | Plausibility via domain reputation |

## Why aged-domain acquisition matters for AiTM operations

Enterprise mail filters weight domain age heavily in classification decisions. A fresh `.com` registration triggers reputation penalties across:

- Microsoft Defender for Office 365 (factors in their composite trust score)
- Proofpoint domain-age scoring
- Mimecast targeted-threat URL reputation
- Cisco Talos email/web reputation
- Google Workspace anti-phishing classifiers

Aged domains with established cert history and DNS stability bypass these reputation penalties. A 9-year-old domain with continuous Let's Encrypt + cPanel cert history reads as "small business website" to reputation systems, not "freshly-registered abuse vehicle."

The operator's aged-domain acquisition tradecraft is **specifically tuned to enterprise targeting**. It would be wasted effort against consumer-grade mailboxes where the reputation penalty for fresh domains is lower.

## Cert transparency timeline — `digitalscrapbookingfreebies.com`

The certificate transparency record for this domain tells the entire takeover story.

### Legitimate ownership era (2016 - mid-2025)

Earliest cert observed: **2016-12-15** (cPanel Inc. Certification Authority).

Consistent pattern across 9 years:

- cPanel Inc. ECC Domain Validation Secure Server CA 3 certs for `cpanel.`, `mail.`, `webdisk.`, `webmail.` subdomains — issued every 60-90 days
- Let's Encrypt R3 certs for the apex and `www.` — issued every 90 days
- Subjects always include the same set of cPanel-standard subdomains

This is the textbook signature of a small-business WordPress or hobby blog hosted on a shared cPanel hosting account. The site name matches the cert pattern — `digitalscrapbookingfreebies.com` was probably a legitimate digital scrapbooking blog providing free downloadable scrapbooking assets to its visitors.

The last legitimate-pattern cert was issued **2025-07-01**.

### Transition period (April - December 2025)

The cert pattern changes abruptly:

- **2025-04-17 and 2025-04-18**: GoDaddy Secure Certificate Authority - G2 certs appear. This is a **new certificate authority** — the previous cPanel + Let's Encrypt pattern was issuer-stable for 8+ years. GoDaddy certs require active registrar interaction; their appearance suggests either ownership transfer or hosting migration.
- **2025-07-01**: Last legitimate-pattern Let's Encrypt R10 cert with the original subdomain SANs (`ali.`, `columnyour.`, `graniteby.`, `tired.`)
- **July - December 2025**: Cert activity gap. No new certs issued for 6 months.

This gap is consistent with the domain being **dropped, parked, or held in transition** between owners during this window.

### Operator-era certs (December 2025 onward)

- **2025-12-29**: Two new Let's Encrypt R13 certs issued with operator-deployed subdomains:
  - `beds.digitalscrapbookingfreebies.com`
  - `footboard.digitalscrapbookingfreebies.com`
  - `haushafin.digitalscrapbookingfreebies.com`
  - `locklear.digitalscrapbookingfreebies.com`

The subdomain wordlist is **disconnected from the original brand**. `beds`, `footboard`, and `locklear` are furniture-related terms (Locklear is a furniture-industry surname; `footboard` is bed hardware). `haushafin` appears meaningless.

This suggests the operator staged the domain for a **furniture/e-commerce-themed campaign** that was not observed in publicly-known sandbox detonations. The operator may use different theme wordlists per campaign vertical.

The subdomain naming pattern that was actually observed in active phishing (`nativems-mfl09093004.digitalscrapbookingfreebies.com`) is different from the staged furniture wordlist — using Microsoft-imitating strings (`nativems` ≈ "Native Microsoft 365"). This indicates the operator maintains **multiple campaign themes** on the same aged domain, swapping subdomain naming based on targeted vertical.

## How the operator likely acquired the aged domain

Two pathways are plausible:

### Drop-catch acquisition

The original owner's registration expired (probably for the 2025-07-01 renewal date). The domain dropped from NameCheap and was available for re-registration. A drop-catch service (e.g., DropCatch, Snapnames, GoDaddy Auctions) snapped the domain on behalf of the operator or a domain broker.

Pricing for drop-catch on a 9-year-old `.com` with a hobby-niche history: **$50-500** depending on competition. Reasonable price for the operator given the deliverability advantage gained.

The WHOIS shows "Creation Date: 2025-07-01" — this isn't the original 2016 creation, it's the **most recent registration** after the drop. NameCheap WHOIS typically reports the most-recent registration date, not original-creation, for re-registered domains.

### Account hijack

The original owner's NameCheap account credentials were compromised (credential stuffing, phishing — possibly by Sneaky2FA itself in an earlier campaign), and the operator took over the domain while still active. The 6-month cert gap could indicate the operator was holding the domain inactive while preparing the new campaign infrastructure.

This pathway is less likely given the WHOIS pattern (re-registration date matches drop-catch better) but cannot be ruled out from public evidence alone.

### Implications either way

Whichever pathway: **the original owner is a passive victim**. They lost their domain to the operator and are unlikely to know it's now being used to phish government employees. If they have any remaining online presence (LinkedIn, archive.org records, alternate domain registrations), they may be findable for notification — but this is a low-priority victim notification compared to the targeted employees of the phished organizations.

## Defender takeaways

### Detection-engineering implications

Standard domain-age-weighted classifiers fail against aged-domain acquisitions. To detect this pattern reliably:

1. **Hosting-pattern delta detection**: Monitor for sudden changes in CA issuer or hosting infrastructure on previously-stable domains. The `cPanel + Let's Encrypt` → `GoDaddy` → `Let's Encrypt + new subdomains` pattern in this case would be detectable by a hosting-pattern-stability classifier.

2. **Subdomain wordlist anomaly detection**: When a long-stable domain suddenly issues certs for subdomains thematically disconnected from its established brand, flag for review. `digitalscrapbookingfreebies.com` issuing certs for `beds.`, `footboard.`, `nativems-mfl09093004.` is a high-signal anomaly.

3. **Cert-issuance gap detection**: A 6-month gap in cert renewals on a previously-active domain, followed by new cert issuance, often indicates ownership change. Combine with subdomain-wordlist anomaly for high-confidence operator-takeover detection.

4. **WHOIS-update-date monitoring**: The `Updated Date` field in WHOIS changes when ownership transfers, even when privacy services obscure the new registrant. Bulk WHOIS-update-date monitoring across enterprise-blocklist candidates can surface ownership changes early.

### Threat-intel implications

The pattern documented here is likely not unique to the Sneaky2FA Kansas City operator. Defenders should expect:

- Other AiTM PhaaS operators using aged-domain acquisition for high-value targeting
- Domain brokers / aged-domain marketplaces selling to criminal customers (the supply chain feeding this tradecraft)
- Expansion of this pattern to non-phishing use cases (BEC, ransomware initial access, supply-chain phishing)

CTI teams tracking AiTM kits should add aged-domain-acquisition signal-collection to their methodology, not just track disposable-DGA infrastructure.

### Mitigation implications

For enterprise security teams:

1. **Stop relying primarily on domain-age scoring** for phishing classification. Aged-domain acquisition is now a documented tradecraft; reputation systems weighted heavily on age have a known bypass.

2. **Weight hosting-pattern stability and content-consistency** in URL classifiers. A 9-year-old hobby blog suddenly hosting Microsoft-themed authentication pages is detectable behaviorally even when domain age fails.

3. **Subscribe to certificate transparency monitoring** for both your own domains and well-known operator-active TLDs. CT-log monitoring catches operator-deployed subdomains within hours of issuance.

4. **Don't allow Cloudflare's reputation to launder a domain**. Cloudflare-fronted aged domains still serve operator-controlled origins. Cloudflare's edge SSL provides anonymity, not legitimacy.

## Further reading

- Sekoia's January 2025 Sneaky2FA writeup: `blog.sekoia.io/sneaky2fa-an-aitm-phishing-kit-distributed-via-telegram`
- Aged-domain market overview (academic): search for "expired domain takeover" in IEEE / USENIX security proceedings
- Domain-takeover tradecraft analysis: prior Sekoia and Mandiant publications on domain-shadowing and drop-catch abuse
