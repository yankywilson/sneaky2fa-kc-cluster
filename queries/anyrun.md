# ANY.RUN Queries — Sneaky2FA Kansas City Cluster

ANY.RUN provides two relevant capabilities for this analysis:

1. **Public sandbox detonations** — historical submissions of operator URLs by researchers and victims, available for free browsing
2. **TI Lookup** — queryable threat intelligence database covering URL parameters, IPs, file hashes, network threats (free tier with limited queries per day; paid tiers for higher volume)

## TI Lookup queries

### Sneaky2FA URL parameter schemas

The two distinctive Sneaky2FA URL parameter schemas:

```
url:"?link=*&tag=*&weight=*&age=*&brand=*&fingerprint=*"
```

```
url:"?space=*&map=*&layer=*&projection=*&nonce=*"
```

During this analysis window the combined query returned the **global Sneaky2FA ecosystem**: 341 domains, 603 IPs, 48 distinct URLs across 60 sandbox detonations.

### Operator URL patterns

```
url:"/OuTl-FoLdEr-"
```

Returns Outlook-themed kit URLs across multiple Sneaky2FA subscribers. Filter results by ASN (33387 NOCIX or 32097 WHSI) for Kansas City cluster specifically.

### Operator FQDN parents

```
domain:digitalscrapbookingfreebies.com
domain:emcoo-usa.com
```

Returns sandbox detonations of tier-2 lure domain URLs.

### Operator origin IPs

```
ip:173.208.204.198
ip:173.208.194.203
```

Returns sandbox detonations where these IPs appeared in network traffic.

### Suricata classifier tag

```
threatName:"sneaky2fa"
```

Returns all submissions classified by ANY.RUN's Suricata rules as Sneaky2FA. Third-party classifier attribution is highly reliable.

## Public sandbox browsing

ANY.RUN's public submission archive can be searched at `https://app.any.run/submissions` without an account:

- Search by URL or domain — finds detonations of specific operator FQDNs
- Search by tag `sneaky2fa` — finds all classified submissions
- Filter by ASN, country, or file hash for narrower results

## Operator-specific filters

To isolate the Kansas City operator from the broader Sneaky2FA ecosystem (341 domains, 603 IPs in global classifier hits during analysis window):

1. **Filter by ASN**: AS33387 (NOCIX) or AS32097 (WholeSale Internet)
2. **Filter by location**: Kansas City, MO
3. **Cross-reference with cert SHA-256**: only IPs that match `a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067` on Censys belong to this operator

After filtering, the Kansas City cluster's portion of the ANY.RUN-classified ecosystem represents one of several Sneaky2FA operator clusters globally — the methodology applies to all of them, but the specific IOCs in this repo apply only to the Kansas City operator.

## Tips for using TI Lookup

1. **Use ANY.RUN as a corroborating source, not primary**. The classifier is reliable but the public detonations are submitted by random researchers and victims — not all submissions represent operator-controlled infrastructure (some are honeytoken submissions, training scenarios, or unrelated coincidental URLs).

2. **Suricata classifier output is the strongest signal**. If a URL fires the `Sneaky2FA related URL pattern observed` rule, treat it as high-confidence Sneaky2FA. The `Sneaky2FA activity observed` rules are slightly broader and may have higher false-positive rates.

3. **MITRE tag in submissions** — Sneaky2FA submissions are tagged with `T1566 (Phishing)` from MITRE ATT&CK. Other phishing kits use the same tag, so this is the broad-category attribution, not kit-family attribution.

4. **Cross-reference with submission metadata** — ANY.RUN shows the submitter (anonymized), submission timestamp, sandbox profile used, and detonation outcome. Look at the network-traffic data and HTTP responses to verify operator-style behavior (Cloudflare-fronted, fingerprint pre-validation, Microsoft-themed templating).

5. **Suricata MITRE rules referenced in submissions**:
   - `2050929 SURICATA ICMP Address Mask Request undefined code` — informational, common
   - `PHISHING [ANY.RUN] Sneaky2FA related URL pattern observed` — high-confidence
   - `PHISHING [ANY.RUN] Sneaky2FA activity observed related HTTP GET request` — high-confidence
   - `PHISHING [ANY.RUN] Sneaky2FA activity observed related JS` — high-confidence

## Pivots from ANY.RUN to other tools

After finding a Sneaky2FA submission in ANY.RUN:

1. **Extract the URL** → submit to crt.sh to find tier-2 certs
2. **Extract the IP** → Censys query for service template and deployment cert
3. **Extract file hashes** → check VirusTotal for additional context
4. **Extract Indicators of Compromise** from the submission detail page — ANY.RUN provides downloadable IOC lists per submission
