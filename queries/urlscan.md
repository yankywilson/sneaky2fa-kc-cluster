# urlscan.io Queries — Sneaky2FA Kansas City Cluster

Reproducible urlscan.io queries for operator FQDN history, rDNS sibling-cluster identification, and tier-2 lure domain timeline analysis. All queries work on urlscan's free tier.

## rDNS sibling-cluster pivots (highest-value)

The three rDNS strings on operator IPs return hundreds of historical operator FQDN submissions. **These are the most useful single queries in the urlscan methodology** because they reveal operator history extending 2+ years backward.

### nationaired.com cluster (origin IP 173.208.155.123)

```
domain:nationaired.com
```

Returns ~53 historical operator FQDN submissions. Predominantly `.top` and `.shop` parent zones.

### grolstackkill.com cluster (origin IP 192.187.101.243)

```
domain:grolstackkill.com
```

Returns ~156 historical submissions (~100 visible on free tier). Predominantly `.top`. Largest sibling cluster.

### headwaystate.com cluster (origin IP 69.197.191.91)

```
domain:headwaystate.com
```

Returns ~22 historical submissions. Predominantly `.top`.

## Specific IP-based pivots

### Anchor host FQDN history

```
ip:173.208.194.203
```

Returns the anchor host's full submission history. 100+ FQDNs across 14+ TLDs covering October 2023 to present.

### Credential-exfil backend tier

```
ip:173.208.204.194 OR ip:173.208.204.195 OR ip:173.208.204.196 OR ip:173.208.204.197 OR ip:173.208.204.198
```

Returns submissions for any of the 5 backend tier IPs. Useful for ongoing campaign monitoring.

## Tier-2 lure domain pivots

### emcoo-usa.com

```
domain:emcoo-usa.com
```

Returns scans of the operator's fresh-registration tier-2 domain and its subdomains.

### digitalscrapbookingfreebies.com

```
domain:digitalscrapbookingfreebies.com
```

Returns scans of the operator's aged-acquisition tier-2 domain. Note: this domain has both legitimate-era and operator-era scans; filter by date (after July 2025) for operator-era only.

## Pattern-based pivots

### Outlook-themed URL path

```
page.url:"/OuTl-FoLdEr-"
```

Returns global hits on the Outlook-themed URL path. Includes both Sneaky2FA Kansas City operator and other Sneaky2FA subscribers. Filter results by:

- ASN: AS33387 (NOCIX) OR AS32097 (WholeSale Internet) — for Kansas City cluster specifically
- Page country: US — narrows to US-hosted instances

### Sneaky2FA URL parameter schemas

urlscan's search syntax doesn't support multi-parameter regex matching directly, but partial pivot:

```
page.url:"?link=" AND page.url:"&tag=" AND page.url:"&weight="
```

```
page.url:"?space=" AND page.url:"&map=" AND page.url:"&layer="
```

These pattern-based pivots return Sneaky2FA submissions globally; filter by operator infrastructure ASNs to isolate the Kansas City cluster.

## Tips for using urlscan results

1. **Sort by date descending** for current-state research; sort ascending for historical reconstruction.

2. **Free tier shows ~100 results per query**. For larger queries (`grolstackkill.com` returns 156), use date-range filtering to paginate through the full result set.

3. **Each result includes a screenshot.** Hovering reveals the rendered page; clicking opens the full scan detail with HTTP response data, certificate chain, and DOM analysis. Useful for verifying that a hit is actually operator infrastructure, not a coincidence.

4. **Use the "similar" pivot.** urlscan's per-scan detail page shows similar scans based on DOM hash and resource fingerprints. This sometimes surfaces operator infrastructure that isn't caught by the domain or IP pivots.

5. **Public scans only.** urlscan distinguishes public and private scans; only public scans are searchable. Some operator URLs may have been submitted as private scans by other researchers.

## Combining with other tools

Cross-reference urlscan hits with:

- **Censys** — verify the IP is in the operator's 117-host cluster
- **crt.sh** — verify the certificate chain for tier-2 domain hits
- **ANY.RUN TI Lookup** — verify the kit classifier fires on the same URL
- **Passive DNS** (Hunt.io, SecurityTrails, PassiveTotal) — verify FQDN-to-IP resolution timeline

Single-source confirmation is fragile; multi-source confirmation is the standard.
