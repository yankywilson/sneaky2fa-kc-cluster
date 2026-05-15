# Passive DNS Queries — Sneaky2FA Kansas City Cluster

Passive DNS sources capture historical DNS resolution data — what FQDN resolved to what IP at what time. For tracking AiTM operators, passive DNS is essential for two reasons:

1. **Frontend-to-origin pivots** — Cloudflare-fronted FQDNs sometimes have pre-Cloudflare-proxy resolution windows captured in passive DNS, exposing operator origin IPs
2. **Historical FQDN inventories per IP** — Building the operator's full FQDN portfolio requires historical resolution data extending years backward

## Passive DNS sources

| Source | Tier | Coverage | Notes |
|---|---|---|---|
| Hunt.io | Freemium | Strong DNS-A and inverse DNS, recent | Best free tier for AiTM tracking |
| SecurityTrails | Freemium | Strong historical coverage | Limited free queries per day |
| Farsight DNSDB | Paid | Industry-leading depth | Required for serious infrastructure research |
| PassiveTotal (RiskIQ/Microsoft) | Paid | Good with API integration | Microsoft Threat Intelligence Premium tier |
| Mnemonic Passive DNS | Free | Good European coverage | Community resource |
| Validin | Freemium | New entrant, good API | Becoming popular for AiTM tracking |

## Pivot patterns

### Pattern 1 — FQDN → all historical IPs

Given an operator FQDN (e.g., from a sandbox detonation), find all IPs it has ever resolved to:

```
Query: nwfi.bkwbuhte.vu (or any operator FQDN)
Expected results:
  - Cloudflare anycast IPs (current state)
  - Possible pre-Cloudflare-proxy origin IP (briefly, during deployment)
```

If the pre-Cloudflare-proxy window was captured, you have a direct origin IP — proceed to Censys cert pivot from there.

### Pattern 2 — IP → all historical FQDNs

Given an operator IP (e.g., from the cert pivot results), find all FQDNs that have ever resolved to it:

```
Query: 173.208.194.203
Expected results:
  - 100+ FQDNs across 14+ TLDs
  - Date-stamped from 2023-10-03 through current
  - Pattern: word-based names early, random consonant names later
```

This is the highest-value passive DNS pivot for the methodology — it reveals the operator's full FQDN portfolio history on a single host.

### Pattern 3 — TLD enumeration

Given a TLD where the operator is active, enumerate the operator's parent zones on that TLD:

This requires either:
- Walking the TLD zone file (most TLDs don't publish these publicly)
- Using a paid passive DNS source's "domains on this TLD matching these IPs" filter
- Aggregating across IP→FQDN pivots from the 117-host cluster

The third approach is the most practical for free-tier users.

### Pattern 4 — Cert SAN → DNS

Certificate transparency captures Subject Alternative Names; cross-reference with passive DNS to verify which SANs were actually deployed:

```
Workflow:
  1. crt.sh query on tier-2 lure domain → list of all certified subdomains
  2. Passive DNS query each subdomain → which actually resolve and to what IP
  3. Subdomains in crt.sh but not passive DNS = staged but not yet deployed
```

This pattern revealed the furniture-themed wordlist on `digitalscrapbookingfreebies.com` — certs issued but no production deployment observed.

## Specific operator-tracking queries

### Anchor host historical FQDN inventory

```
Query: 173.208.194.203
Time range: 2023-10-01 to present
Source: SecurityTrails, Hunt.io, or DNSDB
```

Expected: 100+ FQDNs across `.top`, `.shop`, `.cyou`, `.vu`, `.xyz`, `.uno`, `.my`, `.club`, `.click`, `.cloud`, `.icu`, `.biz`. Naming convention evolves from word-based to random consonant over the time series.

### Backend tier FQDN inventory

```
Query: 173.208.204.198 (or any of .194-.198)
Time range: 2026-03-01 to present
```

Expected: 1-10 FQDNs per host (much fewer than anchor host, consistent with single-FQDN backend tier role).

### Sibling cluster IP resolution

```
Query: 173.208.155.123 → returns rDNS: nationaired.com
Query: 192.187.101.243 → returns rDNS: grolstackkill.com
Query: 69.197.191.91 → returns rDNS: headwaystate.com
```

These rDNS strings on operator IPs are the entry points for the urlscan sibling-cluster pivot documented in `urlscan.md`.

## Pivots for ongoing campaign monitoring

To detect new operator deployment in near-real-time:

### Daily pivot

Run the Censys cert SHA-256 query daily. Any new host IDs in the result set are new operator deployments.

### FQDN feed monitoring

Subscribe to certificate transparency feeds for the operator's TLD set. New `.vu`, `.cyou`, `.shop` etc. certs matching the operator's naming convention surface within hours.

Free CT log monitoring services:
- Crt.sh (manual queries, no notifications)
- CertStream (real-time CT log stream)
- Facebook CT Monitor (subscribable per-domain)

### Passive DNS API monitoring

If you have access to Hunt.io, SecurityTrails, or DNSDB API:

1. Subscribe to IP-range-based passive DNS feeds for `173.208.0.0/16` and `192.187.0.0/16`
2. Filter for new FQDN observations matching `^[a-z]{2,5}\.[bcdfghjklmnpqrstvwxyz]{6,8}\..*` pattern
3. Alert on new observations not already in known operator inventory

## Caveats

1. **Passive DNS coverage is incomplete.** Even the best paid sources miss some resolutions. If a passive DNS source returns zero results for an IP, it doesn't mean no FQDNs resolved there — it means none were captured by the source's sensor network.

2. **Pre-Cloudflare-proxy windows are brief.** Operators sometimes deploy FQDNs with DNS A records pointing at the origin IP, then orange-cloud-proxy through Cloudflare within minutes. If the brief A-record window isn't captured by passive DNS, the origin IP isn't surface-derivable from passive DNS alone — need other pivots (e.g., Censys cert match).

3. **DNS resolution may be subject to GeoDNS / TTL games.** Different sensor networks see different resolutions for the same FQDN at the same time. Multi-source cross-reference is essential for high-confidence pivots.

4. **Privacy-respecting passive DNS sources** (e.g., some EU-based services) may exclude certain ranges from their coverage. Be aware of source biases.
