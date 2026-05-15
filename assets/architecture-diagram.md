# Operator Infrastructure Architecture

The Sneaky2FA Kansas City operator's infrastructure separates into three architectural tiers, each with a distinct role in the kill chain.

## High-level topology

```mermaid
graph TB
    V[Victim Endpoint] -->|1. Click lure| GS[sites.google.com<br/>view/.../home]
    GS -->|2. Redirect| CF[Cloudflare<br/>Anycast Frontend<br/>104.21.x / 172.67.x / 188.114.x]
    CF -->|3. Reverse-proxy<br/>ECH-encrypted| L[Landing Tier<br/>112 hosts<br/>NOCIX AS33387 + WHSI AS32097<br/>Kansas City MO]
    L -->|4. AiTM relay| MS[login.microsoftonline.com<br/>legitimate]
    L -->|5. Captured creds + session| B[Backend Tier<br/>5 Dovecot hosts<br/>173.208.204.194-198]
    OP[Operator] -->|6. IMAP retrieve| B

    style V fill:#fff,stroke:#000
    style GS fill:#e6f3ff,stroke:#0066cc
    style CF fill:#ffe6cc,stroke:#cc6600
    style L fill:#ffcccc,stroke:#cc0000
    style B fill:#ff9999,stroke:#990000
    style MS fill:#e6f3ff,stroke:#0066cc
    style OP fill:#666,stroke:#000,color:#fff
```

## Tier 1 — Cloudflare anycast frontend

Operator FQDNs resolve through Cloudflare's anycast network. The frontend IPs are shared across thousands of unrelated Cloudflare customers — they cannot be blocked at L3 without collateral damage.

Encrypted Client Hello (ECH) defeats SNI-based network detection. Mail-filter URL scanners cannot inspect the encrypted SNI; only the outer SNI (`cloudflare-ech.com`) is visible at the network layer.

## Tier 2 — Landing host cluster (112 hosts)

The 112 AiTM kit landing hosts serve the actual phishing pages. Each host runs the templated stack:

| Component | Detail |
|-----------|--------|
| Webmin | port 20000, MiniServ/1.861 with deployment cert SHA-256 `a4fe2ef38b...` |
| Postfix | ports 25, 465, 587 for outbound lure mailing |
| BIND | port 53, version 9.11.36-RedHat-9.11.36-8.el8_8.1 (older minor) |
| Apache + PHP | ports 80, 443, PHP/7.4.33 |
| OpenSSH | randomized high port, HASSH 686e20b... |

Cluster distribution: 57 hosts on NOCIX (AS33387), 55 hosts on WholeSale Internet (AS32097). All Kansas City, MO.

The landing tier serves the AiTM kit pages, performs browser-fingerprint pre-validation, relays victim credentials through to legitimate `login.microsoftonline.com`, and captures the resulting session cookies.

## Tier 3 — Credential-exfil backend tier (5 hosts)

Five hosts in the block `173.208.204.194-198` run Dovecot (POP3 on 110/995, IMAP on 143/993) in addition to the standard template. These are the credential-aggregation backend tier.

Distinguishing properties:

- **Single FQDN binding per host** (vs hundreds on landing tier)
- **Newer BIND build** (`9.11.36-RedHat-9.11.36-16.el8_10.6`) — backend tier was rebuilt more recently
- **Activated March 2026** — newer architectural addition than the landing tier

The Dovecot services likely receive captured credentials from the landing tier and store them in IMAP-accessible mailboxes for operator retrieval.

**Disrupting these 5 hosts severs credential retrieval regardless of how many landing FQDNs the operator rotates** — making them the highest-leverage takedown target.

## Anchor host (`173.208.194.203`)

Within the landing tier, one host is distinguished by:

- **2+ years continuous operation** since 2023-10-03
- **100+ historical operator FQDNs** across 14+ TLDs
- **Maps to 18 distinct Cloudflare edge IPs** during the analysis window (vs 1-5 for typical operator FQDN)

The anchor host likely serves as a central authentication/API endpoint that all other operator FQDNs route through for shared services (credential validation, victim tracking, configuration distribution).

## Tier-2 lure domain integration

Tier-2 `.com` lure domains (e.g., `emcoo-usa.com`, `digitalscrapbookingfreebies.com`) are served by the same landing-tier cluster. Cloudflare DNS routes:

```
sessionauthfrontend.emcoo-usa.com → Cloudflare anycast → operator origin in landing tier
nativems-mfl09093004.digitalscrapbookingfreebies.com → Cloudflare anycast → operator origin in landing tier
```

The tier-2 domains add credibility / mail-filter-reputation bypass but use the same backend infrastructure.

## Operator management plane

```mermaid
graph LR
    OP[Operator] -->|SSH on randomized high port| L
    OP -->|HTTPS to port 20000| W[Webmin admin panel]
    W --- L
    OP -->|IMAP on 143/993| B
    L[Landing Hosts<br/>112 hosts] -.->|Internal cred forwarding| B[Backend Hosts<br/>5 Dovecot]

    style OP fill:#666,stroke:#000,color:#fff
    style L fill:#ffcccc,stroke:#cc0000
    style B fill:#ff9999,stroke:#990000
    style W fill:#cccccc,stroke:#000
```

The operator manages the cluster via SSH (randomized high port, HASSH 686e20b21417c07a18d6311d1e29dacb) and the Webmin admin panel on port 20000. Captured credentials are retrieved from the backend tier via IMAP — likely using standard IMAP clients without needing operator-specific tooling.

## Architectural implications

1. **The architecture is purpose-built for AiTM at scale.** Separating credential aggregation from kit landing is sophisticated PhaaS operator design, not opportunistic kit deployment.

2. **The backend tier is a high-value disruption target.** 5 hosts vs 112 — taking down the smaller tier has disproportionate operator impact.

3. **The anchor host is a single point of failure.** 2+ years continuous operation suggests it's load-bearing for the operator's shared services. Disrupting the anchor would likely cause cluster-wide service interruption.

4. **Deployment-cert revocation is a force multiplier.** Coordinating with NOCIX/WHSI to revoke the deployment cert across all 117 hosts forces operator template rebuild.

5. **The operator has invested in OpSec maturation over time.** Naming-convention evolution (dictionary → random), tier separation (landing → backend), and TLD-portfolio expansion (1 TLD in 2023 → 20 TLDs in 2026) all show ongoing operator development.
