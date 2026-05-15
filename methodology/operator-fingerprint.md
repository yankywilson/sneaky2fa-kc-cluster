# Operator Templated Host Fingerprint

Every host in the Sneaky2FA Kansas City operator's 117-host cluster runs an identical templated stack. This document describes the fingerprint in detail for defender use in detection rule development and for replication of the cluster-enumeration methodology.

## Service-stack template

| Port | Service | Software / version | Role |
|------|---------|---|------|
| Randomized high port | SSH | OpenSSH 8.0 | Operator management access |
| 22 (if used) | SSH | OpenSSH 8.0 | (rarely the actual operator port) |
| 25 | SMTP | Postfix | Outbound lure mailer |
| 53 | DNS | ISC BIND 9.11.36-RedHat-9.11.36-{el8_8.1 or el8_10.6} | Authoritative DNS for operator zones |
| 80 | HTTP | Apache 2.4 + PHP 7.4.33 | Phishing kit landing pages (HTTP) |
| 110 | POP3 | Dovecot (backend tier only) | Credential exfiltration backend |
| 143 | IMAP | Dovecot (backend tier only) | Credential exfiltration backend |
| 443 | HTTPS | Apache 2.4 + PHP 7.4.33 | Phishing kit landing pages (HTTPS) |
| 465 | SMTPS | Postfix | Outbound lure mailer (encrypted) |
| 587 | SMTP submission | Postfix | Outbound lure mailer (authenticated) |
| 993 | IMAPS | Dovecot (backend tier only) | Credential exfiltration backend (encrypted) |
| 995 | POP3S | Dovecot (backend tier only) | Credential exfiltration backend (encrypted) |
| 20000 | HTTP/HTTPS | Webmin/Usermin MiniServ/1.861 | Operator admin panel |

## Distinguishing fingerprint elements

### Webmin deployment cert (port 20000)

The Webmin instance presents a self-signed certificate with these properties:

```
SHA-256 fingerprint: a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067
Subject: CN=*.a4-localhostfour.com
         emailAddress=localhostfour@s208396.wholesaleinternet.net
Validity: 2023-05-09 to 2028-05-07
```

The Subject's email address pattern (`localhostfour@s\d+\.wholesaleinternet\.net`) is the upstream reseller's provisioning artifact. The operator's deployment template copied this cert across all 117 hosts during account setup.

Three subaccount variants have been observed in the operator's deployment:

- `s208396` (the primary, on ~104 hosts)
- `s208161` (variant)
- `s224822` (variant)

A Censys query on the wider pattern catches all three:

```
host.services.cert.parsed.subject.email_address=~
  "localhostfour@s\d+\.wholesaleinternet\.net"
```

### OpenSSH HASSH

The operator's OpenSSH 8.0 instances all present the HASSH fingerprint:

```
HASSH: 686e20b21417c07a18d6311d1e29dacb
```

This is the stock RHEL 8 OpenSSH 8.0 HASSH — the operator hasn't customized SSH config. The randomized high port is the only customization. This is operator-template-level evidence, not operator-identity evidence (any RHEL 8 host using stock OpenSSH 8.0 produces the same HASSH).

### Webmin / MiniServ version

`MiniServ/1.861` is the specific Webmin version. The product/version reporting is stable across the cluster — the operator hasn't updated Webmin in over 2 years on the anchor host. This makes the version a durable cluster signal.

### Apache + PHP combination

`Apache/2.4` serving `PHP/7.4.33` is the specific combination. PHP 7.4 is past end-of-life (Nov 2022), suggesting the operator's deployment template hasn't been updated. The PHP version is stable across all observed cluster hosts.

### BIND version

Two BIND versions observed:

- Landing tier: `9.11.36-RedHat-9.11.36-8.el8_8.1` (older minor version)
- Backend tier: `9.11.36-RedHat-9.11.36-16.el8_10.6` (newer minor version)

The BIND version delta is the cleanest evidence of multi-tier architecture — the backend (Dovecot) hosts were rebuilt more recently than the landing hosts.

## Service-stack verification query

To verify a candidate origin IP matches the full operator template (not just a coincidental cert match):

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

A host matching the cert pivot but NOT this full service template is probably a coincidence (legitimate WHSI/NOCIX customer that happened to receive a similar deployment cert from a different reseller subaccount campaign).

## Multi-tier identification query

To find the credential-exfiltration backend tier specifically:

```
host.services.cert.fingerprint_sha256:
  "a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067"
AND services.software.product: "Dovecot"
```

Returns the 5 backend hosts (`173.208.204.194` through `173.208.204.198`).

## What this fingerprint tells us about the operator

1. **The operator uses an identical deployment template across all hosts.** This indicates automation — a deployment script or image is being applied at host provisioning time, not manual configuration per host.

2. **The operator doesn't patch software.** PHP 7.4.33 is end-of-life. Webmin 1.861 is multiple major versions behind current. BIND 9.11 is past its primary support window. Software-currency is not part of this operator's OpSec investment.

3. **The operator differentiates tiers but keeps the differentiation minimal.** The Dovecot delta is the only service-stack distinction between landing and backend tiers. They're not running fundamentally different host configurations.

4. **The deployment cert outlives any given campaign by years.** The cert validity (2023-05-09 to 2028-05-07) suggests the operator plans long-term continuity on the current reseller account. They are not preparing to rotate hosting providers.

5. **The hosting reseller relationship is durable.** The `localhostfour@s###.wholesaleinternet.net` pattern has been stable for 3+ years across multiple subaccount variants. The reseller (referenced as `s208396`, `s208161`, `s224822` subdomain prefixes — these are subreseller accounts at WHSI) appears to be a tolerant or unaware host for this operator's activity.

## Defender takeaways

The deployment cert is the **single highest-value cluster identifier**. If a defender or takedown team can compel WHSI/NOCIX to revoke and re-issue this cert, the operator would have to rebuild deployment automation across 117 hosts — substantial OpSec cost.

For SOC teams: any host matching this exact templated stack on either NOCIX or WHSI infrastructure should be treated as suspected Sneaky2FA Kansas City operator infrastructure pending verification. The combination of these specific software versions in this specific port configuration is rare enough that false positives are minimal.

For takedown teams: focus on the cert + reseller pattern, not the individual IPs. Individual IPs can be re-provisioned within hours; the reseller subaccount relationship is the durable target.
