# Censys Queries — Sneaky2FA Kansas City Cluster

Reproducible Censys queries used to enumerate the operator cluster. Re-run against current Censys data to generate fresh IOCs after this report's lists go stale.

## Primary pivot — deployment cert SHA-256

**The single highest-value query in the methodology.** Returns all 117 operator hosts in one query:

```
host.services.cert.fingerprint_sha256:
  "a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067"
```

Free Censys tier supports this query. Result list is immediately viewable.

## Wider pivot — deployment-email pattern (captures cert variants)

The cert SHA-256 is one of three observed deployment-cert variants. Wider pivot on the upstream reseller email pattern catches all variants:

```
host.services.cert.parsed.subject.email_address=~
  "localhostfour@s\d+\.wholesaleinternet\.net"
```

Returns the 117-host set with three deployment-cert variants (`s208396`, `s208161`, `s224822` subaccount prefixes). Useful if the operator rotates one cert; this catches the others.

## Multi-tier identification — Dovecot backend filter

Within the operator cluster, identify the credential-exfiltration backend tier (5 hosts):

```
host.services.cert.fingerprint_sha256:
  "a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067"
AND services.software.product: "Dovecot"
```

Returns `173.208.204.194` through `173.208.204.198`. These are the highest-value disruption targets.

## Service-template verification

Sanity-check that a candidate host matches the full operator template:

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

A host matching the cert pivot but NOT this full template is probably a false positive (coincidental cert match on a legitimate WHSI/NOCIX customer).

## Anchor host — current state

```
ip: 173.208.194.203
```

Returns the current Censys snapshot of the anchor host. For historical FQDN data going back to 2023-10-03, use passive DNS sources rather than Censys (Censys snapshots represent point-in-time scan data).

## Cloudflare frontend IPs (for reference, not blocking)

```
ip: 104.21.17.57 or ip: 172.67.222.176 or ip: 188.114.96.3
  or ip: 188.114.97.3 or ip: 188.114.96.11 or ip: 188.114.97.11
```

These are shared Cloudflare anycast IPs. Returns the Cloudflare WAF endpoint details. Document only — do not use for L3 blocking.

## Tips for fresh-IOC generation

1. **Cert pivot first.** Always start with the cert SHA-256 query. If it returns nonzero results, the operator hasn't rotated the cert; proceed with the rest of the methodology.

2. **If cert pivot returns zero**, the operator has rotated. Re-derive the new cert from a fresh kit detonation — find a current operator URL via ANY.RUN's Sneaky2FA classifier, resolve through Cloudflare to a current origin IP via passive DNS, then Censys-detail that IP to find the new Webmin cert.

3. **Check for cert variants.** Run the wider deployment-email pattern query to catch all three subaccount variants.

4. **Verify candidates against the service template.** Don't trust cert matches alone; verify each candidate runs the full Webmin+Postfix+BIND+Apache template.

5. **Cross-reference with passive DNS** for any new IP. Operator hosts typically have rapid FQDN rotation; legitimate customers don't.

6. **Do NOT actively probe.** All pivots above use passive Censys data. Active scanning alerts the operator and may trigger faster infrastructure rotation. Investigation can be conducted entirely passively.
