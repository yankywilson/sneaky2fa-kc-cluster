# Responsible Disclosure Timeline

This analysis was reported through standard responsible-disclosure channels before public release. All notifications and submissions cited below were initiated prior to the public publication of this repository.

## Notification timeline

| Date | Channel | Method |
|---|---|---|
| 2026-05-14 | abuse.ch ThreatFox | IOC submission with `sneaky2fa` tag |
| 2026-05-14 | abuse.ch URLhaus | Phishing URL submissions |
| 2026-05-14 | NOCIX (AS33387) abuse desk | Email to `abuse@nocix.net` with origin IP list and template fingerprint |
| 2026-05-14 | WholeSale Internet (AS32097) abuse desk | Email to `abuse@wholesaleinternet.com` with origin IP list and deployment-cert fingerprint |
| 2026-05-14 | Microsoft Defender for Office 365 Submissions portal | URL submissions at `https://security.microsoft.com/reportsubmission` |
| 2026-05-14 | Microsoft Security Intelligence (WDSI) | File submission at `https://www.microsoft.com/en-us/wdsi/filesubmission` with priority: high |
| 2026-05-14 | Microsoft Threat Intelligence | `@MsftSecIntel` notification (researcher visibility) |
| 2026-05-14 | Cloudflare Trust & Safety | Abuse report for tier-2 lure domains with government-target framing |
| 2026-05-14 | IC3 (Internet Crime Complaint Center) | BEC complaint filing, jurisdiction-routed to FBI Kansas City field office |
| 2026-05-14 | CISA | Report to `report@cisa.gov` with priority elevated due to US government victim sectors |
| 2026-05-14 | UK NCSC | Report to `report@ncsc.gov.uk` for UK government victim sector |
| 2026-05-14 | NameSilo registrar abuse | Notification for operator tier-2 domain registered through NameSilo |
| 2026-05-14 | NameCheap registrar abuse | Notification for operator tier-2 domain registered through NameCheap |
| 2026-05-14 | Public release of this repository | After reasonable delay for notified parties to act |

## On the Microsoft DCU intake path

Microsoft Digital Crimes Unit does not operate a public unsolicited-submission email address. The correct intake channels for the type of report this analysis represents are:

1. **Microsoft Defender for Office 365 Submissions portal** — `https://security.microsoft.com/reportsubmission` (primary intake for phishing URLs and tenant-compromise reports; feeds into Microsoft's threat-intel pipeline)
2. **Microsoft Security Intelligence file submission** — `https://www.microsoft.com/en-us/wdsi/filesubmission` (for PCAP, kit artifacts, file IOCs; priority levels available)
3. **Public researcher channels** — `@MsftSecIntel` on LinkedIn/Bluesky for researcher visibility
4. **IC3 partner referral** — DCU receives FBI/IC3 partner referrals through established channels

Direct emails to `dcu@microsoft.com` are not delivered (verified via bounce).

## Sector notification approach

Individual named victims are not directly notified by this analysis. Where specific organizations or sectors appeared targeted (based on URL parameters in public sandbox detonations), notification is deferred to appropriate channels:

- **UK government departments** → UK NCSC (`report@ncsc.gov.uk`)
- **US state agencies** → State CIO offices via state-government cyber incident channels
- **US municipalities** → Direct contact with municipal IT
- **US enterprises** → Direct contact with corporate security/IT

## Why public release

Public release of sanitized OSINT analysis serves several defensive purposes:

1. **Detection-rule distribution** — The Sigma, YARA-L, Suricata, and KQL rules in `detections/` reach defender communities (SOC teams, MSSP analysts, security tooling vendors) faster through public release than through individual private disclosures.

2. **Methodology sharing** — The pivot patterns documented in `methodology/` are reproducible by other researchers tracking related infrastructure. Public release accelerates community-driven CTI cross-validation.

3. **Operator OpSec cost** — Once cluster infrastructure is publicly documented, the operator must rebuild or accept that defenders have stable detection coverage. Both outcomes degrade operator effectiveness.

4. **Defender awareness of the aged-domain acquisition tradecraft** — This finding generalizes beyond the Sneaky2FA Kansas City operator. Public documentation enables defender communities to adjust classification systems accordingly.

## What was NOT publicly released before private notification

The following items were withheld during the responsible-disclosure window and may be released later only at the discretion of the originally-affected parties:

- Names of specific victim organizations or individual mailboxes
- Internal incident-response telemetry from the original investigation
- Banner-string variations that would let the operator detect this tracking
- Any non-public information from notified parties

## Public release timing

This repository is published 2026-05-14 after a reasonable disclosure window. The operator's tier-1 infrastructure is expected to have rotated by the time of public release; tier-2 lure domains and origin-IP cluster IOCs should still be valuable to defenders.

If you are a defender or researcher who needs earlier access for legitimate purposes, open an issue or contact the maintainer.
