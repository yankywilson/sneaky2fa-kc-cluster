# Kit-Family Attribution: Why Sneaky2FA, Not Tycoon 2FA

This document documents the evidence chain for kit-family attribution. Sneaky2FA and Tycoon 2FA are operationally distinct kit families with separate operators and infrastructures but they share substantial AiTM tradecraft. Defenders working from public documentation may initially mis-attribute one as the other; this analysis captures the attribution evidence to support correct labeling.

## Summary

The deployment is **Sneaky2FA** with high confidence, based on three independent corroborating signals:

1. URL parameter schema match to Sekoia's documented Sneaky2FA signatures
2. ANY.RUN's commercial Suricata classifier independently labels these URLs `sneaky2fa`
3. Tradecraft pattern match on all documented kit-family axes

The deployment is **not Tycoon 2FA** despite initial appearance similarities. Tycoon 2FA was disrupted by Europol/Microsoft DCU/Trend Micro in March 2026; this analysis documents an independent Sneaky2FA operator unaffected by that takedown.

## Why this was initially mis-attributed as Tycoon

An initial assessment of this cluster as "Tycoon 2FA successor" was based on these axes of tradecraft match against Sekoia's Tycoon 2FA documentation:

| Tycoon 2FA axis | Observed |
|---|---|
| Cloudflare-fronted with Encrypted Client Hello | ✓ |
| Outlook-themed URL templating (`/OuTl-FoLdEr-{token}`) | ✓ |
| Cheap-TLD parent zones with random naming | ✓ |
| Browser-fingerprint pre-validation cloaking token (`?t={base64-JSON}`) | ✓ |
| Session/booking/position URL parameters (`?sid=&bid=&pos=&created=&locale=&key=`) | ✓ |

This was a 5-of-5 axis match against Tycoon 2FA documentation, leading to a reasonable initial assessment. The problem: **Sneaky2FA also matches on all 5 of these axes.** The two kit families share substantial tradecraft.

## Why Sneaky2FA is the correct attribution

Three signals distinguish Sneaky2FA from Tycoon 2FA:

### Signal 1 — URL parameter schema (highest confidence)

Sekoia's January 2025 Sneaky2FA documentation identifies two distinctive URL parameter schemas as Sneaky2FA signatures:

```
?link=*&tag=*&weight=*&age=*&brand=*&build=*&fingerprint=*
?space=*&map=*&layer=*&projection=*&nonce=*
```

Both schemas appear in observed operator URLs:

```
https://cloudbelleladizenithelectronicsbristolmy.sansdigmgroup.vu/?link=0bc27a5ea3d3
   &tag=b3aa45a9e4292994&weight=292879800&age=1778652344&brand=mckmhpvce
   &build=2.13.32&fingerprint=8e635c42601d1b7ae621a30a6eb8615d

https://globalgeneralcommunicationsolutions.crholdaings.vu/?email=...
   &space=195d39db91f312&map=8a1e20f7419f4710de&layer=656771256
   &synced=1778675715&projection=tbtrqb&lib=2.14.46
   &nonce=175510bc847275ee979cbbb577223ca7
```

These match Sekoia's Sneaky2FA documentation, not Tycoon 2FA's documented schemas.

### Signal 2 — ANY.RUN's independent classifier attribution

ANY.RUN's commercial Suricata rules detect Sneaky2FA URLs specifically:

```
suricataMessage: PHISHING [ANY.RUN] Sneaky2FA related URL pattern observed
suricataMessage: PHISHING [ANY.RUN] Sneaky2FA activity observed related HTTP GET request
suricataMessage: PHISHING [ANY.RUN] Sneaky2FA activity observed related JS
Tags: phishing | sneaky2fa
MITRE: T1566 (Phishing)
```

Multiple distinct submissions of operator URLs trigger these rules consistently. ANY.RUN's tagging includes `sneaky2fa`, not `tycoon2fa`. This is an independent third-party classifier confirming the kit family from Sekoia's published signatures.

### Signal 3 — Tycoon 2FA was taken down in March 2026

The Tycoon 2FA operator and infrastructure were disrupted in a coordinated Europol/Microsoft DCU/Trend Micro takedown in March 2026. Public reporting:

- Trend Micro: "Tycoon 2FA takedown" (trendmicro.com/en_us/research/26/c/tycoon2fa-takedown.html)
- Microsoft DCU civil action

A Tycoon 2FA "successor" hypothesis would require evidence the original Tycoon operator survived the takedown and rebuilt — or evidence that a Tycoon 2FA-kit source leak enabled a successor operator. Neither is supported by available public evidence.

In contrast, **Sneaky2FA was never taken down**. The Sneaky Log Telegram channel (per Sekoia's documentation) continues to operate, and Sneaky2FA subscribers continue to deploy infrastructure. A continuously-operational Sneaky2FA operator since 2023 (predating Sekoia's January 2025 publication by 15 months) is consistent with publicly-observable timeline; a Tycoon 2FA successor would require explaining the post-March-2026 timeline.

## What we cannot determine from public evidence

The following questions cannot be answered from open-source attribution alone:

- **Is the operator a Sneaky2FA subscriber or a co-developer?** The operator was active before Sekoia publicly documented Sneaky2FA. They may have early subscriber access, or may have direct contact with the Sneaky Log channel operators.

- **Did the operator previously use Tycoon 2FA?** Tradecraft overlap between the two kits means an operator who used Tycoon 2FA could plausibly migrate to Sneaky2FA without leaving distinct fingerprint changes. The naming-convention evolution observed (dictionary → random) could be either kit-migration or natural OpSec maturation.

- **Are there shared development origins between Sneaky2FA and Tycoon 2FA?** The tradecraft overlap is suggestive but not conclusive. The two kits may share code-base origins, may have one informed by the other, or may have converged independently on similar AiTM tradecraft due to the constrained problem space (Cloudflare + ECH + Microsoft 365 AiTM).

These questions would require non-public sources (HUMINT, criminal-market intelligence, law-enforcement-shared information) to resolve.

## Implications for defender response

For SOC teams: detection rules should target the **Sneaky2FA URL parameter schemas**, not Tycoon 2FA-specific signatures. Detection rules targeting Tycoon 2FA-only signatures may have detection gaps against Sneaky2FA infrastructure even though tradecraft overlaps.

For takedown teams: routing this report to teams that focus on **Sneaky2FA specifically** will be more productive than routing to teams that focus on Tycoon 2FA. Microsoft MSTIC, Sekoia TDR, and other CTI vendors track these kit families with separate analyst teams.

For policy / legal: civil action against this operator follows the same disruption pattern Microsoft DCU used against Tycoon 2FA in March 2026 — US-jurisdiction infrastructure, named victim entities, hosting-provider cooperation — but the case is against a separate operator with separate infrastructure.

## Cross-references

For Sneaky2FA documentation:
- Sekoia TDR — "Sneaky2FA: An AiTM phishing kit distributed via Telegram" (January 2025): `blog.sekoia.io/sneaky2fa-an-aitm-phishing-kit-distributed-via-telegram`

For Tycoon 2FA documentation (background context only):
- Sekoia TDR — "Tycoon 2FA: an in-depth analysis": `blog.sekoia.io/tycoon-2fa-an-in-depth-analysis`
- Trend Micro — "Tycoon 2FA takedown" (March 2026): `trendmicro.com/en_us/research/26/c/tycoon2fa-takedown.html`
