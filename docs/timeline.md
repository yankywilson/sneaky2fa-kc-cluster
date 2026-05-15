# Operator Activity Timeline

Reconstructed timeline of the Sneaky2FA Kansas City operator's documented infrastructure activity, based entirely on public passive DNS, certificate transparency, urlscan submission history, and Censys data.

## 2023 — Earliest visibility

| Date | Event | Source |
|---|---|---|
| 2023-05-09 | Operator deployment certificate first issued (validity 2023-05-09 to 2028-05-07). This cert eventually appears on all 117 operator hosts. | Censys cert detail |
| 2023-10-03 | First passive DNS record on anchor host `173.208.194.203` — FQDN `hflox.vpurtqwl.top`. The earliest documented operator activity. | Passive DNS |
| 2023-10-25 | Second anchor host FQDN — `lvee.ktempowig.top`. Word-based naming pattern era. | Passive DNS |
| 2023-11-02 | `kvl.oniongrrq.top` resolves to anchor host. | Passive DNS |
| 2023-12-26 | `zrfw.picword.top` resolves to anchor host. | Passive DNS |

**Naming convention this era**: word-based dictionary names — `ktempowig`, `oniongrrq`, `picword`, `cdaquit`, `cxjcolony`. These are recognizable English-adjacent strings.

## 2024 — Establishment and growth

| Date | Event | Source |
|---|---|---|
| 2024-01-02 | `bxsf.cxjcolony.top` — operator continues word-based naming | Passive DNS |
| 2024-01-04 | `dyta.cdaquit.top` | Passive DNS |
| 2024-04-30 | First `.shop` parent zone observed on anchor host — `coj.xzesuqwo.shop`. TLD diversification begins. | Passive DNS |
| 2024-06-12 | Random-consonant naming pattern emerges alongside word-based — `nfh.ynwnrmbt.top`, `xrz.qajbpffu.top`. | Passive DNS |
| 2024-07 - 2024-08 | Heavy activity on `.shop` and `.top` zones; transitional naming convention period | Passive DNS |
| 2024-08-07 | Multiple `.top` zones added — `apk.mcdvbhon.top`, `qhk.xpnucrki.top`, `ylb.xfoaifjt.top` | Passive DNS |
| 2024-12-25 | First clearly modern random-consonant zones — `upqg.zdadpmwu.shop`, `ihwv.jlfhnzbl.shop`, `vxzg.hrjghcjn.shop` | Passive DNS |

**Naming convention shift**: dictionary names give way to pure random 8-char consonant strings. This shift correlates with operator OpSec maturation.

## 2025 — TLD portfolio expansion

| Date | Event | Source |
|---|---|---|
| 2025-01 | Sneaky2FA kit family publicly documented by Sekoia (operator already active 15 months at this point) | Sekoia blog |
| 2025-02-21 | First `.xyz` and `.uno` zones — TLD portfolio expanding. `teqlbvwg.xyz`, `fqswrtdh.uno`. | Passive DNS |
| 2025-03-08 | First `.my` zone — `psfmr.yaigcxqr.my`. TLD diversification continues. | Passive DNS |
| 2025-03-12 | First `.club` zone — `hbvcz.qvdqttio.club`. | Passive DNS |
| 2025-05-28 | First `.click` zones — `oxgsc.ffaasxwv.click`, `jbzmy.hwbsywgx.click`. | Passive DNS |
| 2025-07-01 | **Aged-domain acquisition: `digitalscrapbookingfreebies.com` enters operator control.** Last legitimate-pattern cert on this domain. Operator era begins. | crt.sh |
| 2025-08-20 | First `.cyou` zone on anchor host — `rwj.tgyrzqgd.cyou`. | Passive DNS |
| 2025-10-01 | First `.cloud` zone — `zqw.fzkdwqbo.cloud`. | Passive DNS |
| 2025-10-04 | First `.icu` zone — `vimj.skapfyks.icu`. | Passive DNS |
| 2025-10-09 | **Fresh registration: `emcoo-usa.com` registered via NameSilo.** First operator-controlled fresh `.com` lure domain documented. | WHOIS, crt.sh |
| 2025-10-10 | First DigiCert cert issued for `emcoo-usa.com` (one day post-registration). | crt.sh |
| 2025-10-15 | First `.biz` zone — `oeycv.czobedau.biz`. | Passive DNS |
| 2025-12-23 | Heavy activity period — multiple new zones across `.click`, `.icu`, `.cloud`, `.top`, `.club`. | Passive DNS |
| 2025-12-29 | First operator-deployed certs on `digitalscrapbookingfreebies.com` — subdomains `beds.`, `footboard.`, `haushafin.`, `locklear.` Furniture-theme staging. | crt.sh |

## 2026 — Multi-tier infrastructure consolidation

| Date | Event | Source |
|---|---|---|
| 2026-03-05 | **Credential-exfil backend tier activation begins.** Operator FQDNs first observed on `173.208.204.198` (`koj.tmllfres.cyou`, `rlt.zsgssuok.my`, `mxh.omojsats.my`, etc.). This IP was the legitimate `clipartmax.com` host until late 2021, then dormant. The operator activates it for backend use in early March 2026. | Passive DNS |
| 2026-03-13 | `emcoo-usa.com` cert renewal cycle (DigiCert). | crt.sh |
| 2026-03-24 | `fbg.trbsppaq.shop` on backend tier `173.208.204.198`. | Passive DNS |
| 2026-03-25 | `hfmzj.rozsrypm.cyou` on anchor host. | Passive DNS |
| 2026-04-07 | Anchor host activity continues — `eklro.lejnmtyo.club`, `ber.msemqble.click`. | Passive DNS |
| 2026-04-17 | `xzy.hbfsojlo.cyou` on backend tier `173.208.204.198`. | Passive DNS |
| 2026-05-11 | Sample `.vu` parent zone `sgraphvocics.vu` first observed in passive DNS — current campaign infrastructure. | Passive DNS |
| 2026-05-13 | Active phishing sample captured. AiTM lure delivered via Google Sites redirect to `globlatechronincbountifulharvesthealthfood.sgraphvocics[.]vu`. | Public sandbox detonation |
| 2026-05-14 | OSINT investigation: 117-host cluster enumerated via Censys cert pivot. Multi-tier architecture identified. Tier-2 domain analysis completed. Responsible disclosure to vendors and authorities begins. | This analysis |
| 2026-05-14 | rDNS sibling cluster pivots reveal 121 historical parent zones on `.top` and `.shop` TLDs. Operator history extends to 2023. | urlscan history pivots |

## Continuous infrastructure

The following operator infrastructure has remained stable across the full observation window (2+ years):

- **Anchor host `173.208.194.203`** — continuously operational since 2023-10-03
- **Deployment certificate** `a4fe2ef38b560fad6322d481863709e87cdb17bb82bfe56d375afbb5ce222067` — valid 2023-05-09 to 2028-05-07
- **Hosting providers** NOCIX (AS33387) and WholeSale Internet (AS32097) — operator has maintained presence on both throughout
- **Reseller subaccount identifier** `localhostfour@s\d+\.wholesaleinternet\.net` — operator has used three subaccount variants (`s208396`, `s208161`, `s224822`) but the pattern is durable

## Naming convention evolution (summary)

```
2023 H2 – 2024 H1:  Word-based dictionary names
                    ktempowig, oniongrrq, picword, cdaquit, cxjcolony

2024 H2 – 2025 H1:  Transitional - mixed dictionary and random
                    Both pattern types coexist

2025 H2 – 2026:     Pure random 8-char consonant strings
                    bkwbuhte, sgraphvocics, hbfsojlo, fltmfmrg

Tier 2 emergence:   Mid-2025 onward
                    Both fresh-registration and aged-acquisition patterns
                    Microsoft-themed and SSO-mimicking subdomain wordlists
```

## TLD adoption timeline

```
2023 Q4:  .top (initial)
2024 Q2:  .top + .shop
2024 Q4:  .top, .shop with random consonant naming
2025 Q1:  .top, .shop, .xyz, .uno, .my, .club
2025 Q2:  + .click, first .cyou
2025 Q3:  + .cloud, .icu, first tier-2 .com
2025 Q4:  + .biz, fresh-registration tier-2 .com (emcoo-usa.com)
2026 Q1:  + .beauty (on backend tier), aged-acquisition tier-2 deployment begins
2026 Q2:  Current — 20 TLDs in active rotation, multi-tier mature
```

The TLD portfolio shows steady expansion. Each new TLD addition correlates with operator scaling — more zones means more targets serviceable in parallel.

## Interpretation

The timeline supports the following operational interpretation:

1. **The operator has been continuously active for at least 2 years 7 months.** This is a long-running professional operation, not a fresh Sneaky2FA subscriber.

2. **The operator's tradecraft has matured visibly over time.** Naming-convention evolution (dictionary → random) and infrastructure tiering (single landing tier → separate credential-exfil backend) both show OpSec investment.

3. **Tier-2 lure-domain tradecraft is a 2025 innovation.** The operator's pre-2025 infrastructure was tier-1 only (disposable DGA on cheap TLDs). The shift to `.com` tier-2 — with both fresh and aged variants — suggests the operator began targeting higher-value enterprise customers in mid-2025.

4. **The backend tier is a 2026 architectural addition.** The Dovecot block (`173.208.204.194-198`) was activated in early March 2026, layering credential-aggregation infrastructure on top of the existing landing-tier deployment. This is recent enough that disrupting it would set the operator back significantly.

5. **The operator survived the Tycoon 2FA takedown** of March 2026 — but that takedown affected a separate kit family, not Sneaky2FA. The proximity of the credential-exfil tier activation (March 2026) to the Tycoon takedown may not be coincidental — operators in adjacent kit families often increase OpSec investment when peer operations are disrupted.
