# Microsoft Defender XDR — KQL Hunts for Sneaky2FA KC Operator

KQL queries for Microsoft Defender XDR (formerly Microsoft 365 Defender) to hunt for Sneaky2FA Kansas City operator activity in your environment.

## Hunt 1 — Sneaky2FA URL parameter schemas

Detects any device connecting to a URL matching the Sneaky2FA kit's URL parameter schemas (link/tag/weight or space/map/layer variants).

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl matches regex @"\?link=[a-f0-9]+&tag=[a-f0-9]+&weight=\d+&age=\d+&brand=[a-z]+"
    or RemoteUrl matches regex @"\?space=[a-f0-9]+&map=[a-f0-9]+&layer=\d+&projection=[a-z]+"
| project Timestamp, DeviceName, AccountName, RemoteUrl, RemoteIP, InitiatingProcessFileName
| order by Timestamp desc
```

## Hunt 2 — Tier-2 lure domain access

Detects any contact with the operator-controlled tier-2 lure domains.

```kql
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where RemoteUrl has "emcoo-usa.com"
    or RemoteUrl has "digitalscrapbookingfreebies.com"
| project Timestamp, DeviceName, AccountName, RemoteUrl, RemoteIP, InitiatingProcessFileName
| order by Timestamp desc
```

## Hunt 3 — Outlook-themed kit URL path

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl matches regex @"/OuTl-FoLdEr-[A-Za-z0-9]{30,50}"
| project Timestamp, DeviceName, AccountName, RemoteUrl, RemoteIP, InitiatingProcessFileName
| order by Timestamp desc
```

## Hunt 4 — Communication to operator origin IPs (credential-exfil backend tier)

The 5 backend hosts are the highest-value detection targets. Any contact from an enterprise endpoint to these IPs is anomalous.

```kql
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where RemoteIP in (
    "173.208.204.194",
    "173.208.204.195",
    "173.208.204.196",
    "173.208.204.197",
    "173.208.204.198"
)
| project Timestamp, DeviceName, AccountName, RemoteIP, RemotePort, InitiatingProcessFileName
| order by Timestamp desc
```

## Hunt 5 — Communication to operator anchor host

```kql
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where RemoteIP == "173.208.194.203"
| project Timestamp, DeviceName, AccountName, RemoteIP, RemotePort, InitiatingProcessFileName
| order by Timestamp desc
```

## Hunt 6 — Mailbox session anomalies (AiTM token replay)

This is the highest-confidence detection layer for successful AiTM credential theft. Hunt for Microsoft 365 sign-in sessions originating from anomalous IPs within minutes of a user clicking an external URL.

```kql
// Step 1: Find recent successful M365 sign-ins from non-corporate IPs
let recentSignins = AADSignInEventsBeta
| where Timestamp > ago(7d)
| where ErrorCode == 0  // successful
| where Application contains "Office 365" or Application contains "Outlook"
| where IPAddress !startswith "10."   // adjust to your corporate ranges
    and IPAddress !startswith "192.168."
| project SigninTime = Timestamp, AccountUpn, SigninIP = IPAddress, SigninCountry = Country, Application;
//
// Step 2: Find URL clicks in the preceding 10 minutes
let recentClicks = UrlClickEvents
| where Timestamp > ago(7d)
| project ClickTime = Timestamp, AccountUpn, Url, NetworkMessageId, IPAddress as ClickIP;
//
// Step 3: Join on AccountUpn within 10-minute window
recentSignins
| join kind=inner recentClicks on AccountUpn
| where SigninTime between (ClickTime .. (ClickTime + 10m))
| where SigninIP != ClickIP  // different IP within 10 minutes = potential AiTM token replay
| project ClickTime, AccountUpn, Url, ClickIP, SigninTime, SigninIP, SigninCountry, Application
| order by ClickTime desc
```

## Hunt 7 — Cheap-TLD parent zone DNS queries

Detects DNS queries to the operator's pattern of random consonant strings on cheap TLDs.

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "DnsQueryResponse" or ActionType == "ConnectionSuccess"
| where RemoteUrl matches regex @"^[a-z]{2,5}\.[bcdfghjklmnpqrstvwxyz]{6,8}\.(top|shop|cyou|vu|icu|club|my|click|lol|cfd|pw|sbs|lat|site|xyz|cloud|uno|biz|beauty)$"
| project Timestamp, DeviceName, AccountName, RemoteUrl, InitiatingProcessFileName
| summarize Count = count(), UniqueZones = dcount(RemoteUrl) by DeviceName, bin(Timestamp, 1d)
| where UniqueZones > 1  // multiple unique zones per day from same device = suspicious
| order by Timestamp desc
```

## Hunt 8 — Inbox-rule creation post-AiTM (forwarding setup)

Post-compromise, AiTM operators commonly create inbox rules forwarding mail to operator-controlled addresses. Hunt for inbox-rule creation events from users who recently clicked external phishing URLs.

```kql
EmailEvents
| where Timestamp > ago(7d)
| where SenderFromAddress != ""
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject
| join kind=inner (
    CloudAppEvents
    | where Timestamp > ago(7d)
    | where ActionType contains "InboxRule" or ActionType contains "Inbox Rule"
    | project Timestamp, AccountObjectId, AccountDisplayName, ActionType, RawEventData
) on $left.Timestamp == $right.Timestamp
| project Timestamp, AccountDisplayName, ActionType, RawEventData
| order by Timestamp desc
```

## Tuning notes

- Repository URL references use `yankywilson` — adjust if forking
- Adjust the `ago()` time windows to match your retention and hunt cadence
- The IP-based hunts (4, 5) are highest-confidence; the regex-based hunts (1, 3, 7) catch broader operator activity but may need tuning per-environment
- Hunt 6 (AiTM token replay) requires Microsoft 365 E5 Security or Defender for Office 365 Plan 2 for the UrlClickEvents table
- The `AADSignInEventsBeta` table requires Microsoft Entra ID P1 or higher
