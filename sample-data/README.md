# Sample data

Synthetic security logs for trying SentinelAI. Everything is invented: IPs are in documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or private ranges, and usernames are made up.

| File | Format | What it contains |
|---|---|---|
| `auth_network_24h.csv` | CSV | ~1,500 events over 24 hours: normal employee logins and network traffic, plus five planted attack scenarios |
| `auth_network_24h.ndjson` | NDJSON | The same scenarios with a different random seed, one JSON object per line |
| `windows_dns_24h.csv` | CSV | ~2,000 Windows process and service events (4688, 7045), DNS queries and outbound connections, with an attack chain on one workstation |
| `with_errors.csv` | CSV | Six rows, four deliberately invalid, to show per-row validation |

On an empty database, each sign-in and network file produces eight alerts:

- Brute force against the `admin` account from 203.0.113.45 (AUTH-001)
- A password spray from 198.51.100.23 (AUTH-002) that ends in a successful `jdoe` login (AUTH-003) from an IP `jdoe` hasn't used before (AUTH-005)
- A port scan of 10.0.4.12 from 192.0.2.77 (NET-001), mostly blocked (NET-002)
- An off-hours login by `svc_backup` (AUTH-004)
- Traffic from blocklisted IP 203.0.113.66 (IOC-001)

`windows_dns_24h.csv` continues the story on `jdoe`'s workstation, WS-07, and produces nine alerts:

- A phishing document: Word starts PowerShell (WIN-002) running a hidden, encoded download command (WIN-001)
- `certutil` downloads a payload (WIN-003) from blocklisted 192.0.2.250 (IOC-001)
- A service installed from `C:\Users\Public` for persistence (WIN-004)
- WS-07 contacts 198.51.100.200:443 every minute (NET-003), a blocklisted C2 server (IOC-001)
- Data leaves WS-07 in encoded DNS queries to `cdn-sync.example` (DNS-001)
- Another workstation, WS-03, looks up 18 generated domains that don't exist (DNS-002)

The background deliberately includes look-alikes that must not alert: admin PowerShell scripts, `certutil -hashfile`, a legitimate service install, content-delivery hostnames and mistyped domains. Domains use the reserved `.example` and `.test` names.

Alerts are deduplicated across uploads. Both files plant the same scenarios at the same times (only the background noise differs), so whichever you upload second creates no new alerts. The seed script's demo log also contains jdoe's login from 198.51.100.23, and "new source IP" counts a user's new address only once, so on a seeded database a sample file produces seven new alerts. They're dated 2026-10-20, so use the 30-day dashboard range, or regenerate them:

```bash
cd backend && python -m scripts.generate_sample
```
