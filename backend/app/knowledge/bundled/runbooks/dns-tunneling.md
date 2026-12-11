# Runbook: DNS tunneling and algorithmically generated domains

Applies to alerts DNS-001 (possible DNS tunneling) and DNS-002 (DGA-like domain lookups). ATT&CK: T1071.004, T1048, T1048.003, T1568.002.

## Recognize it
- **DNS tunneling (T1071.004, T1048):** data is hidden in DNS queries, usually as long, random-looking subdomains of one domain the attacker controls (for example `4f2a9c...e1.cdn-sync.example`). Signs: many unique subdomains under one registered domain in minutes, long labels, high character randomness (entropy), and unusual record types such as TXT or NULL.
- **Domain generation algorithms (T1568.002):** malware computes many random-looking domain names and tries them until one resolves. Signs: one host looking up many different random names, most of which fail with NXDOMAIN.

## Triage, first 15 minutes
1. Identify the host making the queries and the registered domain involved.
2. Count and sample the queries: how many unique names, label lengths, record types, and response codes.
3. Check whether the domain is known: a legitimate content-delivery, security, or telemetry service can produce long subdomains (for example some antivirus and CDN lookups). Confirm before escalating.
4. Look at the host's other activity around the first query: new processes, PowerShell, downloads.

## Contain
- Block the registered domain at the DNS resolver (sinkhole it) and the proxy.
- Isolate the host if tunneling is confirmed or DGA lookups started to resolve.
- Make sure clients can only use the internal resolvers, so direct DNS to the internet is blocked.

## Investigate further
- Estimate how much data could have left: the total length of encoded subdomains over the period.
- Find the process making the queries on the host (endpoint or Sysmon DNS logs).
- Search all hosts for queries to the same domain or matching patterns.

## Close out
- Record the domain, host, time range, estimated data volume, and blocking steps.
- Note any legitimate services that triggered the rule so they can be added to an allow-list.
