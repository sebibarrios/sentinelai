# Runbook: Brute force and password spraying

Applies to alerts AUTH-001 (brute force), AUTH-002 (password spray), AUTH-003 (success after failures) and NET-002 (denied connection bursts). ATT&CK: T1110, T1110.001, T1110.003, T1078.

## Recognize it
- **Brute force (T1110.001):** many failed sign-ins for one account from one source in a short window. Windows records these as event 4625; a burst of 4625 events with the same `TargetUserName` and `IpAddress` is the classic pattern.
- **Password spraying (T1110.003):** one source tries a few common passwords against many accounts, staying under per-account lockout limits. Look for one IP failing against five or more different usernames within minutes.
- **Success after failures:** a successful sign-in (event 4624) from the same source right after a run of failures is the most urgent variant: the password may have been guessed. Treat it as a possible compromised account (T1078) until proven otherwise.

## Triage, first 15 minutes
1. Confirm the source. Is the IP internal or external? Is it a known VPN, proxy, or scanner range? A single internal host failing against many accounts often means malware or a misconfigured service.
2. Check whether any attempt succeeded. Search the same source and the targeted usernames for successful sign-ins in the window and the hour after.
3. Check the targeted accounts. Are any privileged (domain admins, service accounts, executives)? Privileged targets raise severity.
4. Look at the user agent and sign-in type. Scripted tools (`python-requests`, `curl`, legacy protocols such as basic authentication) are typical of automated attacks.

## Contain
- Block the source IP at the edge or identity provider if it is external and not shared infrastructure.
- If a sign-in succeeded: reset the account's password, revoke its active sessions and tokens, and require MFA re-registration if MFA could have been bypassed.
- For spraying, check whether the attempted password was common or seasonal (for example `Winter2026!`) and force resets for accounts that still use it.

## Investigate further
- Review what the account did after a successful sign-in: new mailbox rules, file downloads, new devices, privilege changes.
- Search for the same source across all logs to find other targets.
- Check for lateral movement: sign-ins by the affected account to hosts it doesn't normally use.

## Close out
- Record the source, targeted accounts, whether access was gained, and the actions taken.
- False positive patterns: a user with a stale password on a phone, a service account with an expired credential, or a vulnerability scanner. Document the cause so the next analyst recognizes it.
- Recommend MFA for every targeted account that lacks it, and lockout or smart-lockout policies at the identity provider.
