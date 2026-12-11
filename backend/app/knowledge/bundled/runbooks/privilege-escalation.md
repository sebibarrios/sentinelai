# Runbook: Privilege escalation and account misuse

Applies when an investigation shows an attacker gaining more rights than they started with: alerts AUTH-003 (success after failures), AUTH-004 (off-hours sign-in), AUTH-005 (new source IP), WIN-004 (service install). ATT&CK: T1068, T1078, T1078.003, T1543.003.

## Recognize it
- **Valid accounts (T1078):** the attacker signs in with real credentials, so each event looks legitimate. Context gives it away: a new country or IP for the account, sign-ins at unusual hours, or an account used on hosts it never touched before.
- **Local accounts (T1078.003):** use of local administrator accounts, especially the same local password across many machines.
- **Exploitation for privilege escalation (T1068):** a process running as a normal user suddenly spawns processes as SYSTEM, or a new service is installed by a non-administrator workflow.
- **New services (T1543.003):** installing a service is a common way to turn administrator access into SYSTEM-level persistence.

## Triage, first 15 minutes
1. Establish what rights the account had before and after. Check group membership changes and new role assignments.
2. Build the account's timeline: sign-ins (sources, times, hosts), then the actions taken after each.
3. Compare with the account's normal behavior: usual hosts, hours, and source networks.
4. Check for services installed (event 7045) and processes started as SYSTEM on the hosts involved.

## Contain
- Disable the account or reset its password and revoke sessions; for a service account, rotate its credential and update dependent systems.
- Remove any group memberships or roles added during the incident.
- Isolate hosts where SYSTEM-level code ran.

## Investigate further
- Find how the attacker obtained the credentials: phishing, password spraying, or credential dumping on another host.
- Check whether the same credentials work elsewhere (password reuse, shared local administrator passwords).

## Close out
- Record the escalation path step by step, the accounts and hosts involved, and the changes reverted.
- Recommend least privilege, unique local administrator passwords (for example Windows LAPS), and MFA for privileged accounts.
