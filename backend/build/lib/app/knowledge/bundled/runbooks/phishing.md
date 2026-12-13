# Runbook: Phishing and malicious documents

Applies to alerts WIN-002 (Office application starts a shell) and WIN-001 (suspicious PowerShell) when the parent is an Office program. ATT&CK: T1566, T1566.001, T1204.002, T1059.001.

## Recognize it
- **Spearphishing attachment (T1566.001):** a user receives an email with a document, archive, or script and opens it.
- **User execution (T1204.002):** the opened file runs code, usually through a macro or an embedded object. On the endpoint this shows up as an Office process (`WINWORD.EXE`, `EXCEL.EXE`, `OUTLOOK.EXE`) starting `cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe` or `rundll32.exe`. Process creation is Windows event 4688; the parent process field is the key evidence.
- Office applications have almost no legitimate reason to start a command shell, so this chain is high-confidence.

## Triage, first 15 minutes
1. Identify the user and host from the process event, and the exact time.
2. Read the child process command line. Encoded PowerShell (`-enc`), download cradles (`DownloadString`, `Invoke-WebRequest`), or URLs indicate a second-stage download.
3. Look for network activity from the host right after: connections or DNS queries to new domains, especially within a minute of the process start.
4. Ask the user (through a channel other than email) what they opened and when. Get the sender and subject so the email can be found.

## Contain
- Isolate the host from the network if a second stage ran or the command line downloaded code.
- Block the sender, the attachment hash, and any URLs or domains from the command line at the email gateway and web proxy.
- Search all mailboxes for the same message and remove it before others open it.
- Reset the user's password if credentials could have been captured (for example a fake sign-in page) or if malware ran under their account.

## Investigate further
- Collect the document and the downloaded payload for analysis.
- Look for persistence on the host: new services (event 7045), run keys (T1547.001), scheduled tasks.
- Check for beaconing from the host (alert NET-003) over the following hours.
- Check whether other users received or opened the same message.

## Close out
- Record the email details, the execution chain (parent, child, command line), indicators, and containment steps.
- Feed the indicators into blocklists, and note whether macro-blocking policies would have prevented the execution.
