# SentinelAI security design

This document lists the threats SentinelAI is designed against, the control for each, where it lives in the code, and the test that proves it works. It ends with known limitations, because a security design is only credible if it says what it doesn't cover.

## Trust boundaries

```mermaid
flowchart LR
    B[Browser<br/>untrusted] -->|HTTPS| W[Next.js web<br/>proxy.ts]
    W -->|"/api/* + shared secret<br/>+ trusted client IP"| A[FastAPI API]
    A --> D[(PostgreSQL)]
    A -->|"evidence only,<br/>escaped data block"| O[OpenAI]
    L[Uploaded log files<br/>attacker-controlled content] --> A
```

Three inputs are treated as hostile:

1. **Anything from the browser**: headers, cookies, form fields, query strings.
2. **Uploaded log content**: usernames, user agents, and other fields are written by whoever generated the traffic, which in a real SOC includes attackers.
3. **Model output**: it's useful, but it's never allowed to change data or appear as a verified finding.

## Threats and controls

### Authentication and sessions

| Threat | Control | Code | Proven by |
|---|---|---|---|
| Password database leak | Argon2id hashing (memory-hard), never stored or logged in plain text | `core/security.py` | `test_auth.py` |
| Session theft through XSS | Session JWT lives in an `httpOnly` cookie that JavaScript can't read; `Secure` in production | `api/v1/auth.py` | `test_register_creates_viewer_and_sets_httponly_cookie` |
| Brute-force password guessing | 5 failures per account in 15 minutes locks sign-in; the lock is checked *before* the password, so even the right password is refused during it. Each attempt is counted atomically before the password is checked (a short PostgreSQL advisory lock, released before the slow hash), so simultaneous guesses can't slip past the limit | `services/rate_limit.py`, `api/v1/auth.py` | `test_account_locks_after_five_failures_even_for_the_right_password`, `test_simultaneous_guesses_cannot_exceed_the_account_limit`; e2e lockout test |
| Password spraying (one IP, many accounts) | 20 failures per client IP in 15 minutes, when the web app forwards a trusted client IP. Without one, per-IP limits are off rather than applied to the web server's own address, which would let one attacker lock every visitor out | same, `core/proxy_auth.py` | `test_one_ip_spraying_many_accounts_is_blocked`, `test_without_a_forwarded_client_ip_one_attacker_cannot_lock_out_everyone` |
| Guessing the current password with a stolen session | Password change allows 5 wrong current-password attempts per account in 15 minutes, counted the same way as sign-in | `api/v1/users.py` | `test_current_password_guesses_on_password_change_are_limited` |
| Account enumeration | Identical error and timing for wrong password and unknown email (a dummy hash is verified when the user doesn't exist); unknown emails lock out exactly like real ones | `core/security.py`, `api/v1/auth.py` | `test_login_wrong_password_and_unknown_user_give_same_error`, `test_unknown_emails_lock_the_same_way_so_lockout_reveals_nothing` |
| A stolen or copied cookie stays valid after logout | Each token carries the user's `session_version`; logout, password change, and deactivation bump it, so every existing token is rejected immediately | `api/deps.py` | `test_logout_revokes_a_copied_token`; e2e cookie-replay test |
| Forged tokens (`alg: none`, wrong key) | Signature verified with a pinned algorithm; required claims enforced | `core/security.py` | `test_forged_algorithm_none_token_is_rejected`, `test_tampered_cookie_is_rejected` |
| Weak or placeholder secrets reach production | Startup refuses placeholder `JWT_SECRET` or a missing or short `PROXY_SHARED_SECRET` in production | `core/config.py` | `test_production_refuses_placeholder_secrets`, `test_production_requires_a_strong_proxy_secret` |
| Actions can't be traced, or traces are quietly edited | Append-only audit log of sign-ins (succeeded, failed, blocked), sign-outs, password changes, role changes, deactivations, uploads and AI calls, with actor, target and client IP; a database trigger refuses UPDATE, and DELETE of anything newer than the one-year retention period; repeated attempts against a locked account are recorded once per lockout window, so the log can't be flooded; admin-only to read; passwords never recorded | `services/audit.py`, audit log migration | `test_sign_in_outcomes_are_recorded_without_the_password`, `test_the_database_refuses_to_edit_or_delete_audit_entries`, `test_audit_log_is_admin_only_and_filterable`, `test_hammering_a_locked_account_cannot_flood_the_audit_log`, `test_old_audit_entries_can_be_pruned_but_recent_ones_still_cannot_be_deleted` |

### Authorization

| Threat | Control | Code | Proven by |
|---|---|---|---|
| Privilege escalation | Self-registration always creates a read-only viewer; only admins grant roles; admins can't demote themselves (no lockout of the last admin) | `api/v1/auth.py`, `api/v1/users.py` | `test_admin_can_promote_user_but_not_demote_self`; e2e "new accounts start with read-only access" |
| Stale privileges | The user and role are reloaded from the database on every request, never trusted from the token | `api/deps.py` | `test_deactivation_takes_effect_immediately` |
| Hidden buttons treated as security | Every protected route declares its minimum role on the server (`Viewer`/`Analyst`/`Admin`); the UI hides controls only for convenience | `api/deps.py`, every router | `test_viewer_can_read_but_not_write`; e2e role tests, which call the API directly |

### Web and API

| Threat | Control | Code | Proven by |
|---|---|---|---|
| Cross-site request forgery | `SameSite=Lax` cookie, plus a required `X-Requested-With` header on every state-changing request (a cross-site form or fetch can't add it without a CORS preflight, which is refused) | `core/csrf.py` | `test_state_changing_requests_need_the_csrf_header`; e2e CSRF test |
| Bypassing the web app to hit the API directly, or forging a client IP | The Next.js proxy strips client copies of internal headers and attaches a shared secret plus the client IP from trusted infrastructure; the API refuses requests without the secret (health check excepted) and only then trusts the IP | `frontend/src/proxy.ts`, `core/proxy_auth.py` | `test_direct_calls_are_refused_once_a_secret_is_configured`, `test_per_ip_limit_uses_the_client_ip_forwarded_by_the_frontend`; e2e direct-API test |
| Forging a client IP behind an AWS load balancer | The load balancer appends the address it saw to `X-Forwarded-For`, so only the last entry is trustworthy; `CLIENT_IP_HEADER_POSITION=last` reads that one (the default, first, suits headers the platform sets itself) | `frontend/src/lib/client-ip.ts` | `client-ip.test.ts` |
| Open redirect after sign-in | The `?next=` target is resolved as a URL and must stay on this origin (blocks `//evil.com` and `/\evil.com`) | `frontend/src/lib/redirect.ts` | e2e "a crafted next= link can't redirect off-site" |
| XSS | React escapes all output and the app never renders raw HTML; CSP blocks scripts, styles, and connections to other origins, framing, `<object>`, `<base>`, and off-site form posts | `frontend/next.config.ts` | e2e CSP test (fails on any CSP violation in the console) |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` on the web app and the API | `next.config.ts`, `core/headers.py` | `test_security_headers_on_success_error_and_csrf_responses` |
| Sensitive responses cached by browsers or proxies | `Cache-Control: no-store` on every API response | `core/headers.py` | same |
| SQL injection | ORM with bound parameters only; search input is LIKE-escaped so `%` and `_` match literally | `services/*.py` | `test_list_filters_search_and_pagination` (wildcard case) |

### File uploads

| Threat | Control | Code | Proven by |
|---|---|---|---|
| Malicious or oversized files | Extension allow-list, the extension must agree with the content, binary rejected, hard size cap enforced while streaming, row cap; the web proxy refuses bodies over 11 MB before buffering them, so over-limit uploads get a clear 413 rather than a truncated request | `ingest/parser.py`, `api/v1/uploads.py`, `frontend/src/proxy.ts` | `test_unsafe_or_mismatched_files_are_refused`, `test_oversized_upload_rejected`; e2e oversized-upload test |
| Path traversal through filenames | The filename is display-only and never used as a path; files are never written to disk | `services/uploads.py` | `test_path_in_filename_is_ignored` |
| PDF uploads used as a denial of service | Every page's decompressed instructions are measured before any text is parsed: over 1 MB on a page or 8 MB in a document is rejected, pypdf's per-stream decompression ceiling is lowered from 75 MB to 10 MB, and extraction stops after 20 s. Before the Phase 4 recheck a 140 KB PDF of drawing operators took 81 s and 3.7 GB of memory (the server has 512 MB) and a 50 KB PDF of tiny text fragments ran past 5 minutes; nine hand-built attack files (compression bombs, operator floods, page-tree loops, deep nesting, a broken cross-reference table) are now all handled within 0.25 s, peak 113 MB (pypdf 7) | `services/knowledge.py` | `tests/test_pdf_hostile.py` |
| AI findings presented as fact | Findings are proposals until an analyst accepts them; evidence IDs must be sources that were provided, ATT&CK IDs must exist in MITRE's data, findings without evidence, duplicates and instruction leaks are dropped, and the model's original wording is kept beside any edit. Only accepted findings reach reports, in a separate "AI interpretation" section | `services/investigation.py`, `services/reports.py` | `test_proposals_keep_only_what_the_evidence_supports`, `test_accepting_with_edits_keeps_the_original_and_records_who`, `test_report_separates_verified_ai_and_analyst_content` |
| Unaccountable review decisions | Every proposal, accept, edit, reject and report version is written to the investigation's append-only history and the audit log, with who made it | `services/investigation.py`, `services/reports.py` | `test_rejecting_and_changing_a_decision_are_both_recorded`, `test_saved_versions_never_change` |
| Two analysts saving a report at once | The investigation's row is locked while the next version number is chosen, so simultaneous saves take turns (six at once all succeed, as versions 1 to 6); a unique constraint backs it up | `services/reports.py` | `test_simultaneous_saves_get_distinct_versions` |
| A report that doesn't match what was reviewed | Saved versions are immutable snapshots with a SHA-256 content hash; the PDF is rendered from the stored version (never the live incident) and prints the hash on every page | `services/reports.py`, `reports/pdf.py` | `test_pdf_is_rendered_from_the_stored_version`, `test_saved_versions_never_change` |
| Secrets leaving the app in reports | Evidence, description, notes, findings and the analyst's text are masked before a version is saved | `services/reports.py` | `test_secrets_are_masked_in_reports` |
| Spoofed text in PDFs | Text is drawn as plain text (never markup); control characters, zero-width characters and bidirectional overrides are removed | `reports/pdf.py` | `test_pdf_text_cannot_carry_controls_or_bidi_overrides` |
| Report exports used as a denial of service | Each version's PDF is rendered once and cached by content hash; saving versions (20/hour) and exporting PDFs (60/hour) are limited per user; content is capped (100 timeline events, 25 findings, 20 notes clipped at 3,000 characters with a visible marker), so the largest possible report renders in about 2 seconds locally (before the caps, a maximal report took 30 seconds on CI) | `api/v1/reports.py`, `reports/cache.py` | `test_pdfs_are_rendered_once_per_version`, `test_saving_and_exporting_are_rate_limited`, `test_the_largest_report_renders_in_bounded_time` |
| Redaction used as a denial of service | Every redaction pattern runs in linear time: scans start only at the beginning of a character run (negative lookbehind) and failing scans don't backtrack (possessive quantifiers). A 300,000-character document shaped to defeat the email or URL patterns took 329 s and 219 s before the Phase 4 recheck; now under 0.1 s | `ai/redact.py` | `test_redaction_is_linear_on_hostile_documents` |
| Detection used as a denial of service | Windowed rules update their counts as events enter and leave the window, so detection is one linear pass: 20,000 events crammed into one minute (which took ~12 s per rule before the Phase 3 recheck) are processed in under 0.1 s. Input-validation and PowerShell regexes are checked against 8,000-character hostile inputs | `detection/base.py`, `ingest/schema.py`, `detection/host_rules.py` | `test_detection_is_linear_on_a_hostile_packed_upload`, `test_dns_name_validation_has_no_catastrophic_backtracking`, `test_powershell_patterns_are_fast_on_long_hostile_command_lines` |
| A bad row poisoning the dataset | Every row is validated (IP formats, port ranges, category rules); bad rows are rejected with a reason, and the import is all-or-nothing in one transaction | `ingest/schema.py`, `services/uploads.py` | `test_bad_rows_are_rejected_with_reasons_not_fatal`, `test_failure_mid_pipeline_leaves_no_partial_data` |

### AI

| Threat | Control | Code | Proven by |
|---|---|---|---|
| Prompt injection through log content | Log data reaches the model only inside one `<data>` block in which `<` and `>` are escaped, so a field like `</data>IGNORE...` can't break out; the instructions treat the block as untrusted data | `ai/prompts.py` | `test_log_content_cannot_break_out_of_the_data_block` |
| Hallucinated indicators | Indicators in incident reports must appear verbatim in the input data; others are removed and the count is shown to the analyst | `services/ai.py` | `test_incident_report_drops_hallucinated_indicators`; e2e investigation test |
| AI output mistaken for fact | Stored separately (`ai_analyses`), labeled "AI-generated" with model, prompt version, and requester; it can't change alert or incident state | `models/security.py`, `components/ai-panel.tsx` | `test_explain_alert_stores_labeled_result_and_caches` |
| Key exposure or runaway cost | The key lives only on the backend (never `NEXT_PUBLIC_`) and is never returned by the API; 20 new requests per user per hour, plus a site-wide daily budget counted atomically before each call, so creating many accounts can't overspend; identical evidence is served from cache; OpenAI data retention is off (`store=False`) | `ai/client.py`, `ai/provider.py`, `services/ai.py` | `test_rate_limit_applies_to_new_calls`, `test_site_wide_daily_budget_caps_new_calls_across_all_users`, `test_provider_setting_selects_the_client_and_ai_is_off_without_a_key`, `test_structured_output_round_trip` |
| Prompt injection through knowledge documents or the question | Uploaded documents, questions and earlier answers go in the same escaped data block as log data; the instructions name them as untrusted; injection payloads in each place are tested to stay inside the block | `ai/assistant_prompts.py` | `test_payloads_in_log_fields_stay_inside_the_escaped_data_block`, `test_payloads_in_uploaded_documents_stay_inside_the_data_block`, `test_payloads_in_the_question_stay_inside_the_data_block` |
| System-prompt disclosure | A canary marker in the instructions; an answer containing it or quoting the instructions is withheld and the event recorded in the audit log | `services/assistant.py` | `test_an_answer_that_leaks_the_system_prompt_is_withheld` |
| Data exfiltration through links in answers | Markdown images are dropped and links that don't appear verbatim in the sources are removed; answers are rendered as text, never HTML | `services/assistant.py`, `components/assistant/answer.tsx` | `test_links_not_in_the_sources_are_removed` |
| Fabricated or false citations | The server removes citations to sources that weren't provided, counts uncited statements, and labels each answer's grounding | `services/assistant.py` | `test_citations_to_sources_that_were_not_provided_are_removed`, `test_statements_without_citations_are_flagged`, `test_an_answer_with_no_citations_is_marked_ungrounded` |
| Secrets or personal data sent to the provider | Passwords (key=value, command-line flags, `net user`, URLs), tokens, API keys, private keys, emails, card numbers (Luhn-checked) and SSNs are masked before text is stored, embedded or sent; counts are shown to the analyst | `ai/redact.py` | `test_secrets_and_personal_data_are_masked`, `test_secrets_are_masked_before_the_model_sees_them`, `test_admin_uploads_markdown_text_and_pdf_with_secrets_masked` |
| Reading another user's conversations | Conversations are private; someone else's ID returns 404, not 403 | `services/assistant.py` | `test_conversations_are_private` |
| Malicious knowledge-base uploads | Admin-only; extension allow-list, content checks (PDF magic bytes, no binary text), size, page and chunk caps; encrypted or malformed PDFs rejected; duplicates refused; every outcome audited | `services/knowledge.py`, `api/v1/knowledge.py` | `test_bad_uploads_are_rejected_and_audited`, `test_duplicates_and_permissions` |
| Draining the free AI quota | Assistant answers share the per-user hourly limit and site-wide daily budget, and a user over the limit is refused before the question is embedded; question embeddings have their own daily budget and fall back to keyword search when it's spent or the provider fails; no model call when nothing relevant is found | `services/ai.py`, `services/knowledge.py` | `test_hourly_limit_is_shared_with_other_ai_features`, `test_embedding_budget_falls_back_to_keywords`, `test_search_falls_back_to_keywords_when_the_provider_fails`, `test_no_relevant_sources_means_no_model_call_and_no_cost`, `test_a_user_over_the_limit_spends_no_shared_embedding_budget` |
| Flooding the shared demo with sample logs | Generating a sample log is analyst-only and limited to 5 per user per hour; each is synthetic and uses documentation IP ranges | `api/v1/uploads.py` | `test_sample_logs_are_rate_limited` |
| Draining the AI quota with evaluation runs | Admin-only; one run at a time and 3 a day; every answer and grading call counts against the site-wide daily budget, paced 7 s apart; questions after the budget runs out are recorded as skipped | `services/evaluations.py` | `test_runs_are_limited_per_day_and_need_ai`, `test_live_job_paces_and_counts_the_ai_budget` |
| Answer quality silently getting worse | A versioned evaluation set (23 questions) measures retrieval, grounding, refusals and injection resistance; CI fails below recall and pass-rate floors on every push | `evals/`, `scripts/run_evals.py` | `test_offline_run_meets_the_retrieval_floor`; CI step "AI evaluation set, offline" |
| Malformed model output | Structured output against a strict schema, re-validated with Pydantic before storage | `ai/client.py` | `test_schema_violation_is_reported_not_stored` |

### Supply chain and process

- **CI** runs lint, migration drift checks, 389 backend tests with a 90% coverage floor, 35 browser tests, web unit tests, the offline AI evaluation floors, and a Docker Compose smoke test on every push.
- **Logs** are structured JSON with a request ID on every line (also returned as `X-Request-ID`); query strings aren't logged. Detailed system status is admin-only; the public health check reports only up/down.
- **CodeQL** scans Python and TypeScript on every push and weekly.
- **Dependabot** opens weekly update PRs for pip, npm, GitHub Actions, and base images.
- **Secrets** are kept out of the repository; `.env` is git-ignored, and the full history was scanned during the Phase 1–4 audit.
- **Reviews:** the Phase 6 review (dependency audits, live header checks, findings and fixes) is in [SECURITY-REVIEW.md](SECURITY-REVIEW.md).

## Known limitations

These are deliberate scope choices, not oversights:

- **The CSP allows inline scripts.** Nonce-based CSP would require rendering every page per request, which is incompatible with the prerendered static shell (Next.js Cache Components). XSS defense rests on React's escaping and on never rendering raw HTML; the CSP still blocks external scripts and data exfiltration to other origins.
- **Logout ends all of a user's sessions,** not just the current one. A per-session table would allow "sign out this device only", at the cost of more state.
- **Registration still says when an email is taken.** It's rate-limited per IP; fully preventing this needs email verification, which is out of scope for a demo with no mail service.
- **Account lockout can be used to annoy a user** by failing logins on their email. That's the standard tradeoff for lockouts; the lock is short (15 minutes) and IP limits slow the attacker.
- **The per-IP limits need a trusted client-IP source.** They're only as accurate as the header named in `CLIENT_IP_HEADER` on the web server (set per hosting provider). Without it they're switched off (the API logs a warning once), and the per-account lock still protects every account.
- **Beaconing can flag legitimate pollers.** Software update checks, monitoring agents and chat clients also connect on a fixed schedule. NET-003 needs at least 10 connections over 10+ minutes at near-constant intervals to one destination, but has no allow-list yet; an analyst closes these as false positives.
- **Detection works on one upload at a time.** A burst split across two files isn't joined up, and DNS domains are grouped by their last two labels, so names under public suffixes like `co.uk` are grouped one level too high.
- **The assistant's grounding check is structural.** It verifies that citations point to sources that were provided and that statements carry one, not that the cited passage actually supports the claim. Phase 6's evaluations measure that with a model grader, which is itself an estimate.
- **Redaction is pattern-based.** It catches common secret formats and personal data, not every possible secret (for example a password written in prose).
- **AI findings are checked structurally.** The server verifies that a finding cites evidence it was given and that its techniques exist, not that the evidence proves the conclusion. That's the analyst's review; the evaluation set covers the assistant, not findings.
- **PDF fonts cover Latin, Greek, Cyrillic, Arabic and Hebrew.** Chinese, Japanese, Korean and emoji characters are left out of PDFs (the web view shows them); a CJK font would add about 16 MB to the image.
- **Synthetic threat intelligence.** The known-bad IP list is a fixed demo list, not a live feed.
- **No MFA.** It would be the next addition for a production deployment.
