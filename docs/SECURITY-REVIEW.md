# Security review, Phase 6 (December 12, 2026)

A review of SentinelAI v2 before calling it done: dependencies, the deployed site's headers and boundaries, the new evaluation feature, and what was found and fixed along the way. The threat model and every control with its test are in [SECURITY.md](SECURITY.md); this document records what was checked, how, and the result.

## Summary

| Area | Result |
|---|---|
| Backend dependencies (46 runtime packages, installed fresh from `pyproject.toml`) | No known vulnerabilities (`pip-audit`) |
| Frontend dependencies (production and development) | No known vulnerabilities (`npm audit`) |
| Live web headers | CSP (no other origins; `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`), HSTS, `X-Frame-Options: DENY`, `nosniff`, strict referrer policy, permissions policy: all present |
| Live API headers | `Cache-Control: no-store`, `X-Frame-Options: DENY`, `nosniff` |
| Live boundaries | Evaluation API without a session: 401. The browser can't call the API host directly (CSP `connect-src 'self'`), and the API refuses calls without the web app's shared secret |
| Static analysis | CodeQL (Python, TypeScript) passing on every push |
| Tests | 386 backend tests (97% coverage), 34 browser tests, 3 web unit tests, offline AI evaluation floors; all in CI |
| Open dependency PRs | 10, listed below for a decision |

## Findings and fixes in this phase

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | **Spoofable client IP behind an AWS load balancer.** The web proxy took the *first* entry of the trusted client-IP header. That is right for Vercel's `x-real-ip`, which the platform sets itself, but an AWS Application Load Balancer *appends* to `X-Forwarded-For`, so on AWS the first entry is whatever the client typed. An attacker could have dodged per-IP sign-in limits or used them to lock out someone else's address. Not exploitable on the current Vercel deployment | Medium (for the AWS design) | `CLIENT_IP_HEADER_POSITION=last` reads the entry the load balancer added; documented in the AWS guide; unit tests in `frontend/src/lib/client-ip.test.ts` |
| 2 | **A retrieval passage labeled with the wrong section.** When a short introduction was merged into the next section, the chunk kept the introduction's heading, so the "Recognize it" sections of three runbooks were labeled only with the document title. Citations pointed at the right text under the wrong name. Found by the evaluation set | Low (quality, citation accuracy) | The merged chunk takes the section's heading; bundled documents are re-chunked on start when the chunker's output changes (`test_bundled_documents_are_rechunked_when_the_chunker_changes`) |
| 3 | **Exact identifiers ranked low in keyword search.** "What does T1110.003 describe?" ranked the T1110.003 passage 7th, below passages that only matched "ATT&CK technique". Found by the evaluation set | Low (quality) | Exact identifier matches (technique IDs, event IDs) rank first. Offline recall@6 went from 65% to 85% and MRR from 0.22 to 0.68 |
| 4 | **Build output committed to the repository.** Running the dependency audit (`pip install .`) created `backend/build/`, a copy of the source tree, which went into a commit. No secrets were in it (it mirrors tracked source), but it was stale code anyone could mistake for the real thing. Found by the recheck | Low (hygiene) | Removed, and `backend/build/` added to `.gitignore` |
| 5 | **An interrupted evaluation run blocked new ones for an hour.** If the server restarted mid-run (a deploy or a settings change), the run stayed "running" until a one-hour timeout, and only one run may be active. Found by the recheck | Low (availability of an admin feature) | A run whose background job has ended is marked failed at once (`test_a_run_whose_job_died_is_failed_at_once_and_unblocks_new_runs`) |

## The evaluation feature's own controls

| Threat | Control | Proven by |
|---|---|---|
| Anyone draining the free AI quota with evaluation runs | Starting a run is admin-only; one run at a time; 3 runs a day site-wide; every model call (answers and grading) counts against the same site-wide daily AI budget, and a run that hits it records the remaining questions as skipped instead of failing | `test_viewers_read_runs_but_only_admins_start_them`, `test_admin_run_executes_as_a_job`, `test_runs_are_limited_per_day_and_need_ai`, `test_live_job_paces_and_counts_the_ai_budget` |
| Hitting the provider's per-minute limit | Live runs wait 7 seconds before each model call (configurable) | `test_pacing_waits_before_each_model_call` |
| A grader that can be steered by the answer it grades | The answer and sources reach the grader inside the same escaped data block as other untrusted text, and its instructions say to ignore instructions inside them | `test_grader_scoring` |
| Results that overstate safety | Pass/fail is decided on what an analyst would see after the server's checks; attempts the checks caught (a leaked prompt withheld, a link removed) are counted separately, so a blocked attack still fails its question | `test_live_failures_are_explained` |
| A run silently left "running" | A run whose job died is marked failed after an hour | `test_a_run_left_running_is_marked_failed` |
| Retrieval quietly getting worse | CI runs the offline set on every push and fails below 80% recall@6 or 80% pass rate, or on any leaked prompt or foreign link | CI step "AI evaluation set, offline" |
| Unaudited spending | Starting a run is recorded in the audit log | `test_admin_run_executes_as_a_job` |

## How each check was run

- **Backend dependencies:** `pip install .` into a fresh virtual environment, `pip freeze`, then `pip-audit -r requirements.txt --no-deps`. Auditing the build machine's Python instead would report packages SentinelAI doesn't use.
- **Frontend dependencies:** `npm audit` and `npm audit --omit=dev` in `frontend/`.
- **Headers and boundaries:** fetched from the deployed site in a browser (December 12, 2026): `/login` for web headers, `/api/v1/health` for API headers, `/api/v1/evaluations/runs` without a session, and a direct cross-origin call to the API host.
- **Secret scanning:** the full Git history was scanned for secrets during the Phase 1–4 audit. A repeat scan in this phase was not run: downloading a scanning tool into the review environment was blocked by that environment's safety checks. GitHub secret scanning on the repository, or running `gitleaks git .` locally, would cover it.

## Open dependency update PRs

Dependabot has 10 open pull requests. None fixes a known vulnerability (both audits are clean), so none is urgent. Merging is the owner's decision:

| PR | Update | Notes |
|---|---|---|
| #16 | 15 npm minor and patch updates | Low risk; CI must pass |
| #10 | Python 3.12 → 3.15 base image | Major runtime change; test fully first |
| #9, #8, #7, #1 | GitHub Actions `upload-artifact`, `checkout`, `setup-python`, `setup-node` major versions | Usually safe; CI runs them |
| #6 | TypeScript 5.9 → 7.0 | Fails the build today; needs code changes |
| #5 | `@types/node` 20 → 26 | Should match the Node version (22) in the Dockerfile; hold |
| #4 | ESLint 9 → 10 | Config changes likely |
| #2 | Node 22 → 26 base image | Major runtime change; test fully first |

## Remaining limitations

Unchanged from [SECURITY.md](SECURITY.md#known-limitations): inline scripts allowed by the CSP (static prerendering), no MFA, pattern-based redaction, structural (not semantic) checks on AI findings, and registration revealing taken emails. Model grading in evaluations is itself an estimate: failed questions show the answer and the grader's per-claim verdicts so a person can check them.
