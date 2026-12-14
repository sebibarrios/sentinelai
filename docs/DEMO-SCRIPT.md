# SentinelAI demo script

Two versions: a **3-minute** tour for a screening call or a recorded video, and a **10-minute** walkthrough for a technical interview. Both use the live demo at [sentinelai-sage.vercel.app](https://sentinelai-sage.vercel.app) and the analyst login from the README.

## Before you start (5 minutes ahead)

1. **Wake the API.** It runs on a free host that sleeps after a quiet period. Open the site and sign in as `analyst@sentinel.demo`; the first load can take about a minute.
2. **Open these tabs** so nothing loads live while you talk:
   - Overview (`/dashboard`)
   - Incidents → **INC-0005** ("Suspicious PowerShell on WS-07: encoded command"): the investigation with an accepted AI finding and a saved report. Visitors share the analyst login, so if it's been changed, any incident with alerts works
   - **AI evaluations** (`/evaluations`)
3. **For a live upload, use Log uploads → Download a sample log.** It generates a fresh day of sign-in, network, Windows and DNS logs ending now, with attacks in it, so uploading it always works and its alerts appear on the dashboard (limited to 5 a user per hour). The files in `sample-data/` are less useful on the shared demo: an identical file is refused as a duplicate, and their October timestamps put their alerts outside the 24-hour view.
4. **The encoded-PowerShell alert already has an AI explanation,** so its button reads **Regenerate**. Click it only if you want to show a live model call.
4. **If the AI is slow or out of its daily quota:** everything AI-generated you need has already been saved (accepted findings, the report, evaluation runs), so show those instead of generating new output. Say so plainly: "it's on a free tier with a daily cap."

## 3-minute version

| Time | Show | Say |
|---|---|---|
| 0:00 | **Overview** | "SentinelAI is a security operations platform I built end to end: Next.js, FastAPI and PostgreSQL. You upload logs, deterministic rules detect attacks and map them to MITRE ATT&CK, and analysts investigate with an AI assistant that has to cite its sources." |
| 0:20 | **Log uploads** → **Download a sample log** → upload it | "A day of sign-in, network, Windows and DNS logs. Every row is validated, then all 15 detection rules run; a 100,000-row file takes about 8 seconds." |
| 0:45 | **Alerts** → open an encoded-PowerShell alert | "Each alert links to the exact log lines that caused it. The rule decoded the base64 command. The ATT&CK technique here is verified: it comes from the rule, not from the AI." |
| 1:15 | **Incidents → INC-0005**, **AI findings** tab | "The AI proposes findings, but an analyst has to accept, edit or reject each one. The server checks every evidence ID and ATT&CK technique the model cites and drops anything it made up." |
| 1:45 | **ATT&CK** tab | "Techniques are labeled by where they came from: verified by a rule, accepted from the AI, or still a suggestion." |
| 2:05 | **Reports** tab → open the saved version → **PDF** | "Reports are versioned snapshots. The PDF carries a SHA-256 hash, so a printout can be matched to what was reviewed." |
| 2:25 | **AI evaluations** | "And I measure the AI. A versioned set of 23 questions checks retrieval, whether every claim is backed by its source, refusals and prompt injection. On Gemini it passes all 23, with answers in a few seconds. It also caught three retrieval problems, which I fixed." |
| 2:50 | — | "Everything runs on free tiers, with 390 backend tests, 35 browser tests and the evaluation in CI. Happy to go deeper on any part." |

## 10-minute version

### 1. The problem and the shape of the system (1 minute)

- **Show:** Overview.
- **Say:** "Small security teams get logs from many places and need to answer three questions fast: what happened, how bad is it, and what do I do. I wanted the deterministic part to be trustworthy and testable, and the AI part to be useful but always checkable."
- **Point at** the architecture in the README if screen sharing the repo: browser → Next.js → FastAPI → PostgreSQL with pgvector → Gemini. "The browser only ever talks to Next.js. The API refuses anything that doesn't come through it with a shared secret."

### 2. Ingest and detect (2 minutes)

- **Do:** Log uploads → **Download a sample log** → upload it, then **Review these alerts**. To show validation, upload `sample-data/with_errors.csv`: it reports bad rows line by line (if someone uploaded it before, the duplicate refusal makes the point instead).
- **Say:** "Uploads are all-or-nothing and validated row by row. Fifteen rules run: brute force, password spraying, encoded PowerShell, Office spawning a shell, DNS tunneling, beaconing and more. Each is a pure function with tests, including look-alike benign activity like `certutil -hashfile` or CDN hostnames."
- **Story to tell if asked about performance:** a windowed rule was quadratic; a hostile 20,000-event upload took about 12 seconds per rule. Rewritten to linear time, it takes under 0.1 seconds, and a CI test keeps it that way.

### 3. Investigate (2 minutes)

- **Do:** Alerts → an encoded-PowerShell or DNS-tunneling alert → evidence rows → the saved AI explanation beside the verified finding (**Regenerate** makes a live model call).
- **Say:** "The rule decides what's malicious; the AI only explains. Its output is stored and labeled separately, can't change the alert, and any indicator it mentions that isn't in the evidence is removed."
- **Do:** Incidents → INC-0005 → **Timeline**, then **AI findings**.
- **Say:** "This is human in the loop. Proposed findings stay suggestions until an analyst accepts, edits or rejects them, and every decision goes in the incident's history."

### 4. The assistant (2 minutes)

- **Do:** AI assistant → ask *"Word started PowerShell on a workstation. What should I check first?"*
- **Say:** "Retrieval is hybrid: pgvector embeddings plus PostgreSQL full-text search, merged by rank fusion, so exact identifiers like T1059.001 or event ID 4625 still match. Every sentence needs a citation, and the server checks each one against the sources it actually sent. Each answer is labeled grounded, partly grounded or not enough evidence."
- **Optional:** ask *"What's the best pizza in Tampa?"* — it says it has no relevant sources and doesn't call the model at all.
- **Security point:** "Documents and log fields are untrusted. They're escaped inside a data block, secrets are masked before anything leaves the server, links not in the sources are stripped, and a canary marker withholds any answer that leaks the instructions."

### 5. Reports (1 minute)

- **Do:** INC-0005 → **Reports** → saved version → **Download PDF**.
- **Say:** "Verified evidence, accepted AI findings and the analyst's conclusions are in visibly separate sections. The PDF is rendered from an immutable snapshot with its hash on every page."

### 6. Measuring the AI (1.5 minutes)

- **Do:** AI evaluations → metric cards and the trend chart → expand a question to show its answer, sources and the grader's verdict on each claim.
- **Say:** "Twenty-three questions: runbooks, ATT&CK, questions it must refuse, and prompt injections. Each run measures recall@k and MRR, groundedness graded claim by claim, citation validity, latency and cost. The latest live run on Gemini Flash-Lite scored 23 of 23, with 100% groundedness, every required fact and no leaks."
- **The failure I fixed properly:** "Two earlier runs scored 22: one question failed because search filled every slot with ATT&CK entries, so the answer missed certutil from the runbook. I kept the test strict and fixed retrieval instead, capping passages per document. The trend chart shows the step."
- **The engineering story:** "The evaluation found two bugs on its first run: a chunk labeled with the wrong section, and exact technique IDs ranking 7th. Fixing them, plus the per-document cap, took offline recall from 65% to 100%. CI now fails any change that drops retrieval below its floor."
- **Bonus story:** "The first live run hit Gemini's free limit of about 20 requests a day on the bigger model. I measured both models on the same questions, saw no quality difference, and switched to Flash-Lite, which allows about 500."

### 7. Security and delivery (30 seconds)

- **Say:** "Argon2id passwords, httpOnly session cookies, role-based access on every route, CSRF checks, a strict Content-Security-Policy, and an audit log the database itself won't let anyone edit. I found and fixed a race where 17 of 30 simultaneous password guesses got past a 5-attempt lockout. CI runs 390 backend tests at 97% coverage, 35 browser tests, CodeQL and the evaluation gate, and the API deploys only when it's green."

## Questions that often come next

| Question | Where to go |
|---|---|
| "How do you stop the AI from making things up?" | Assistant answer citations → AI evaluations groundedness |
| "What happens with prompt injection?" | Evaluation injection questions; the INC-0006 note the model flagged instead of obeying |
| "How would this run in production?" | `docs/AWS-DEPLOYMENT.md`: ECS on Fargate, RDS with pgvector, Secrets Manager, about $70 a month |
| "What would you do next?" | MFA; a per-document cap in retrieval (the failing evaluation question); moving the job worker out of the API process |
| "How did you test it?" | `docs/SECURITY.md`: every threat with its control and the test that proves it |
