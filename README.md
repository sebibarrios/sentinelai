# SentinelAI

[![CI](https://github.com/sebibarrios/sentinelai/actions/workflows/ci.yml/badge.svg)](https://github.com/sebibarrios/sentinelai/actions/workflows/ci.yml)
[![CodeQL](https://github.com/sebibarrios/sentinelai/actions/workflows/codeql.yml/badge.svg)](https://github.com/sebibarrios/sentinelai/actions/workflows/codeql.yml)

A security operations platform for small teams: upload sign-in, network, Windows and DNS logs, detect attacks with deterministic rules mapped to MITRE ATT&CK, investigate alerts down to the log lines that caused them, and manage incidents. An AI security assistant answers questions from a knowledge base of runbooks and ATT&CK references and from your investigations' evidence, citing a source for every claim; it also explains alerts and drafts incident reports. AI output is always kept separate from verified findings.

**Live demo: [sentinelai-sage.vercel.app](https://sentinelai-sage.vercel.app)**

| Demo login | Password | Role |
|---|---|---|
| `analyst@sentinel.demo` | `Basin-Raven-Amber-54` | Analyst: work alerts, create and update incidents, upload logs |
| `viewer@sentinel.demo` | `Basin-Raven-Amber-54` | Viewer: read-only |

The demo runs on free hosting, so the first request after a quiet period can take about a minute while the API wakes up. Demo accounts are reset whenever the API starts, and all data is synthetic. The AI features run on Google Gemini's free tier (Flash-Lite) with a site-wide daily cap; answers usually take a few seconds.

**Highlights**

- 15 detection rules, 13 of them mapped to MITRE ATT&CK; a 100,000-event upload is processed in about 8 seconds
- An AI assistant (RAG with hybrid search) that cites a source for every claim; on a 23-question evaluation set it passes all 23, with 100% of claims supported by their sources and no prompt-injection leaks
- Human-in-the-loop AI findings, and versioned incident reports exported to PDF with a SHA-256 hash
- Security built in and tested: Argon2id, role-based access, CSRF and CSP, an append-only audit log, and fixes for a lockout race and two denial-of-service bugs
- 390 backend tests (97% coverage), 35 browser tests, CodeQL and the AI evaluation in CI; deploys only when green

![Overview dashboard](docs/screenshots/dashboard.jpg)

## What it does

1. **Ingest.** Upload a CSV, JSON or NDJSON log file (up to 10 MB / 100,000 rows): sign-ins, network connections, Windows process and service events (event IDs 4624, 4625, 4688, 7045) and DNS queries. Column names from common exports are recognized (`EventID`, `NewProcessName`, `qname`...), outcomes are inferred where the event type implies them, and every row is validated: valid rows are stored and bad ones reported line by line, in one transaction, so an upload is never left half-stored. No log file handy? **Download a sample log** on the Log uploads page: a fresh day of activity ending now, with the demo's attacks in it. A 100,000-row file is parsed, stored, and run through every detection rule in about 8 seconds.
2. **Detect.** Fifteen rules flag what happened, each one a pure, unit-tested function; 13 have a fixed MITRE ATT&CK mapping (the other two, a burst of denied connections and a known-bad IP, aren't techniques in themselves):

   | Rule | Detects | ATT&CK |
   |---|---|---|
   | AUTH-001 | Brute force against one account | T1110.001 |
   | AUTH-002 | Password spraying across accounts | T1110.003 |
   | AUTH-003 | Successful login right after failures (critical) | T1110, T1078 |
   | AUTH-004 | Off-hours login | T1078 |
   | AUTH-005 | Login from a new source IP | T1078 |
   | WIN-001 | PowerShell running encoded or downloaded code (decodes `-EncodedCommand`) | T1059.001 |
   | WIN-002 | An Office app starting a shell (macro-laden phishing documents) | T1204.002, T1059 |
   | WIN-003 | certutil, bitsadmin, mshta, regsvr32 or rundll32 used to fetch or run code | T1218 / T1105 / T1197, per tool |
   | WIN-004 | A service installed from a user-writable folder or running a script | T1543.003 |
   | DNS-001 | DNS tunneling: many long, random-looking subdomains to one domain | T1071.004 |
   | DNS-002 | Bursts of random-looking domains that don't exist (DGA malware) | T1568.002 |
   | NET-001 | Port scan | T1046 |
   | NET-002 | Burst of denied connections | — |
   | NET-003 | Beaconing: connections at near-constant intervals | T1071 / T1071.001 |
   | IOC-001 | Traffic from or to a known-bad IP | — |

   Technique IDs come from MITRE's official ATT&CK data (v20.1, bundled), and a test fails if a rule uses an ID that doesn't exist. Every rule is also tested against look-alike benign activity (admin PowerShell scripts, `certutil -hashfile`, CDN hostnames, typos, irregular browsing). Overlapping detections merge into one alert, and re-uploading the same data never creates duplicates.
3. **Investigate.** Every alert links to its evidence rows. Dashboard figures drill down to the matching alerts and events.
4. **Respond.** Analysts promote alerts to incidents, assign owners, move them through open → investigating → contained → closed, and leave notes. Every change is recorded in the incident's history.
5. **Work the investigation.** Each incident is a workspace:
   - a **timeline** of every log event behind its alerts, oldest first, with alert markers;
   - **AI findings** that an analyst accepts, edits or rejects (see below);
   - an **ATT&CK view** by tactic, labeling each technique as verified (from a detection rule), AI-accepted, or an AI suggestion, with the evidence and rationale behind it;
   - the **assistant** in a side panel, scoped to the investigation;
   - **versioned reports**: each saved version freezes the verified evidence, the accepted AI findings and the analyst's conclusion and remediation steps, in visibly separate sections, with secrets masked. The PDF is rendered from the saved version and carries its SHA-256 hash on every page, so a printout can be matched to what was reviewed.

| Alerts from the detection rules | An alert: verified finding beside the AI's explanation |
|---|---|
| ![Alerts](docs/screenshots/alerts.jpg) | ![Alert detail](docs/screenshots/alert-detail.jpg) |

## AI assistant

![The assistant answering with a cited runbook passage](docs/screenshots/assistant.jpg)

Analysts ask questions in plain language ("Word started PowerShell on a workstation. What should I do first?") and get answers built only from retrieved sources:

- **Retrieval (RAG):** documents are split into heading-aware chunks of up to ~800 tokens with overlap, embedded into PostgreSQL with pgvector (HNSW index), and searched by meaning *and* by exact terms with PostgreSQL full-text search, merged by reciprocal rank fusion. Exact identifiers such as `T1059.001` or `4625`, which embeddings blur, are still found.
- **Knowledge base:** five original runbooks (brute force, phishing, malware on a host, DNS tunneling, privilege escalation) and MITRE ATT&CK technique descriptions ship with the app; admins can add Markdown, text or PDF documents.
- **Investigation scope:** asked from an investigation, the assistant also gets that incident's record, notes, alerts and evidence events as sources.
- **Citations checked by the server:** every source has an ID (`[K1]` a passage, `[A2]` an alert, `[E812]` a log event); citations to sources that weren't provided are removed, sentences without a citation are counted, and each answer is labeled grounded, partly grounded, not grounded, or not enough evidence. Each citation chip opens its source.
- **No guessing:** if nothing relevant is retrieved, the assistant says so and lists what evidence would help, without calling the model at all.
- **Prompt injection:** documents, log fields and earlier answers are untrusted. They're escaped inside a data block, the instructions say to ignore commands inside them, links that don't appear in the sources are stripped, and an answer that reveals the instructions (detected by a canary marker) is withheld.
- **Redaction:** passwords, tokens, API keys, emails, card and Social Security numbers are masked before anything is stored, embedded or sent to the provider; IPs, usernames and hostnames stay, because they're the evidence.

## AI findings, reviewed by analysts

![An accepted AI finding with its evidence and ATT&CK techniques](docs/screenshots/investigation-findings.jpg)

From an investigation, the AI proposes up to five findings: a conclusion, its severity and confidence, the ATT&CK techniques it shows, and the evidence IDs behind it. Before a proposal is stored, the server drops evidence IDs that weren't in what it was given, ATT&CK IDs that don't exist in MITRE's data, findings left without evidence, duplicates, and any that quote the instructions, and it tells the analyst what it removed. Proposals stay suggestions until an analyst accepts one (as is or edited; the AI's original wording is kept for comparison) or rejects it with a reason. Each decision is recorded with who made it, only accepted findings reach reports, and the same evidence is never sent to the model twice.

## AI evaluations

![AI evaluations dashboard](docs/screenshots/evaluations.jpg)

A versioned set of 23 questions measures the assistant the way an analyst uses it: same retrieval, prompt and server checks. Each run records **recall@k and MRR** (was the right passage found, and how high), **groundedness** (a model grader checks each claim against the sources it cites), **required facts**, **citation validity**, refusals of questions the sources can't answer, **prompt-injection** resistance, per-stage **latency**, tokens and estimated **cost**. Admins start live runs from the **AI evaluations** page; results, a trend across runs and each question's answer and grader verdicts are visible to every signed-in user. CI runs the set offline on every push and fails if retrieval drops below its floor. The set has already paid for itself: it found three retrieval problems, and fixing them raised offline recall@6 from 65% to 100%. On the live demo (Gemini Flash-Lite, December 14, 2026) the assistant passed 23 of 23, with 100% recall@6, 100% groundedness, every required fact, 100% valid citations and no leaks. Earlier runs passed 22; the miss was fixed by capping how many passages can come from one document, so a large reference can't crowd out a runbook.

## AI analyst

The AI also explains alerts and drafts incident reports, but it never decides what's malicious. The rules do that. Model output is:

- **labeled and stored separately** from verified findings, with the model, prompt version, and requester, and it can't change an alert or incident;
- **checked against the evidence:** indicators in a report that don't appear in the input data are removed, and the analyst sees how many;
- **protected from prompt injection:** log fields are attacker-controlled, so they reach the model only inside an escaped data block;
- **schema-validated, rate-limited, and cached**, so identical evidence isn't sent to the model twice.

It works with OpenAI or Google Gemini (set `AI_PROVIDER`), using structured outputs either way, and turns on when the API has a key for that provider. Tests use deterministic offline embeddings and a fixture model, so CI never calls a provider.

## Security

The full threat model, with the control and the proving test for each threat, is in [docs/SECURITY.md](docs/SECURITY.md), and the latest review (dependency audits, live header checks, findings and fixes) is in [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md). Highlights:

- Argon2id password hashing; sessions in `httpOnly` cookies, revoked on sign-out, password change, and deactivation
- Account lockout counted atomically, so 30 simultaneous guesses can't exceed the 5-attempt limit (regression-tested); per-IP limits against password spraying
- Role-based access (admin / analyst / viewer) enforced on the server for every protected route
- Append-only audit log (the database refuses edits and deletions) of sign-ins, account changes, uploads and AI calls
- The API refuses any request that doesn't come through the web app (shared-secret proxy); CSRF header check; Content-Security-Policy, HSTS, and clickjacking protection
- Upload validation (type, size, content, row-level schema), with files never written to disk
- Secrets and personal data masked before any text reaches the AI provider; detection that stays linear-time on hostile uploads

## Architecture

```mermaid
flowchart LR
    B[Browser] -->|HTTPS| W["Next.js web app<br/>Vercel"]
    W -->|"/api/* + shared secret"| A["FastAPI API<br/>Render"]
    A --> D[("PostgreSQL + pgvector<br/>Neon")]
    A -.->|chat + embeddings| O["Google Gemini<br/>or OpenAI"]
```

The browser only talks to the Next.js origin, which forwards `/api/*` to FastAPI. That keeps the session cookie first-party and the API unreachable from outside. Design details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Stack:** Next.js 16, React 19, TypeScript, Tailwind CSS, shadcn/ui, TanStack Query · FastAPI, SQLAlchemy 2.0, Alembic, Pydantic · PostgreSQL, pgvector · Google Gemini / OpenAI API · Docker · Pytest, Playwright · GitHub Actions, CodeQL, Dependabot

## Testing

Every push runs lint, type checks, migration checks, **390 backend tests (97% coverage, 90% minimum)**, **35 browser tests** against a production build, web unit tests, the offline AI evaluation set, a Docker Compose smoke test, and CodeQL. The API deploys only after CI passes.

```bash
# Backend: unit + API tests against real PostgreSQL (needs a sentinelai_test database)
cd backend && pytest --cov=app

# AI evaluation set, offline (no API key): add --live to use the configured model
cd backend && python -m scripts.run_evals

# Frontend: lint, types, unit tests, production build
cd frontend && npm run lint && npm run typecheck && npm run test:unit && npm run build

# End-to-end: starts the API and web app, resets a sentinelai_e2e database,
# and uses the offline AI fixture
cd frontend && npx playwright install chromium && npm run test:e2e
```

## Run locally

### With Docker

```bash
docker compose up --build --wait
docker compose exec backend python -m scripts.seed
```

Open http://localhost:3000 and sign in with a demo account (local password `SentinelDemo2026`). The seed script loads a synthetic 24-hour log so the dashboard has alerts to explore; more sample files are in [`sample-data/`](sample-data/).

### Without Docker

You need Python 3.12+, Node 20.9+ and PostgreSQL 16.

```bash
# Backend
cd backend
pip install -e ".[dev]"
export DATABASE_URL=postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinelai
alembic upgrade head
python -m scripts.seed
uvicorn app.main:app --reload            # http://localhost:8000/api/docs

# Frontend (second terminal)
cd frontend
npm install
BACKEND_URL=http://localhost:8000 npm run dev   # http://localhost:3000
```

## Deployment

To run it on AWS instead (ECS on Fargate, RDS with pgvector, Secrets Manager; about $70 a month), see [docs/AWS-DEPLOYMENT.md](docs/AWS-DEPLOYMENT.md).

The live demo is the web app on Vercel, the API on Render (Docker, defined in [`render.yaml`](render.yaml)), and PostgreSQL on Neon, all on free plans. Secrets are set on the hosts, never in the repository, and the API refuses to start in production without them.

| Variable | Where | Purpose |
|---|---|---|
| `ENVIRONMENT=production` | API | Production checks, `Secure` cookies, HSTS; turns off API docs |
| `DATABASE_URL` | API | PostgreSQL connection string. Use a direct (unpooled) connection |
| `JWT_SECRET` | API | Signs session tokens (generated by Render) |
| `PROXY_SHARED_SECRET` | API **and** web | Same value on both; the API refuses requests that don't carry it (generated by Render) |
| `SEED_PASSWORD` / `SEED_ADMIN_PASSWORD` | API | Optional: create the demo data and restore the shared demo logins on each start; the admin gets its own password |
| `DEMO_KEEP_RECENT=true` | API | Optional, for a public demo: on each start, move the synthetic timeline forward so the newest event is "now" and the dashboard never goes empty |
| `AI_PROVIDER` | API | `openai` or `gemini` (the demo uses Gemini's free tier) |
| `GEMINI_MODEL` | API | Gemini chat model (default `gemini-flash-lite-latest`: about 500 free requests a day, against about 20 for Flash) |
| `GEMINI_API_KEY` / `OPENAI_API_KEY` | API | Optional: the key for the chosen provider turns on the AI assistant, analyst and semantic search (keyword search works without it) |
| `AI_REQUESTS_PER_DAY_SITE_WIDE` | API | Daily cap on new AI requests across all users (default 250), so a public demo stays inside a free tier |
| `BACKEND_URL` | web (build time) | The API's URL; Next.js forwards `/api/*` there |
| `CLIENT_IP_HEADER` | web | Header the host sets to the visitor's IP (`x-real-ip` on Vercel), for per-IP rate limits |
| `CLIENT_IP_HEADER_POSITION` | web | `last` behind a load balancer that appends to `X-Forwarded-For` (AWS); default `first` |

## Documentation

| Document | What's in it |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How the pieces fit: request flow, data model, detection engine, job queue |
| [docs/V2-DESIGN.md](docs/V2-DESIGN.md) | The v2 design (AI assistant, investigations, evaluations), decisions and what changed during the build |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model: each threat, its control, and the test that proves it |
| [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) | The latest review: dependency audits, live checks, findings and fixes |
| [docs/AWS-DEPLOYMENT.md](docs/AWS-DEPLOYMENT.md) | Running it on AWS, step by step, with a monthly cost estimate |
| [docs/DEMO-SCRIPT.md](docs/DEMO-SCRIPT.md) | 3-minute and 10-minute walkthroughs of the live demo |
