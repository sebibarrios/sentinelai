# SentinelAI

[![CI](https://github.com/sebibarrios/sentinelai/actions/workflows/ci.yml/badge.svg)](https://github.com/sebibarrios/sentinelai/actions/workflows/ci.yml)
[![CodeQL](https://github.com/sebibarrios/sentinelai/actions/workflows/codeql.yml/badge.svg)](https://github.com/sebibarrios/sentinelai/actions/workflows/codeql.yml)

A security operations platform for small teams: upload sign-in, network, Windows and DNS logs, detect attacks with deterministic rules mapped to MITRE ATT&CK, investigate alerts down to the log lines that caused them, and manage incidents. An optional AI analyst explains alerts and drafts incident reports, and its output is always kept separate from verified findings.

**Live demo: [sentinelai-sage.vercel.app](https://sentinelai-sage.vercel.app)**

| Demo login | Password | Role |
|---|---|---|
| `analyst@sentinel.demo` | `Basin-Raven-Amber-54` | Analyst: work alerts, create and update incidents, upload logs |
| `viewer@sentinel.demo` | `Basin-Raven-Amber-54` | Viewer: read-only |

The demo runs on free hosting, so the first request after a quiet period can take about a minute while the API wakes up. Demo accounts are reset whenever the API starts, and all data is synthetic. AI analysis is turned off on the public demo (no API key); see [AI analyst](#ai-analyst) for how it works.

![Dashboard](docs/screenshots/dashboard.png)

## What it does

1. **Ingest.** Upload a CSV, JSON or NDJSON log file (up to 10 MB / 100,000 rows): sign-ins, network connections, Windows process and service events (event IDs 4624, 4625, 4688, 7045) and DNS queries. Column names from common exports are recognized (`EventID`, `NewProcessName`, `qname`...), outcomes are inferred where the event type implies them, and every row is validated, with bad rows reported line by line. The import is all-or-nothing. A 100,000-row file is parsed, stored, and run through every detection rule in about 8 seconds.
2. **Detect.** Fifteen rules flag what happened, each one a pure, unit-tested function with a fixed MITRE ATT&CK mapping:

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

| Alert with its evidence | Incidents |
|---|---|
| ![Alert detail](docs/screenshots/alert-detail.png) | ![Incidents](docs/screenshots/incidents.png) |

## AI analyst

The AI explains alerts and drafts incident reports, but it never decides what's malicious. The rules do that. Model output is:

- **labeled and stored separately** from verified findings, with the model, prompt version, and requester, and it can't change an alert or incident;
- **checked against the evidence:** indicators in a report that don't appear in the input data are removed, and the analyst sees how many;
- **protected from prompt injection:** log fields are attacker-controlled, so they reach the model only inside an escaped data block;
- **schema-validated, rate-limited, and cached**, so identical evidence isn't sent to the model twice.

It works with OpenAI or Google Gemini (set `AI_PROVIDER`), using structured outputs either way, and turns on when the API has a key for that provider. The browser tests use a deterministic offline fixture instead, so CI never calls OpenAI.

## Security

The full threat model, with the control and the proving test for each threat, is in [docs/SECURITY.md](docs/SECURITY.md). Highlights:

- Argon2id password hashing; sessions in `httpOnly` cookies, revoked on sign-out, password change, and deactivation
- Account lockout counted atomically, so 30 simultaneous guesses can't exceed the 5-attempt limit (regression-tested); per-IP limits against password spraying
- Role-based access (admin / analyst / viewer) enforced on the server for every protected route
- Append-only audit log (the database refuses edits and deletions) of sign-ins, account changes, uploads and AI calls
- The API refuses any request that doesn't come through the web app (shared-secret proxy); CSRF header check; Content-Security-Policy, HSTS, and clickjacking protection
- Upload validation (type, size, content, row-level schema), with files never written to disk

## Architecture

```mermaid
flowchart LR
    B[Browser] -->|HTTPS| W["Next.js web app<br/>Vercel"]
    W -->|"/api/* + shared secret"| A["FastAPI API<br/>Render"]
    A --> D[("PostgreSQL<br/>Neon")]
    A -.->|optional| O[OpenAI API]
```

The browser only talks to the Next.js origin, which forwards `/api/*` to FastAPI. That keeps the session cookie first-party and the API unreachable from outside. Design details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Stack:** Next.js 16, React 19, TypeScript, Tailwind CSS, shadcn/ui, TanStack Query · FastAPI, SQLAlchemy 2.0, Alembic, Pydantic · PostgreSQL · OpenAI API · Docker · Pytest, Playwright · GitHub Actions, CodeQL, Dependabot

## Testing

Every push runs lint, type checks, migration checks, **226 backend tests (97% coverage, 90% minimum)**, **24 browser tests** against a production build, a Docker Compose smoke test, and CodeQL. The API deploys only after CI passes.

```bash
# Backend: unit + API tests against real PostgreSQL (needs a sentinelai_test database)
cd backend && pytest --cov=app

# Frontend: lint, types, production build
cd frontend && npm run lint && npm run typecheck && npm run build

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
| `GEMINI_API_KEY` / `OPENAI_API_KEY` | API | Optional: the key for the chosen provider turns on the AI analyst |
| `AI_REQUESTS_PER_DAY_SITE_WIDE` | API | Daily cap on new AI requests across all users (default 250), so a public demo stays inside a free tier |
| `BACKEND_URL` | web (build time) | The API's URL; Next.js forwards `/api/*` there |
| `CLIENT_IP_HEADER` | web | Header the host sets to the visitor's IP (`x-real-ip` on Vercel), for per-IP rate limits |
