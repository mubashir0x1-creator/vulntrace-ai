# Release Audit

## Regression fixes in this release
- Removed the built-in demo-loader route and demo buttons from both Import and Reports pages. The bundled sample JSON remains a test fixture only; it is not loadable through the UI.
- Finding detail GET requests display cached AI analysis only and never start a local model call.
- Verification evidence submission is stored immediately for manual review and does not wait on local AI.
- Added regression tests for the demo-loader removal and synchronous AI-call regressions.

## Neon connection performance
- Added a process-local Psycopg connection pool for application requests. Connections are checked out per request and returned to the pool when the existing `db.close()` calls run.
- Pool sizing is bounded to 1-5 connections per application process. The first request may still wait for the initial Neon connection; subsequent requests should reuse warm connections. Actual latency must be measured in the user's Neon region and deployment.
- Added adapter tests for pooled checkout/return, idempotent close, and lazy bounded pool creation.

## Verification status
- Local regression suite: 27 tests passed with `python -m pytest -v`.
- Live Neon connection and schema validation: passed with `setup_neon.py`; existing records were preserved and row counts and relational integrity checks were confirmed.
- Application smoke test against Neon: dashboard and Triage loaded, and a demo report import completed (5 raw findings, 4 unique, 1 duplicate).
- Render production deployment and deployed-environment verification: pending. Do not describe the release as production-deployed until those checks are completed.
