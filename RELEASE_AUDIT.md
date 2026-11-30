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
- Core and regression unit tests can run locally with `python -m pytest -v`.
- This package has not been verified against a live Neon database or deployed production environment. Do not describe it as production-tested until those environment checks are completed.
