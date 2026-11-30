# VulnTrace AI - Render Deployment

## Deployment Steps

1. Push this repository to GitHub.
2. Open Render and select New -> Blueprint.
3. Connect the VulnTrace AI GitHub repository.
4. Select the release branch.
5. Enter your existing Neon connection string as NEON_DATABASE_URL.
6. Do not create a new database.
7. Wait for deployment and the /health check.
8. Register a separate test account.
9. Import sample_reports/demo_report.json manually.

## Important Notes

- Never upload .env, database files, backups, or credentials.
- Render free services may sleep when idle.
- Local Ollama on your Windows laptop is not accessible to Render.
- Do not run migrations against the existing Neon database.
- This deployment is for testing, not a production reliability guarantee.