"""Configure a local .env and validate the existing VulnTrace Neon database.

This script is intentionally read-only against Neon. It does not create,
alter, delete, import, or overwrite any database objects or records.
"""
from __future__ import annotations

import getpass
import os
import secrets
import sys
from pathlib import Path

from dotenv import load_dotenv, set_key

ROOT = Path(__file__).resolve().parent
ENV_FILE = ROOT / ".env"
TABLES = {
    "users": {"id", "username", "password_hash", "created_at"},
    "reports": {"id", "user_id", "name", "source_format", "uploaded_at"},
    "findings": {
        "id", "report_id", "title", "severity", "confidence", "description",
        "evidence", "asset", "status", "created_at", "evidence_quality",
        "risk_score", "duplicate_key", "duplicate_of", "duplicate_count",
        "verification_status", "verification_evidence", "verified_at",
    },
    "analyses": {"id", "finding_id", "analysis_type", "content", "source", "created_at"},
    "remediation": {"id", "finding_id", "recommendation", "verification", "created_at"},
    "verifications": {"id", "finding_id", "evidence", "result", "ai_assessment", "created_at"},
}

def configure_environment() -> None:
    load_dotenv(ENV_FILE)
    url = os.environ.get("NEON_DATABASE_URL", "").strip()
    if not url:
        url = getpass.getpass("Paste Neon connection string (input hidden): ").strip()
    if not url.startswith(("postgresql://", "postgres://")):
        raise RuntimeError("A valid PostgreSQL/Neon connection string is required.")

    ENV_FILE.touch(exist_ok=True)
    set_key(str(ENV_FILE), "NEON_DATABASE_URL", url)

    secret = os.environ.get("VULNTRACE_SECRET_KEY", "").strip()
    if not secret:
        load_dotenv(ENV_FILE, override=True)
        secret = os.environ.get("VULNTRACE_SECRET_KEY", "").strip()
    if not secret:
        secret = secrets.token_urlsafe(48)
    set_key(str(ENV_FILE), "VULNTRACE_SECRET_KEY", secret)

    defaults = {
        "APP_ENV": "development",
        "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
        "OLLAMA_MODEL": "qwen2.5:1.5b",
        "OLLAMA_TIMEOUT_SECONDS": "120",
        "RATELIMIT_STORAGE_URI": "memory://",
    }
    for key, default in defaults.items():
        value = os.environ.get(key, "").strip() or default
        set_key(str(ENV_FILE), key, value)
    load_dotenv(ENV_FILE, override=True)

def validate_neon() -> int:
    # Import after loading .env so the database adapter sees the connection URL.
    from db import connect_postgres

    connection = None
    try:
        connection = connect_postgres()
        rows = connection.execute(
            """SELECT table_name, column_name
               FROM information_schema.columns
               WHERE table_schema = 'public'
                 AND table_name = ANY(%s::text[])""",
            (list(TABLES),),
        ).fetchall()
        actual = {}
        for row in rows:
            actual.setdefault(row["table_name"], set()).add(row["column_name"])

        missing_tables = sorted(set(TABLES) - set(actual))
        missing_columns = {
            table: sorted(columns - actual.get(table, set()))
            for table, columns in TABLES.items()
            if columns - actual.get(table, set())
        }
        if missing_tables or missing_columns:
            if missing_tables:
                print("Missing VulnTrace tables: " + ", ".join(missing_tables))
            for table, columns in missing_columns.items():
                print(f"{table} is missing columns: {', '.join(columns)}")
            print("No database changes were made. Existing schema was left untouched.")
            return 2

        counts = {}
        for table in TABLES:
            counts[table] = connection.execute(
                f"SELECT COUNT(*) AS total FROM {table}"
            ).fetchone()["total"]

        orphan_checks = {
            "reports without users": """SELECT COUNT(*) AS total FROM reports r
                LEFT JOIN users u ON u.id = r.user_id WHERE u.id IS NULL""",
            "findings without reports": """SELECT COUNT(*) AS total FROM findings f
                LEFT JOIN reports r ON r.id = f.report_id WHERE r.id IS NULL""",
            "analyses without findings": """SELECT COUNT(*) AS total FROM analyses a
                LEFT JOIN findings f ON f.id = a.finding_id WHERE f.id IS NULL""",
            "remediation without findings": """SELECT COUNT(*) AS total FROM remediation m
                LEFT JOIN findings f ON f.id = m.finding_id WHERE f.id IS NULL""",
            "verifications without findings": """SELECT COUNT(*) AS total FROM verifications v
                LEFT JOIN findings f ON f.id = v.finding_id WHERE f.id IS NULL""",
        }
        orphan_counts = {
            label: connection.execute(query).fetchone()["total"]
            for label, query in orphan_checks.items()
        }
        print("\nNeon schema validated. Existing data preserved.")
        print("Record counts:")
        for table, count in counts.items():
            print(f"  {table}: {count}")
        broken = {label: count for label, count in orphan_counts.items() if count}
        if broken:
            print("\nData integrity warnings:")
            for label, count in broken.items():
                print(f"  {label}: {count}")
            print("Fix these data relationships before treating the database as production-ready.")
            return 3
        print("Relational integrity checks: passed")
        print("Neon connection: ready")
        return 0
    except Exception as exc:
        print(f"Neon validation failed ({type(exc).__name__}).")
        print("Check the connection string, Neon project status, and network access. Secret values are not displayed.")
        return 1
    finally:
        if connection is not None:
            connection.close()

if __name__ == "__main__":
    try:
        configure_environment()
    except Exception as exc:
        print(f"Setup failed ({type(exc).__name__}): {exc}")
        raise SystemExit(1)
    raise SystemExit(validate_neon())
