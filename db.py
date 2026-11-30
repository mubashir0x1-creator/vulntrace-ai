"""Backend selection and compatibility helpers for VulnTrace storage."""

from pathlib import Path
import atexit
import os
import sqlite3
import threading

from dotenv import load_dotenv
import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
DATABASE = BASE_DIR / "database" / "vulntrace.db"

INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg.IntegrityError)

# One pool per application process. Connections are checked out per request
# and returned to the pool by DatabaseConnection.close().
_POSTGRES_POOL = None
_POSTGRES_POOL_LOCK = threading.Lock()
_POSTGRES_POOL_MIN_SIZE = 1
_POSTGRES_POOL_MAX_SIZE = 5
_POSTGRES_POOL_TIMEOUT = 10


def using_postgres():
    """Return whether the Neon backend is configured."""

    return bool(os.environ.get("NEON_DATABASE_URL", "").strip())


def connect_postgres():
    """Open a standalone TLS-protected PostgreSQL connection.

    Used by one-off setup and migration utilities. Normal application
    requests use the connection pool returned by get_postgres_pool().
    """
    connection_url = os.environ.get("NEON_DATABASE_URL", "").strip()
    if not connection_url:
        raise RuntimeError("NEON_DATABASE_URL is not configured.")

    connection = psycopg.connect(
        connection_url,
        row_factory=dict_row,
        connect_timeout=10,
        sslmode="require",
    )
    return DatabaseConnection(connection, backend="postgres")


def get_postgres_pool():
    """Return the process-local Neon connection pool, creating it lazily.

    The pool opens its minimum connection in the background. This avoids
    creating a new TLS connection for every page request while keeping
    application import/startup independent from Neon availability.
    """
    global _POSTGRES_POOL

    if _POSTGRES_POOL is None:
        with _POSTGRES_POOL_LOCK:
            if _POSTGRES_POOL is None:
                connection_url = os.environ.get("NEON_DATABASE_URL", "").strip()
                if not connection_url:
                    raise RuntimeError("NEON_DATABASE_URL is not configured.")

                pool = ConnectionPool(
                    conninfo=connection_url,
                    min_size=_POSTGRES_POOL_MIN_SIZE,
                    max_size=_POSTGRES_POOL_MAX_SIZE,
                    timeout=_POSTGRES_POOL_TIMEOUT,
                    kwargs={
                        "row_factory": dict_row,
                        "connect_timeout": 10,
                        "sslmode": "require",
                    },
                    open=False,
                    name="vulntrace-neon",
                )
                pool.open(wait=False)
                _POSTGRES_POOL = pool

    return _POSTGRES_POOL


def close_postgres_pool():
    """Close the process-local pool during a normal process shutdown."""
    global _POSTGRES_POOL
    with _POSTGRES_POOL_LOCK:
        pool = _POSTGRES_POOL
        _POSTGRES_POOL = None
    if pool is not None:
        pool.close()


atexit.register(close_postgres_pool)


class DatabaseConnection:
    """Small adapter retaining SQLite-style query calls on both backends."""

    def __init__(self, connection, backend, release_callback=None):
        self.connection = connection
        self.backend = backend
        self.release_callback = release_callback
        self._closed = False

    def execute(self, query, params=None):
        if self.backend == "postgres":
            query = convert_qmark_placeholders(query)
        return self.connection.execute(query, () if params is None else params)

    def insert_id(self, query, params=()):
        """Execute an INSERT and return its generated ``id``."""

        if self.backend == "postgres":
            statement = query.rstrip().rstrip(";")
            row = self.execute(f"{statement} RETURNING id", params).fetchone()
            if row is None:
                raise RuntimeError("The database did not return an inserted id.")
            return row["id"]

        return self.execute(query, params).lastrowid

    def executescript(self, script):
        """Run a SQLite schema script; PostgreSQL setup is explicit."""

        if self.backend != "sqlite":
            raise RuntimeError(
                "PostgreSQL schema setup is performed by migrate_to_postgres.py."
            )
        return self.connection.executescript(script)

    def commit(self):
        return self.connection.commit()

    def rollback(self):
        return self.connection.rollback()

    def close(self):
        """Return pooled connections or close standalone/SQLite connections."""
        if self._closed:
            return None
        self._closed = True
        if self.release_callback is not None:
            return self.release_callback(self.connection)
        return self.connection.close()


def get_db():
    """Get a pooled Neon connection or a normal SQLite connection."""

    if using_postgres():
        pool = get_postgres_pool()
        connection = pool.getconn(timeout=_POSTGRES_POOL_TIMEOUT)
        return DatabaseConnection(
            connection,
            backend="postgres",
            release_callback=pool.putconn,
        )

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return DatabaseConnection(connection, backend="sqlite")


def convert_qmark_placeholders(query):
    """Translate SQLite ``?`` parameters to Psycopg ``%s`` parameters.

    Question marks inside quoted strings, quoted identifiers, and SQL comments
    are left unchanged.
    """

    output = []
    index = 0
    quote = None
    in_line_comment = False
    in_block_comment = False

    while index < len(query):
        char = query[index]
        following = query[index + 1] if index + 1 < len(query) else ""

        if in_line_comment:
            output.append(char)
            if char == "\n":
                in_line_comment = False
            index += 1
            continue

        if in_block_comment:
            output.append(char)
            if char == "*" and following == "/":
                output.append(following)
                index += 2
                in_block_comment = False
            else:
                index += 1
            continue

        if quote:
            output.append(char)
            if char == quote:
                if following == quote:
                    output.append(following)
                    index += 2
                    continue
                quote = None
            elif char == "\\" and following:
                output.append(following)
                index += 2
                continue
            index += 1
            continue

        if char == "-" and following == "-":
            output.extend((char, following))
            index += 2
            in_line_comment = True
        elif char == "/" and following == "*":
            output.extend((char, following))
            index += 2
            in_block_comment = True
        elif char in ("'", '"'):
            quote = char
            output.append(char)
            index += 1
        elif char == "?":
            output.append("%s")
            index += 1
        else:
            output.append(char)
            index += 1

    return "".join(output)
