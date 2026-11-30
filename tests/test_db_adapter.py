import os
import sys
import unittest
from unittest.mock import Mock, patch

try:
    import psycopg
    import db
except ImportError as dependency_error:
    raise unittest.SkipTest(f"Database adapter tests require project dependencies: {dependency_error}")


class FakeCursor:
    def __init__(self, row=None, rows=None, lastrowid=None):
        self.row = row
        self.rows = rows or []
        self.lastrowid = lastrowid

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self, cursor=None):
        self.cursor = cursor or FakeCursor(row={"id": 42})
        self.calls = []
        self.closed = False

    def execute(self, query, params=()):
        self.calls.append((query, params))
        return self.cursor

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        self.closed = True


class FakeSQLiteConnection(FakeConnection):
    row_factory = None


class DatabaseAdapterTests(unittest.TestCase):
    def test_qmark_conversion_skips_strings_and_comments(self):
        query = """SELECT '?', "?", value FROM items
        WHERE id = ? /* ? */ -- ?
        AND owner_id = ?"""
        expected = """SELECT '?', "?", value FROM items
        WHERE id = %s /* ? */ -- ?
        AND owner_id = %s"""
        self.assertEqual(db.convert_qmark_placeholders(query), expected)

    def test_postgres_execute_converts_placeholders_and_binds_values(self):
        raw = FakeConnection()
        connection = db.DatabaseConnection(raw, backend="postgres")

        connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("sample",),
        )

        self.assertEqual(
            raw.calls,
            [("SELECT id FROM users WHERE username = %s", ("sample",))],
        )

    def test_postgres_insert_id_uses_returning(self):
        raw = FakeConnection(cursor=FakeCursor(row={"id": 73}))
        connection = db.DatabaseConnection(raw, backend="postgres")

        result = connection.insert_id(
            "INSERT INTO users (username) VALUES (?)",
            ("sample",),
        )

        self.assertEqual(result, 73)
        self.assertEqual(
            raw.calls[0],
            ("INSERT INTO users (username) VALUES (%s) RETURNING id", ("sample",)),
        )

    def test_sqlite_insert_id_remains_supported(self):
        raw = FakeSQLiteConnection(cursor=FakeCursor(lastrowid=19))
        connection = db.DatabaseConnection(raw, backend="sqlite")

        result = connection.insert_id(
            "INSERT INTO users (username) VALUES (?)",
            ("sample",),
        )

        self.assertEqual(result, 19)
        self.assertEqual(
            raw.calls[0],
            ("INSERT INTO users (username) VALUES (?)", ("sample",)),
        )

    def test_get_db_checks_out_and_returns_pooled_postgres_connection(self):
        raw = FakeConnection()
        pool = Mock()
        pool.getconn.return_value = raw

        with (
            patch.dict(os.environ, {"NEON_DATABASE_URL": "mocked-url"}),
            patch("db.get_postgres_pool", return_value=pool),
        ):
            wrapped = db.get_db()

        self.assertEqual(wrapped.backend, "postgres")
        pool.getconn.assert_called_once_with(timeout=10)
        wrapped.close()
        pool.putconn.assert_called_once_with(raw)
        self.assertFalse(raw.closed)

    def test_pooled_connection_close_is_idempotent(self):
        raw = FakeConnection()
        release = Mock()
        wrapped = db.DatabaseConnection(
            raw, backend="postgres", release_callback=release
        )

        wrapped.close()
        wrapped.close()

        release.assert_called_once_with(raw)
        self.assertFalse(raw.closed)

    def test_postgres_pool_is_created_lazily_with_bounded_size(self):
        fake_pool = Mock()
        with (
            patch.dict(os.environ, {"NEON_DATABASE_URL": "mocked-url"}),
            patch("db._POSTGRES_POOL", None),
            patch("db.ConnectionPool", return_value=fake_pool) as pool_factory,
        ):
            result = db.get_postgres_pool()

        self.assertIs(result, fake_pool)
        kwargs = pool_factory.call_args.kwargs
        self.assertEqual(kwargs["min_size"], 1)
        self.assertEqual(kwargs["max_size"], 5)
        self.assertEqual(kwargs["timeout"], 10)
        self.assertEqual(kwargs["kwargs"]["sslmode"], "require")
        self.assertEqual(kwargs["kwargs"]["connect_timeout"], 10)
        self.assertFalse(kwargs["open"])
        fake_pool.open.assert_called_once_with(wait=False)

    def test_get_db_selects_sqlite_with_connection_mocked(self):
        raw = FakeSQLiteConnection()
        with (
            patch.dict(os.environ, {"NEON_DATABASE_URL": ""}),
            patch("db.sqlite3.connect", return_value=raw) as connect,
        ):
            wrapped = db.get_db()

        self.assertEqual(wrapped.backend, "sqlite")
        connect.assert_called_once_with(db.DATABASE)
        self.assertEqual(raw.calls, [("PRAGMA foreign_keys = ON", ())])

    def test_integrity_error_tuple_covers_both_backends(self):
        self.assertIsInstance(sqlite_error(), db.INTEGRITY_ERRORS)
        self.assertIsInstance(psycopg.IntegrityError(), db.INTEGRITY_ERRORS)


def sqlite_error():
    import sqlite3

    return sqlite3.IntegrityError()


class ApplicationRouteTests(unittest.TestCase):

    def test_state_changing_request_requires_csrf_token(self):
        with patch.dict(os.environ, {"VULNTRACE_SECRET_KEY": "offline-test-only"}):
            sys.modules.pop("app", None)
            import app

            client = app.app.test_client()
            response = client.post("/login", data={"username": "x", "password": "y"})
            self.assertEqual(response.status_code, 400)
            sys.modules.pop("app", None)

    def test_auth_form_contains_csrf_token_and_logout_is_post_only(self):
        with patch.dict(os.environ, {"VULNTRACE_SECRET_KEY": "offline-test-only"}):
            sys.modules.pop("app", None)
            import app

            client = app.app.test_client()
            response = client.get("/login")
            self.assertEqual(response.status_code, 200)
            self.assertIn(b'name="csrf_token"', response.data)
            self.assertEqual(client.get("/logout").status_code, 405)
            self.assertTrue(app.app.config["SESSION_COOKIE_HTTPONLY"])
            self.assertEqual(app.app.config["SESSION_COOKIE_SAMESITE"], "Lax")
            sys.modules.pop("app", None)

    def test_public_auth_pages_do_not_connect_to_either_database(self):
        with patch.dict(os.environ, {"VULNTRACE_SECRET_KEY": "offline-test-only"}):
            with patch("db.get_db") as get_db:
                sys.modules.pop("app", None)
                import app

                client = app.app.test_client()
                self.assertEqual(client.get("/").status_code, 200)
                self.assertEqual(client.get("/login").status_code, 200)
                self.assertEqual(client.get("/register").status_code, 200)
                get_db.assert_not_called()
                sys.modules.pop("app", None)


if __name__ == "__main__":
    unittest.main()
