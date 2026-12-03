from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from psycopg.conninfo import make_conninfo

from backend.db import connect, init_db


def test_postgres_schema_and_qmark_adapter():
    """Exercise the production PostgreSQL schema without touching shared data."""
    base_dsn = os.environ.get("DATABASE_URL")
    if not base_dsn:
        pytest.skip("PostgreSQL service is available only in the postgres-integration CI job")
    schema = f"atdev_ci_{uuid4().hex}"

    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{schema}"')

    isolated_dsn = make_conninfo(base_dsn, options=f"-c search_path={schema}")
    db_path = Path("/tmp/atdev-postgres-ci-unused.db")

    try:
        init_db(db_path, isolated_dsn)
        db = connect(db_path, isolated_dsn)
        try:
            now = "2026-01-01T00:00:00+00:00"
            inserted = db.execute(
                """
                INSERT INTO users
                    (name, email, password_hash, email_verified, created_at, updated_at)
                VALUES (?, ?, ?, 0, ?, ?)
                RETURNING id
                """,
                ("CI User", "ci-user@example.test", "test-hash", now, now),
            ).fetchone()
            user_id = int(inserted["id"])
            db.commit()

            row = db.execute(
                "SELECT id, email FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            assert row["email"] == "ci-user@example.test"

            with pytest.raises(psycopg.IntegrityError):
                db.execute(
                    """
                    INSERT INTO users
                        (name, email, password_hash, email_verified, created_at, updated_at)
                    VALUES (?, ?, ?, 0, ?, ?)
                    """,
                    ("Duplicate", "CI-USER@example.test", "test-hash", now, now),
                )
            db.rollback()

            count = db.execute("SELECT count(*) AS total FROM users").fetchone()
            assert count["total"] == 1
        finally:
            db.close()
    finally:
        with psycopg.connect(base_dsn, autocommit=True) as admin:
            admin.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
