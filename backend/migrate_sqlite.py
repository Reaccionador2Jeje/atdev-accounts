from __future__ import annotations

import argparse
import os
import sqlite3
from pathlib import Path

import psycopg

from .db import init_db

TABLES = (
    "users",
    "oauth_clients",
    "sessions",
    "api_keys",
    "oauth_grants",
    "oauth_authorize_requests",
    "oauth_codes",
    "oauth_refresh_tokens",
    "app_settings",
)
IDENTITY_TABLES = ("users", "sessions", "api_keys", "oauth_clients", "oauth_grants", "oauth_codes", "oauth_refresh_tokens")


def migrate(sqlite_path: Path, database_url: str, signing_key_path: Path | None = None) -> dict[str, int]:
    if not sqlite_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {sqlite_path}")

    init_db(Path("/tmp/atdev-migration-unused.db"), database_url)
    source = sqlite3.connect(f"file:{sqlite_path.resolve()}?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    target = psycopg.connect(database_url)

    try:
        with target.cursor() as cursor:
            # Refuse to mix datasets: the destination must be a fresh Neon database.
            for table in TABLES:
                cursor.execute(f"SELECT COUNT(*) FROM {table}")
                count = cursor.fetchone()[0]
                if count:
                    raise RuntimeError(
                        f"Destination table {table!r} already contains {count} rows; "
                        "migration stopped without changing it."
                    )

        counts: dict[str, int] = {}
        with target.cursor() as cursor:
            for table in TABLES:
                exists = source.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone()
                rows = source.execute(f"SELECT * FROM {table}").fetchall() if exists else []
                counts[table] = len(rows)
                if not rows:
                    continue
                columns = list(rows[0].keys())
                column_sql = ", ".join('"' + name + '"' for name in columns)
                placeholders = ", ".join(["%s"] * len(columns))
                statement = f'INSERT INTO "{table}" ({column_sql}) VALUES ({placeholders})'
                for row in rows:
                    cursor.execute(statement, tuple(row[name] for name in columns))

            # Preserve the existing OIDC signing identity across hosting changes.
            if signing_key_path and signing_key_path.is_file():
                app_settings_exists = source.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'app_settings'").fetchone()
                key_row = source.execute(
                    "SELECT 1 FROM app_settings WHERE setting_name = ?",
                    ("oidc_private_key_pem",),
                ).fetchone() if app_settings_exists else None
                if key_row is None:
                    cursor.execute(
                        """
                        INSERT INTO app_settings (setting_name, setting_value, updated_at)
                        VALUES (%s, %s, CURRENT_TIMESTAMP::text)
                        ON CONFLICT (setting_name) DO NOTHING
                        """,
                        ("oidc_private_key_pem", signing_key_path.read_text(encoding="utf-8")),
                    )
                    counts["app_settings"] = counts.get("app_settings", 0) + 1

            for table in IDENTITY_TABLES:
                cursor.execute(
                    f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), "
                    f"COALESCE((SELECT MAX(id) FROM {table}), 1), "
                    f"(SELECT MAX(id) IS NOT NULL FROM {table}))"
                )

        target.commit()
        return counts
    except Exception:
        target.rollback()
        raise
    finally:
        source.close()
        target.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Copy AtDev Accounts SQLite data and OIDC identity into a fresh PostgreSQL database."
    )
    parser.add_argument("--sqlite", default=os.environ.get("SQLITE_PATH", "data/atdev.db"))
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""))
    parser.add_argument("--signing-key", default=os.environ.get("OIDC_SIGNING_KEY_PATH", "data/keys/oidc-private.pem"))
    args = parser.parse_args()

    if not args.database_url:
        parser.error("Set DATABASE_URL or pass --database-url.")
    counts = migrate(Path(args.sqlite), args.database_url, Path(args.signing_key))
    print("Migration completed. Rows copied:")
    for table, count in counts.items():
        print(f"  {table}: {count}")


if __name__ == "__main__":
    main()
