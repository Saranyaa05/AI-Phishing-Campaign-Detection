"""
scripts/migrate_db.py
-----------------------
One-time migration for people who already have an existing
data/phishing_platform.db from BEFORE the campaign-detection update.

What it does:
    1. Creates any brand-new tables (e.g. "campaigns") - safe/no-op if
       they already exist.
    2. Adds new columns to the existing "emails" table
       (rule_reason_weights, campaign_id, campaign_match_reasons) using
       ALTER TABLE ... ADD COLUMN, which SQLite supports directly.

Safe to run multiple times - it checks what already exists first.
If you don't have any analysis history you care about, it's simpler to
just delete data/phishing_platform.db and let init_db() recreate
everything fresh on the next backend startup.

Run with (from the project root):
    python scripts/migrate_db.py
"""

import os
import sys
import sqlite3

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.database import DATABASE_URL, engine  # noqa: E402
from backend import models  # noqa: E402
from backend.database import Base  # noqa: E402


def _sqlite_path_from_url(url: str) -> str:
    # DATABASE_URL looks like "sqlite:///C:\...\data\phishing_platform.db"
    return url.replace("sqlite:///", "", 1)


def column_exists(cursor, table: str, column: str) -> bool:
    cursor.execute(f"PRAGMA table_info({table})")
    return any(row[1] == column for row in cursor.fetchall())


def main():
    db_path = _sqlite_path_from_url(DATABASE_URL)
    if not os.path.exists(db_path):
        print(f"No existing database found at {db_path}.")
        print("Nothing to migrate - it will be created fresh on next backend startup.")
        return

    print(f"Migrating database: {db_path}")

    # Step 1: create any new tables (e.g. "campaigns") that don't exist yet.
    Base.metadata.create_all(bind=engine)
    print("  [ok] Ensured all tables exist (new tables like 'campaigns' created if missing).")

    # Step 2: add new columns to the existing "emails" table.
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    new_columns = [
        ("emails", "rule_reason_weights", "TEXT DEFAULT '[]'"),
        ("emails", "campaign_id", "INTEGER"),
        ("emails", "campaign_match_reasons", "TEXT DEFAULT '[]'"),
        ("emails", "source", "TEXT DEFAULT 'upload'"),
        ("emails", "gmail_message_id", "TEXT"),
    ]

    for table, column, coltype in new_columns:
        if column_exists(cur, table, column):
            print(f"  [skip] {table}.{column} already exists.")
        else:
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {coltype}")
            print(f"  [ok] Added column {table}.{column}")

    conn.commit()

    # Helpful (non-critical) index for Gmail duplicate-detection lookups.
    try:
        cur.execute("CREATE INDEX IF NOT EXISTS ix_emails_gmail_message_id ON emails (gmail_message_id)")
        conn.commit()
    except Exception as e:
        print(f"  [warn] Could not create gmail_message_id index: {e}")

    conn.close()

    print("\nMigration complete. You can now start the backend normally:")
    print("    uvicorn backend.main:app --reload")


if __name__ == "__main__":
    main()
