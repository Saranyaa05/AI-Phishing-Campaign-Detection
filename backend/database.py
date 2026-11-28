"""
database.py
-----------
Sets up the SQLite database connection and session handling using SQLAlchemy.
SQLite is used instead of PostgreSQL to keep the project free, local, and
zero-configuration (no server to install/run).
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

# The database file will be created inside the project's data folder.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.getenv("DATA_DIR") or os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

DATABASE_URL = os.getenv("DATABASE_URL") or f"sqlite:///{os.path.join(DATA_DIR, 'phishing_platform.db')}"

# check_same_thread=False is required because FastAPI/Streamlit may access
# the SQLite connection from different threads.
engine = create_engine(
    DATABASE_URL, connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    """FastAPI dependency that yields a database session and closes it after use."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create all tables. Called once on backend startup."""
    # Import models here so that they are registered on Base.metadata
    # before create_all() is called.
    from backend import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    _ensure_columns()


def _ensure_columns():
    """Lightweight auto-migration: adds columns introduced after a database
    was first created, so upgrading never requires deleting data."""
    from sqlalchemy import inspect, text
    insp = inspect(engine)
    wanted = {"emails": {"analysis": "TEXT DEFAULT '{}'"}}
    with engine.begin() as conn:
        for table, cols in wanted.items():
            if table not in insp.get_table_names():
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols.items():
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
