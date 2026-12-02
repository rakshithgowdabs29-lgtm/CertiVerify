import os
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import DATABASE_URL

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True,
    pool_size=10 if not DATABASE_URL.startswith("sqlite") else 5,
    max_overflow=20 if not DATABASE_URL.startswith("sqlite") else 10,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_schema_upgrades() -> None:
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    target_tables = ["user_accounts", "batch_records", "spec_rules", "audit_logs"]

    with engine.begin() as conn:
        for table_name in target_tables:
            if table_name not in tables:
                continue
            existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
            if "org_key" not in existing_cols:
                conn.execute(
                    text(f"ALTER TABLE {table_name} ADD COLUMN org_key VARCHAR(160) DEFAULT 'default'")
                )
                conn.execute(
                    text(f"UPDATE {table_name} SET org_key = 'default' WHERE org_key IS NULL OR org_key = ''")
                )