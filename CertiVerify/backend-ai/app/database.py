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
    is_postgres = engine.dialect.name == "postgresql"
    ts_default = "CURRENT_TIMESTAMP" if is_postgres else "(datetime('now'))"

    column_patches = {
        "user_accounts": [
            ("org_key", "VARCHAR(160) DEFAULT 'default'"),
            ("created_at", f"TIMESTAMP WITH TIME ZONE DEFAULT {ts_default}" if is_postgres else f"DATETIME DEFAULT {ts_default}"),
        ],
        "spec_rules": [
            ("org_key", "VARCHAR(160) DEFAULT 'default'"),
            ("created_at", f"TIMESTAMP WITH TIME ZONE DEFAULT {ts_default}" if is_postgres else f"DATETIME DEFAULT {ts_default}"),
        ],
        "batch_records": [
            ("org_key", "VARCHAR(160) DEFAULT 'default'"),
        ],
        "batch_alerts": [
            ("org_key", "VARCHAR(160) DEFAULT 'default'"),
            ("created_at", f"TIMESTAMP WITH TIME ZONE DEFAULT {ts_default}" if is_postgres else f"DATETIME DEFAULT {ts_default}"),
        ],
        "batch_signatures": [
            ("org_key", "VARCHAR(160) DEFAULT 'default'"),
            ("signed_at", f"TIMESTAMP WITH TIME ZONE DEFAULT {ts_default}" if is_postgres else f"DATETIME DEFAULT {ts_default}"),
        ],
        "audit_logs": [
            ("org_key", "VARCHAR(160) DEFAULT 'default'"),
            ("timestamp", f"TIMESTAMP WITH TIME ZONE DEFAULT {ts_default}" if is_postgres else f"DATETIME DEFAULT {ts_default}"),
        ],
    }

    with engine.begin() as conn:
        for table_name, cols_to_add in column_patches.items():
            if table_name not in tables:
                continue
            existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
            for col_name, col_type in cols_to_add:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}"))
            if "org_key" in {c[0] for c in cols_to_add}:
                conn.execute(
                    text(f"UPDATE {table_name} SET org_key = 'default' WHERE org_key IS NULL OR org_key = ''")
                )