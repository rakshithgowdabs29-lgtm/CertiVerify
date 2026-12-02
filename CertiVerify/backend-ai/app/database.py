from sqlalchemy import create_engine, text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from app.config import DATABASE_URL

engine_kwargs = {"pool_pre_ping": True}
if not DATABASE_URL.startswith("sqlite"):
    engine_kwargs["pool_recycle"] = 1800

engine = create_engine(DATABASE_URL, **engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def ensure_schema_upgrades() -> None:
    if engine.dialect.name != "postgresql":
        return
    statements = [
        "ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS username VARCHAR",
        "ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS name VARCHAR",
        "ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS email VARCHAR",
        "ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS password_hash VARCHAR",
        "ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS company_or_college VARCHAR",
        "ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS role VARCHAR DEFAULT 'reviewer'",
        "ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP",
        "CREATE UNIQUE INDEX IF NOT EXISTS ix_user_accounts_username ON user_accounts (username)",
    ]
    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
