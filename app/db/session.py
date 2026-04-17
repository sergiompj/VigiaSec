from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.db.base import Base


settings = get_settings()
engine = create_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def ensure_schema() -> None:
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)
    if inspector.has_table("scans"):
        columns = {column["name"] for column in inspector.get_columns("scans")}
        statements: list[str] = []
        if "progress_percent" not in columns:
            statements.append("ALTER TABLE scans ADD COLUMN progress_percent INTEGER NOT NULL DEFAULT 0")
        if "eta_seconds" not in columns:
            statements.append("ALTER TABLE scans ADD COLUMN eta_seconds INTEGER NULL")
        if "current_step" not in columns:
            statements.append("ALTER TABLE scans ADD COLUMN current_step VARCHAR(255) NULL")
        if statements:
            with engine.begin() as connection:
                for statement in statements:
                    connection.execute(text(statement))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
