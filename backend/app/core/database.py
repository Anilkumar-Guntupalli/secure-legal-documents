from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import settings


engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


class Base(DeclarativeBase):
    pass


def ensure_schema_extensions(target_engine=engine) -> None:
    """Safely add newly introduced columns on existing databases without dropping data."""
    inspector = inspect(target_engine)
    if not inspector.has_table("cases"):
        return

    existing_columns = {col["name"] for col in inspector.get_columns("cases")}
    dialect = target_engine.dialect.name
    ts_type = "TIMESTAMP WITH TIME ZONE" if dialect == "postgresql" else "DATETIME"
    column_ddls = {
        "category": "VARCHAR(80) NOT NULL DEFAULT 'GENERAL_INVESTIGATION'",
        "department": "VARCHAR(120)",
        "priority": "VARCHAR(20) NOT NULL DEFAULT 'NORMAL'",
        "classification": "VARCHAR(30) NOT NULL DEFAULT 'OFFICIAL'",
        "incident_date": "VARCHAR(40)",
        "incident_location": "VARCHAR(200)",
        "updated_at": f"{ts_type} DEFAULT CURRENT_TIMESTAMP",
    }
    with target_engine.begin() as conn:
        for col_name, ddl in column_ddls.items():
            if col_name not in existing_columns:
                conn.execute(text(f"ALTER TABLE cases ADD COLUMN {col_name} {ddl}"))


def check_database_connection() -> bool:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return True


def get_db():
    """Provide a database session for one API request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
