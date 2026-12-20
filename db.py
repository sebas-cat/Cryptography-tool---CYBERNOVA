import os
from datetime import datetime, timezone

from sqlalchemy import create_engine, Column, Integer, String, DateTime
from sqlalchemy.engine import URL
from sqlalchemy.orm import sessionmaker, declarative_base

# Password has no default on purpose: it must come from the environment (or Secrets Manager later).
# DB_SSLMODE: "require" on RDS, "disable" for local Docker Postgres.
DATABASE_URL = URL.create(
    "postgresql+psycopg2",
    username=os.environ.get("DB_USER", "postgres"),
    password=os.environ.get("DB_PASSWORD"),
    host=os.environ.get("DB_HOST", "localhost"),
    port=int(os.environ.get("DB_PORT", "5432")),
    database=os.environ.get("DB_NAME", "cybernova"),
    query={"sslmode": os.environ.get("DB_SSLMODE", "require")},
)

# create_engine does not connect yet, so importing this module never fails if the DB is down.
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()


def _now():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, nullable=False, default="normal")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=_now)
    action = Column(String, nullable=False)
    detail = Column(String, nullable=False)


def init_db():
    Base.metadata.create_all(bind=engine)
