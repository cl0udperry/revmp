import os

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

ROOT = os.path.dirname(os.path.abspath(__file__))

# SQLite file next to the code by default, so the app works from any working directory.
# Set REVMP_DATABASE_URL to use another database.
DATABASE_URL = os.getenv("REVMP_DATABASE_URL", f"sqlite:///{os.path.join(ROOT, 'sql_app.db')}")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
