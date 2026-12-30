import os

from sqlalchemy import MetaData, Table, create_engine, inspect, select
from sqlalchemy.orm import declarative_base, sessionmaker

ROOT = os.path.dirname(os.path.abspath(__file__))

# SQLite file next to the code by default, so the app works from any working directory.
# Set REVMP_DATABASE_URL to use another database.
DATABASE_URL = os.getenv("REVMP_DATABASE_URL", f"sqlite:///{os.path.join(ROOT, 'sql_app.db')}")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def initialise_database(bind):
    """Expand old advisory rows once. Keep the original table untouched for recovery."""
    from models import BlackduckVulnerability

    target = BlackduckVulnerability.__table__
    with bind.begin() as connection:
        # sqlite3's legacy transaction mode doesn't wrap CREATE TABLE by default.
        # The new table must not survive a failed migration and mask an incomplete copy.
        if bind.dialect.name == "sqlite" and not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN")
        tables = inspect(connection).get_table_names()
        Base.metadata.create_all(bind=connection)
        if target.name in tables or "blackduck_vulnerabilities" not in tables:
            return

        legacy = Table("blackduck_vulnerabilities", MetaData(), autoload_with=connection)
        columns = [legacy.c[column.name] for column in target.c if column.name not in ("id", "target_id")]
        for old in connection.execute(select(*columns)).mappings():
            # Older versions kept only the aggregate status. Rescan for individual decisions.
            names = dict.fromkeys(old["component_name"].split(", "))
            rows = [dict(old, component_name=name) for name in names]
            connection.execute(target.insert(), rows)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
