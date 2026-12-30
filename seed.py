"""Load four fictional applications into an empty Re:VMP database.

The CVE IDs are public. Versions, triage decisions and Coverity issues are demo data.
"""
import hashlib
import uuid
from datetime import datetime

from sqlalchemy import inspect, select

from database import Base, SessionLocal
from models import Application, BlackduckVulnerability, Commit, CoverityVulnerability

NAMESPACE = uuid.UUID("6f1c2a40-0000-4000-8000-000000000000")

# (release name, scan date, status)
# Findings: (id, component or checker, severity, fixed/recommended version, first release index,
#            release index where it's gone or None, Black Duck status, comment)
APPS = {
    "payments-api": {
        "releases": [
            ("2025_Feb_SG/main", "2025-02-26 10:12", "Archived"),
            ("2025_Mar_SG/main", "2025-03-27 09:40", "Archived"),
            ("2025_Apr_SG/main", "2025-04-24 11:05", "In Production"),
            ("2025_May_SG/main", "2025-05-22 16:30", "In Development"),
        ],
        "blackduck": [
            ("CVE-2021-44228", "log4j-core", "Critical", "2.17.1", 0, 2, "NEW", ""),
            ("CVE-2022-22965", "spring-beans", "Critical", "5.3.18", 0, 3, "NEW", ""),
            ("CVE-2020-36518", "jackson-databind", "High", "2.13.2.1", 0, None, "NEW", ""),
            ("CVE-2022-42003", "jackson-databind", "High", "2.13.4.2", 1, None, "MITIGATED",
             "Only deserialises our own DTOs, UNWRAP_SINGLE_VALUE_ARRAYS is off"),
            ("CVE-2022-31197", "postgresql", "High", "42.4.1", 2, None, "REMEDIATION_REQUIRED", "Bump planned for June"),
            ("CVE-2023-24998", "commons-fileupload", "High", "1.5", 3, None, "NEW", ""),
            ("CVE-2021-29425", "commons-io", "Medium", "2.7", 0, 2, "NEW", ""),
            ("CVE-2023-20863", "spring-expression", "Medium", "5.3.27", 1, None, "NEW", ""),
            ("CVE-2020-8908", "guava", "Low", "32.0.0-jre", 0, None, "IGNORED", "Temp dir isn't shared in our containers"),
        ],
        "coverity": [
            (210431, "SQL injection", "High", 0, 2),
            (210457, "Hard-coded credentials", "High", 1, None),
            (210502, "Log injection", "Medium", 0, None),
            (210533, "Path manipulation", "High", 3, None),
            (210488, "Weak cryptographic hash", "Low", 2, 3),
        ],
    },
    "customer-portal": {
        "releases": [
            ("2025_Feb_SG/main", "2025-02-20 14:00", "Archived"),
            ("2025_Mar_SG/main", "2025-03-20 15:20", "In Production"),
            ("2025_Apr_SG/main", "2025-04-17 10:45", "In Development"),
            ("2025_May_SG/main", "2025-05-15 12:10", "In Development"),
        ],
        "blackduck": [
            ("CVE-2021-44906", "minimist", "Critical", "1.2.6", 0, 2, "NEW", ""),
            ("CVE-2021-23337", "lodash", "High", "4.17.21", 0, 3, "NEW", ""),
            ("CVE-2022-31129", "moment", "High", "2.29.4", 1, None, "NEEDS_REVIEW", ""),
            ("CVE-2022-46175", "json5", "High", "2.2.2", 0, 2, "NEW", ""),
            ("CVE-2022-25883", "semver", "Medium", "7.5.2", 1, None, "NEW", ""),
            ("CVE-2023-26136", "tough-cookie", "Medium", "4.1.3", 0, None, "IGNORED", "Cookie jar only used in tests"),
            ("CVE-2024-29041", "express", "Medium", "4.19.2", 2, None, "NEW", ""),
            ("CVE-2024-37890", "ws", "High", "8.17.1", 3, None, "NEW", ""),
        ],
        "coverity": [
            (305112, "Cross-site scripting", "High", 0, None),
            (305140, "Open redirect", "Medium", 1, 3),
            (305177, "Insecure random", "Low", 2, None),
        ],
    },
    "card-issuing": {
        "releases": [
            ("2025_Mar_SG/main", "2025-03-13 09:00", "Archived"),
            ("2025_Apr_SG/main", "2025-04-10 09:30", "In Production"),
        ],
        "blackduck": [
            ("CVE-2023-33201", "bcprov-jdk18on", "Medium", "1.74", 0, None, "NEW", ""),
            ("CVE-2022-41854", "snakeyaml", "Medium", "1.32", 0, 1, "NEW", ""),
            ("CVE-2020-8908", "guava", "Low", "32.0.0-jre", 0, None, "NEW", ""),
        ],
        "coverity": [
            (412009, "Unsafe deserialization", "High", 0, 1),
            (412044, "Log injection", "Medium", 1, None),
        ],
    },
    "notifications-svc": {
        "releases": [
            ("2025_Apr_SG/main", "2025-04-29 17:00", "In Development"),
            ("2025_May_SG/main", "2025-05-27 17:15", "In Development"),
        ],
        "blackduck": [
            ("CVE-2023-44487", "netty-codec-http2", "High", "4.1.100.Final", 0, None, "NEW", ""),
            ("CVE-2022-24823", "netty-codec-http", "Medium", "4.1.77.Final", 0, 1, "NEW", ""),
            ("CVE-2022-1471", "snakeyaml", "Critical", "2.0", 1, None, "NEW", ""),
        ],
        "coverity": [
            (518220, "Server-side request forgery", "High", 0, None),
        ],
    },
}


def present(first, gone, index):
    return first <= index and (gone is None or index < gone)


def build(session):
    for name, data in APPS.items():
        app_uuid = str(uuid.uuid5(NAMESPACE, name))
        session.add(Application(uuid=app_uuid, name=name))
        for index, (release, scanned, status) in enumerate(data["releases"]):
            # Stable Git-style labels for fictional releases only.
            commit_id = hashlib.sha1(f"{name}/{release}".encode(), usedforsecurity=False).hexdigest()
            session.add(Commit(
                application_uuid=app_uuid,
                bitbucket_commit_id=commit_id,
                release_name=release,
                status=status,
                version_id=str(uuid.uuid5(NAMESPACE, f"{name}/{release}")),
                commit_date=datetime.strptime(scanned, "%Y-%m-%d %H:%M"),
            ))
            for vuln_id, component, severity, fix, first, gone, triage, comment in data["blackduck"]:
                if present(first, gone, index):
                    session.add(BlackduckVulnerability(
                        application_uuid=app_uuid, bitbucket_commit_id=commit_id, bdsa_id=vuln_id,
                        component_name=component, severity=severity, recommended_version=fix,
                        remediation_status=triage, security_comment=comment or None,
                    ))
            for cid, checker, severity, first, gone in data["coverity"]:
                if present(first, gone, index):
                    session.add(CoverityVulnerability(
                        application_uuid=app_uuid, bitbucket_commit_id=commit_id, cid=cid,
                        severity=severity, type=checker, status="New",
                    ))
    session.commit()


def main():
    with SessionLocal() as session:
        connection = session.connection()
        # Allow an empty schema created by the app. Check before creating any tables.
        for name in inspect(connection).get_table_names():
            table = Base.metadata.tables.get(name)
            if table is None or session.scalar(select(1).select_from(table).limit(1)):
                raise SystemExit(
                    "Refusing to seed a database with existing data or unrelated tables. "
                    "Set REVMP_DATABASE_URL to a fresh SQLite file and try again."
                )
        Base.metadata.create_all(bind=connection)
        build(session)
    print(f"Seeded {len(APPS)} demo applications.")


if __name__ == "__main__":
    main()
