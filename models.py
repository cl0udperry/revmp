from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import relationship

from database import Base


class Application(Base):
    """One Black Duck project. Its project UUID is used as the application's ID everywhere."""
    __tablename__ = "applications"

    id = Column(Integer, primary_key=True, autoincrement=True)
    uuid = Column(String, unique=True, nullable=False)
    name = Column(String, index=True, unique=True, nullable=False)

    commits = relationship("Commit", back_populates="application", cascade="all, delete-orphan")


class Commit(Base):
    """One scanned commit of an application, i.e. a release candidate."""
    __tablename__ = "commits"

    id = Column(Integer, primary_key=True, autoincrement=True)
    application_uuid = Column(String, ForeignKey("applications.uuid"), nullable=False)
    bitbucket_commit_id = Column(String, unique=True, nullable=False)
    release_name = Column(String, nullable=False)
    status = Column(String, default="In Development")  # In Development, In Production or Archived
    version_id = Column(String, nullable=False)  # Black Duck project version UUID
    commit_date = Column(DateTime, default=datetime.now)  # When the scan was imported

    application = relationship("Application", back_populates="commits")
    coverity_vulnerabilities = relationship("CoverityVulnerability", back_populates="commit", cascade="all, delete-orphan")
    blackduck_vulnerabilities = relationship("BlackduckVulnerability", back_populates="commit", cascade="all, delete-orphan")


class CoverityVulnerability(Base):
    __tablename__ = "coverity_vulnerabilities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    application_uuid = Column(String, ForeignKey("applications.uuid"), nullable=False)
    bitbucket_commit_id = Column(String, ForeignKey("commits.bitbucket_commit_id"), nullable=False)
    cid = Column(Integer, nullable=False)  # Stable across snapshots of a stream, so it matches the same issue between releases
    severity = Column(String, nullable=False)  # High, Medium or Low
    type = Column(String, nullable=False)  # Checker category, e.g. "SQL injection"
    status = Column(String, nullable=False)  # New, Triaged, Dismissed or Fixed

    commit = relationship("Commit", back_populates="coverity_vulnerabilities")

    __table_args__ = (UniqueConstraint("application_uuid", "bitbucket_commit_id", "cid", name="unique_coverity_vuln"),)


class BlackduckVulnerability(Base):
    __tablename__ = "blackduck_vulnerabilities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    application_uuid = Column(String, ForeignKey("applications.uuid"), nullable=False)
    bitbucket_commit_id = Column(String, ForeignKey("commits.bitbucket_commit_id"), nullable=False)
    bdsa_id = Column(String, nullable=False)  # BDSA or CVE ID
    component_name = Column(String, nullable=False)  # Every affected component, comma separated
    severity = Column(String, nullable=False)
    recommended_version = Column(String, nullable=True)
    remediation_status = Column(String, nullable=False)
    security_comment = Column(String, nullable=True)

    commit = relationship("Commit", back_populates="blackduck_vulnerabilities")

    __table_args__ = (UniqueConstraint("application_uuid", "bitbucket_commit_id", "bdsa_id", name="unique_blackduck_vuln"),)
