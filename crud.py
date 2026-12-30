"""Reads and writes for applications, commits and stored findings."""
import logging
from datetime import datetime

from sqlalchemy.orm import Session

import security_integrations
from models import Application, BlackduckVulnerability, Commit, CoverityVulnerability

logger = logging.getLogger(__name__)

STATUSES = ("In Development", "In Production", "Archived")


def get_application(db: Session, uuid: str):
    return db.query(Application).filter(Application.uuid == uuid).first()


def get_application_by_name(db: Session, name: str):
    return db.query(Application).filter(Application.name == name).first()


def get_all_applications(db: Session):
    return db.query(Application).order_by(Application.name).all()


def create_application(db: Session, uuid: str, name: str):
    application = Application(uuid=uuid, name=name)
    db.add(application)
    db.commit()
    db.refresh(application)
    return application


def create_commit(db: Session, application_uuid: str, bitbucket_commit_id: str, release_name: str,
                  version_id: str, commit_date: datetime | None = None):
    commit = Commit(
        application_uuid=application_uuid,
        bitbucket_commit_id=bitbucket_commit_id,
        release_name=release_name,
        status="In Development",
        version_id=version_id,
        commit_date=commit_date,
    )
    db.add(commit)
    db.commit()
    db.refresh(commit)
    return commit


def get_commits_for_application(db: Session, app_uuid: str):
    """Newest first."""
    return (
        db.query(Commit)
        .filter(Commit.application_uuid == app_uuid)
        .order_by(Commit.commit_date.desc(), Commit.id.desc())
        .all()
    )


def get_commit(db: Session, app_uuid: str, bitbucket_commit_id: str):
    return (
        db.query(Commit)
        .filter(Commit.application_uuid == app_uuid, Commit.bitbucket_commit_id == bitbucket_commit_id)
        .first()
    )


def get_commit_by_bitbucket_commit_id(db: Session, bitbucket_commit_id: str):
    return db.query(Commit).filter(Commit.bitbucket_commit_id == bitbucket_commit_id).first()


def get_production_commit(db: Session, app_uuid: str):
    return db.query(Commit).filter(Commit.application_uuid == app_uuid, Commit.status == "In Production").first()


def set_commit_status(db: Session, commit: Commit, status: str):
    """Only one commit per application can be in production: promoting one archives the old one."""
    if status == "In Production":
        current = get_production_commit(db, commit.application_uuid)
        if current is not None and current.id != commit.id:
            current.status = "Archived"
    commit.status = status
    db.commit()


def store_blackduck_vulnerabilities(db: Session, commit: Commit, vulnerabilities: list):
    for vuln in vulnerabilities:
        db.add(BlackduckVulnerability(
            application_uuid=commit.application_uuid,
            bitbucket_commit_id=commit.bitbucket_commit_id,
            bdsa_id=vuln["bdsa_id"],
            component_name=vuln["component_name"],
            target_id=vuln.get("target_id"),
            severity=(vuln.get("severity") or "UNKNOWN").title(),
            recommended_version=vuln.get("recommended_version"),
            remediation_status=vuln.get("remediationStatus") or "NEW",
            security_comment=vuln.get("comment"),
        ))


def store_coverity_vulnerabilities(db: Session, commit: Commit, vulnerabilities: list):
    for vuln in vulnerabilities:
        try:
            cid = int(vuln.get("cid"))
        except (TypeError, ValueError):
            logger.error("Skipping Coverity issue with invalid cid %r", vuln.get("cid"))
            continue
        db.add(CoverityVulnerability(
            application_uuid=commit.application_uuid,
            bitbucket_commit_id=commit.bitbucket_commit_id,
            cid=cid,
            severity=vuln.get("displayImpact") or "Unknown",
            type=vuln.get("displayType") or "Unknown",
            status=vuln.get("status") or "New",
        ))


def refresh_security_scan_details(db: Session, commit: Commit, blackduck_url: str, snapshot_id):
    """Replace the commit's findings with what the tools report now.

    Everything is fetched before anything is deleted, so a failed API call can't wipe stored findings.
    Only the tools that were asked for are refreshed.
    """
    blackduck_vulnerabilities = coverity_vulnerabilities = None
    if blackduck_url:
        blackduck_vulnerabilities = security_integrations.get_blackduck_vulnerabilities(blackduck_url)
    if snapshot_id is not None:
        coverity_vulnerabilities = security_integrations.get_coverity_vulnerabilities(snapshot_id)

    if blackduck_vulnerabilities is not None:
        db.query(BlackduckVulnerability).filter(BlackduckVulnerability.bitbucket_commit_id == commit.bitbucket_commit_id).delete()
        store_blackduck_vulnerabilities(db, commit, blackduck_vulnerabilities)
    if coverity_vulnerabilities is not None:
        db.query(CoverityVulnerability).filter(CoverityVulnerability.bitbucket_commit_id == commit.bitbucket_commit_id).delete()
        store_coverity_vulnerabilities(db, commit, coverity_vulnerabilities)
    db.commit()
    db.expire(commit)
