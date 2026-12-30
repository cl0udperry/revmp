from datetime import UTC, datetime
from typing import Literal, get_args

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

# Commit IDs end up in URLs, so keep them to the characters a git hash or tag can safely use
COMMIT_ID_PATTERN = r"^[0-9A-Za-z._-]{1,64}$"


class CommitResponse(BaseModel):
    bitbucket_commit_id: str
    release_name: str
    status: str
    commit_date: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("commit_date")
    @classmethod
    def with_offset(cls, value):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value


class ApplicationResponse(BaseModel):
    uuid: str
    name: str
    commits: list[CommitResponse] = []

    model_config = ConfigDict(from_attributes=True)


class SecurityDataRequest(BaseModel):
    """Sent by the pipeline after a scan. Leave snapshot_id out if you only use Black Duck."""
    blackduck_url: str
    snapshot_id: int | None = None
    bitbucket_commit_id: str = Field(pattern=COMMIT_ID_PATTERN)
    commit_date: AwareDatetime | None = Field(
        default=None, description="Commit timestamp with time zone. Defaults to first import time if omitted."
    )
    version_name: str = Field(min_length=1)
    name: str = Field(min_length=1)

    @field_validator("commit_date")
    @classmethod
    def as_utc(cls, value):
        try:
            return value.astimezone(UTC) if value else None
        except OverflowError as error:
            raise ValueError("Commit timestamp is out of range in UTC") from error


class StatusDataRequest(BaseModel):
    status: Literal["In Development", "In Production", "Archived"]


# Black Duck's own remediation status values
RemediationStatus = Literal[
    "NEW", "NEEDS_REVIEW", "REMEDIATION_REQUIRED", "REMEDIATION_COMPLETE", "DUPLICATE", "IGNORED", "MITIGATED", "PATCHED"
]
REMEDIATION_STATUSES = get_args(RemediationStatus)


class RemediationUpdateRequest(BaseModel):
    application_uuid: str
    bitbucket_commit_id: str
    bdsa_id: str
    remediationStatus: RemediationStatus
    comment: str = ""
    component_name: str | None = Field(default=None, min_length=1)
    target_id: str | None = None
