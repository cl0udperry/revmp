from datetime import datetime
from typing import List, Literal, Optional, get_args

from pydantic import BaseModel, ConfigDict, Field

# Commit IDs end up in URLs, so keep them to the characters a git hash or tag can safely use
COMMIT_ID_PATTERN = r"^[0-9A-Za-z._-]{1,64}$"


class CommitResponse(BaseModel):
    bitbucket_commit_id: str
    release_name: str
    status: str
    commit_date: datetime

    model_config = ConfigDict(from_attributes=True)


class ApplicationResponse(BaseModel):
    uuid: str
    name: str
    commits: List[CommitResponse] = []

    model_config = ConfigDict(from_attributes=True)


class SecurityDataRequest(BaseModel):
    """Sent by the pipeline after a scan. Leave snapshot_id out if you only use Black Duck."""
    blackduck_url: str
    snapshot_id: Optional[int] = None
    bitbucket_commit_id: str = Field(pattern=COMMIT_ID_PATTERN)
    version_name: str = Field(min_length=1)
    name: str = Field(min_length=1)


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
    component_name: Optional[str] = None  # Ignored: the decision applies to every affected component
