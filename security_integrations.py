import logging

import requests
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

import config
import crud
import schemas
from database import get_db

# Module for integrations with Coverity and Blackduck security scanning tools
# Uses credentials and settings from config.py for API access

logger = logging.getLogger(__name__)

BLACKDUCK_BOM_MEDIA_TYPE = "application/vnd.blackducksoftware.bill-of-materials-6+json"
BLACKDUCK_PAGE_SIZE = 200
COVERITY_PAGE_SIZE = 1000
TIMEOUT_SECONDS = 30


class IntegrationError(Exception):
    """Raised when Blackduck or Coverity can't return a complete result.

    Callers must not treat this as "no vulnerabilities found".
    """


def blackduck_auth():
    # Exchange the API token for a bearer token and CSRF token
    if not config.blackduckBaseUrl or not config.blackduckApiToken:
        raise IntegrationError("BLACKDUCK_URL and BLACKDUCK_API_TOKEN are not set")
    response = requests.post(
        f"{config.blackduckBaseUrl}/api/tokens/authenticate",
        headers={"Authorization": f"token {config.blackduckApiToken}"},
        timeout=TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return response.json()["bearerToken"], response.headers.get("X-CSRF-TOKEN")


def blackduck_headers():
    bearerToken, csrf_token = blackduck_auth()
    return {
        "Authorization": f"Bearer {bearerToken}",
        "X-CSRF-TOKEN": csrf_token,
        "Accept": BLACKDUCK_BOM_MEDIA_TYPE,
    }


def get_blackduck_bom_items(project_id, version_id, headers):
    # One item per vulnerability per component. Follow the paging until everything is read.
    url = f"{config.blackduckBaseUrl}/api/projects/{project_id}/versions/{version_id}/vulnerable-bom-components"
    items = []
    while True:
        response = requests.get(
            url,
            headers=headers,
            params={"limit": BLACKDUCK_PAGE_SIZE, "offset": len(items)},
            timeout=TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        page = response.json()
        items.extend(page["items"])
        if not page["items"] or len(items) >= page["totalCount"]:
            return items


def get_blackduck_upgrade_version(component_version_url, headers):
    # Upgrade guidance is nice to have, so a failure here is logged and not fatal
    if not component_version_url:
        return None
    try:
        response = requests.get(
            f"{component_version_url}/upgrade-guidance",
            headers={**headers, "Accept": "application/json"},
            timeout=TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        guidance = response.json()
    except (requests.RequestException, ValueError) as error:
        logger.warning("No upgrade guidance from %s: %s", component_version_url, error)
        return None
    target = guidance.get("shortTerm") or guidance.get("longTerm") or {}
    return target.get("versionName")


def get_blackduck_vulnerabilities(blackduck_url):
    # Retrieve vulnerabilities from a Blackduck project version
    project_id, version_id = crud.extract_blackduck_uuids(blackduck_url)
    if not project_id:
        raise IntegrationError("Invalid Blackduck URL format")

    try:
        headers = blackduck_headers()
        vulnerabilities = {}
        upgrade_versions = {}
        for item in get_blackduck_bom_items(project_id, version_id, headers):
            vulnerability = item["vulnerabilityWithRemediation"]
            bdsa_id = vulnerability["vulnerabilityName"]
            if bdsa_id in vulnerabilities:
                continue  # Same vulnerability in another component: count it once per commit

            component_url = item.get("componentVersion")
            if component_url not in upgrade_versions:
                upgrade_versions[component_url] = get_blackduck_upgrade_version(component_url, headers)

            vulnerabilities[bdsa_id] = {
                "bdsa_id": bdsa_id,
                "component_name": item["componentName"],
                "severity": vulnerability.get("severity"),
                "remediationStatus": vulnerability.get("remediationStatus"),
                "comment": vulnerability.get("remediationComment"),
                "recommended_version": upgrade_versions[component_url],
            }
    except (requests.RequestException, KeyError, ValueError) as error:
        logger.error("Failed to retrieve Blackduck vulnerabilities: %r", error)
        raise IntegrationError("Could not retrieve vulnerabilities from Blackduck") from error

    logger.info("Found %d vulnerabilities in Blackduck version %s", len(vulnerabilities), version_id)
    return list(vulnerabilities.values())


def get_coverity_vulnerabilities(snapshot_id):
    # Retrieve new issues from a Coverity snapshot
    if not config.coverityBaseUrl or not config.coverityUser or not config.coverityKey:
        raise IntegrationError("COVERITY_URL, COVERITY_USER and COVERITY_KEY are not set")
    auth = (config.coverityUser, config.coverityKey)

    try:
        # The search is filtered by stream, so look up which stream the snapshot belongs to
        response = requests.get(
            f"{config.coverityBaseUrl}/api/v2/snapshots/{snapshot_id}", auth=auth, timeout=TIMEOUT_SECONDS
        )
        response.raise_for_status()
        stream_id = response.json()["streamId"]

        search = {
            "filters": [
                {
                    "columnKey": "streams",
                    "matchMode": "oneOrMoreMatch",
                    "matchers": [{"class": "Stream", "id": str(stream_id), "type": "idMatcher"}],
                }
            ],
            "snapshotScope": {"show": {"scope": str(snapshot_id), "includeOutdatedSnapshots": False}},
            "columns": ["cid", "displayImpact", "displayType", "status"],
        }
        rows = []
        while True:
            response = requests.post(
                f"{config.coverityBaseUrl}/api/v2/issues/search",
                auth=auth,
                params={
                    "includeColumnLabels": "true",
                    "queryType": "bySnapshot",
                    "offset": len(rows),
                    "rowCount": COVERITY_PAGE_SIZE,
                },
                json=search,
                timeout=TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            page = response.json()
            rows.extend(page["rows"])
            if not page["rows"] or len(rows) >= page["totalRows"]:
                break

        # Each row is a list of {"key": ..., "value": ...} cells
        issues = [{cell["key"]: cell["value"] for cell in row} for row in rows]
    except (requests.RequestException, KeyError, ValueError) as error:
        logger.error("Failed to retrieve Coverity issues for snapshot %s: %r", snapshot_id, error)
        raise IntegrationError("Could not retrieve issues from Coverity") from error

    new_issues = [issue for issue in issues if (issue.get("status") or "").lower() == "new"]
    logger.info("Found %d new issues in Coverity snapshot %s", len(new_issues), snapshot_id)
    return new_issues


router = APIRouter(prefix="/api/blackduck/vulnerabilities")


@router.put("/update_remediation_status")
def update_remediation_status(request_data: schemas.RemediationUpdateRequest, db: Session = Depends(get_db)):
    # Write the triage decision back to Blackduck, then refresh this commit from Blackduck
    commit = crud.get_commit(db, request_data.application_uuid, request_data.bitbucket_commit_id)
    if commit is None:
        raise HTTPException(status_code=404, detail="Commit not found")

    updated = 0
    matching_items = []
    try:
        headers = blackduck_headers()
        matching_items = [
            item
            for item in get_blackduck_bom_items(commit.application_uuid, commit.version_id, headers)
            if item["componentName"] == request_data.component_name
            and item["vulnerabilityWithRemediation"]["vulnerabilityName"] == request_data.bdsa_id
        ]
        for item in matching_items:
            response = requests.put(
                item["_meta"]["href"],
                headers={**headers, "Content-Type": BLACKDUCK_BOM_MEDIA_TYPE},
                json={"remediationStatus": request_data.remediationStatus, "comment": request_data.comment},
                timeout=TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            updated += 1
    except (IntegrationError, requests.RequestException, KeyError, ValueError) as error:
        logger.error("Blackduck remediation update failed: %r", error)
        raise HTTPException(
            status_code=502, detail=f"Blackduck update failed after {updated} of {len(matching_items)} changes"
        ) from error

    if not matching_items:
        raise HTTPException(status_code=404, detail="Vulnerability not found in Blackduck for this component")

    blackduck_url = f"{config.blackduckBaseUrl}/api/projects/{commit.application_uuid}/versions/{commit.version_id}"
    try:
        crud.refresh_security_scan_details(db, commit.bitbucket_commit_id, blackduck_url, None)
    except IntegrationError as error:
        raise HTTPException(status_code=502, detail="Blackduck was updated, but the refresh failed") from error
    return {"message": "Security Team comment and status updated", "updated": updated}
