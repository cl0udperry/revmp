"""Clients for the Black Duck and Coverity REST APIs.

Credentials and URLs come from config.py. Nothing in here touches the database.
"""
import logging
import re

import requests

import config

logger = logging.getLogger(__name__)

BLACKDUCK_BOM_MEDIA_TYPE = "application/vnd.blackducksoftware.bill-of-materials-6+json"
BLACKDUCK_PAGE_SIZE = 200
COVERITY_PAGE_SIZE = 1000
TIMEOUT_SECONDS = 30

# Worst first. Used when the same vulnerability shows up in more than one component.
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
OPEN_BLACKDUCK_STATUSES = {"NEW", "NEEDS_REVIEW", "REMEDIATION_REQUIRED"}


class IntegrationError(Exception):
    """Black Duck or Coverity couldn't return a complete result.

    Callers must not treat this as "no vulnerabilities found".
    """


class NotConfiguredError(IntegrationError):
    """The environment variables for a tool aren't set."""


def extract_blackduck_uuids(blackduck_url):
    match = re.search(r"/projects/([^/]+)/versions/([^/]+)", blackduck_url or "")
    if match:
        return match.group(1), match.group(2)
    return None, None


def blackduck_configured():
    return bool(config.blackduckBaseUrl and config.blackduckApiToken)


def blackduck_headers():
    # Exchange the API token for a bearer token and CSRF token
    if not blackduck_configured():
        raise NotConfiguredError("Black Duck isn't configured: set BLACKDUCK_URL and BLACKDUCK_API_TOKEN")
    response = requests.post(
        f"{config.blackduckBaseUrl}/api/tokens/authenticate",
        headers={"Authorization": f"token {config.blackduckApiToken}"},
        timeout=TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return {
        "Authorization": f"Bearer {response.json()['bearerToken']}",
        "X-CSRF-TOKEN": response.headers.get("X-CSRF-TOKEN"),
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


def _worse(a, b):
    rank = {name: i for i, name in enumerate(SEVERITY_ORDER)}
    return a if rank.get((a or "").upper(), 99) <= rank.get((b or "").upper(), 99) else b


def get_blackduck_vulnerabilities(blackduck_url):
    """Vulnerabilities in a Black Duck project version, one per vulnerability ID.

    If a vulnerability affects several components it's stored once, listing every component.
    It stays open as long as any of those components is still open.
    """
    project_id, version_id = extract_blackduck_uuids(blackduck_url)
    if not project_id:
        raise IntegrationError("Invalid Black Duck URL format")

    try:
        headers = blackduck_headers()
        vulnerabilities = {}
        upgrade_versions = {}
        for item in get_blackduck_bom_items(project_id, version_id, headers):
            vulnerability = item["vulnerabilityWithRemediation"]
            bdsa_id = vulnerability["vulnerabilityName"]
            status = vulnerability.get("remediationStatus") or "NEW"

            component_url = item.get("componentVersion")
            if component_url not in upgrade_versions:
                upgrade_versions[component_url] = get_blackduck_upgrade_version(component_url, headers)

            found = vulnerabilities.get(bdsa_id)
            if found is None:
                vulnerabilities[bdsa_id] = {
                    "bdsa_id": bdsa_id,
                    "components": [item["componentName"]],
                    "severity": vulnerability.get("severity"),
                    "remediationStatus": status,
                    "comment": vulnerability.get("remediationComment"),
                    "recommended_version": upgrade_versions[component_url],
                }
                continue

            found["components"].append(item["componentName"])
            found["severity"] = _worse(found["severity"], vulnerability.get("severity"))
            if status in OPEN_BLACKDUCK_STATUSES and found["remediationStatus"] not in OPEN_BLACKDUCK_STATUSES:
                found["remediationStatus"] = status
                found["comment"] = vulnerability.get("remediationComment")
    except (requests.RequestException, KeyError, ValueError) as error:
        logger.error("Failed to retrieve Black Duck vulnerabilities: %r", error)
        raise IntegrationError("Could not retrieve vulnerabilities from Black Duck") from error

    logger.info("Found %d vulnerabilities in Black Duck version %s", len(vulnerabilities), version_id)
    for found in vulnerabilities.values():
        found["component_name"] = ", ".join(dict.fromkeys(found.pop("components")))
    return list(vulnerabilities.values())


def update_blackduck_remediation(project_id, version_id, bdsa_id, status, comment):
    """Write a triage decision to every component affected by this vulnerability.

    Returns how many components were updated (0 if Black Duck doesn't list the vulnerability).
    """
    updated = 0
    try:
        headers = blackduck_headers()
        matching = [
            item
            for item in get_blackduck_bom_items(project_id, version_id, headers)
            if item["vulnerabilityWithRemediation"]["vulnerabilityName"] == bdsa_id
        ]
        for item in matching:
            response = requests.put(
                item["_meta"]["href"],
                headers={**headers, "Content-Type": BLACKDUCK_BOM_MEDIA_TYPE},
                json={"remediationStatus": status, "comment": comment},
                timeout=TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            updated += 1
    except NotConfiguredError:
        raise
    except (requests.RequestException, KeyError, ValueError) as error:
        logger.error("Black Duck remediation update failed: %r", error)
        raise IntegrationError(f"Black Duck update failed after {updated} change(s)") from error
    return updated


def get_coverity_vulnerabilities(snapshot_id):
    """Open (new or triaged) issues in a Coverity snapshot."""
    if not config.coverityBaseUrl or not config.coverityUser or not config.coverityKey:
        raise NotConfiguredError("Coverity isn't configured: set COVERITY_URL, COVERITY_USER and COVERITY_KEY")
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

    # Triaged issues still need fixing. Dismissed and fixed ones are left out.
    open_issues = [issue for issue in issues if (issue.get("status") or "").lower() in ("new", "triaged")]
    logger.info("Found %d open issues in Coverity snapshot %s", len(open_issues), snapshot_id)
    return open_issues
