import logging
import os
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

import config
import crud
import releases
import schemas
import security_integrations
from database import ROOT, engine, get_db, initialise_database
from security_integrations import (
    AmbiguousComponentError,
    IntegrationError,
    NotConfiguredError,
)

logger = logging.getLogger(__name__)
DatabaseSession = Annotated[Session, Depends(get_db)]


@asynccontextmanager
async def lifespan(app):
    initialise_database(engine)
    yield


app = FastAPI(title="Re:VMP", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=os.path.join(ROOT, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(ROOT, "templates"))
templates.env.globals["severities"] = releases.SEVERITIES
templates.env.filters["counts_of"] = releases.Counts.of
templates.env.filters["short"] = lambda commit_id: (commit_id or "")[:7]


def wants_html(request: Request):
    return request.method == "GET" and "text/html" in request.headers.get("accept", "") and not request.url.path.startswith("/api/")


@app.exception_handler(StarletteHTTPException)
async def html_errors(request: Request, exc: StarletteHTTPException):
    if wants_html(request):
        return templates.TemplateResponse(
            request, "error.html", {"status": exc.status_code, "detail": exc.detail}, status_code=exc.status_code
        )
    return await http_exception_handler(request, exc)


def application_or_404(db, app_uuid):
    application = crud.get_application(db, app_uuid)
    if application is None:
        raise HTTPException(status_code=404, detail="There's no application with that ID.")
    return application


def commit_or_404(db, app_uuid, bitbucket_commit_id):
    commit = crud.get_commit(db, app_uuid, bitbucket_commit_id)
    if commit is None:
        raise HTTPException(status_code=404, detail="This application has no commit with that ID.")
    return commit


# ---------- Pages ----------

@app.get("/", include_in_schema=False)
def home():
    return RedirectResponse("/applications/")


@app.get("/applications/", response_class=HTMLResponse)
def list_applications(request: Request, db: DatabaseSession):
    lanes = sorted((releases.lane_for(db, a) for a in crud.get_all_applications(db)), key=releases.sort_key)
    in_production = sum((lane.production_counts for lane in lanes), releases.Counts())
    apps_with = {
        severity: sum(1 for lane in lanes if getattr(lane.production_counts, severity.lower()))
        for severity in releases.SEVERITIES
    }
    return templates.TemplateResponse(request, "releases.html", {
        "lanes": lanes,
        "in_production": in_production,
        "apps_with": apps_with,
        "live_apps": sum(1 for lane in lanes if lane.production),
    })


@app.get("/applications/{app_uuid}", include_in_schema=False)
def application_page(app_uuid: str):
    return RedirectResponse(f"/applications/{app_uuid}/commits/")


@app.get("/applications/{app_uuid}/commits/", response_class=HTMLResponse)
def list_commits(app_uuid: str, request: Request, db: DatabaseSession):
    application = application_or_404(db, app_uuid)
    lane = releases.lane_for(db, application)
    rows = []
    for commit in lane.commits:
        comparison = releases.compare(lane.commits, commit)
        rows.append({"commit": commit, "counts": lane.counts[commit.id], "comparison": comparison})
    return templates.TemplateResponse(request, "application.html", {
        "application": application,
        "lane": lane,
        "rows": rows,
    })


@app.get(
    "/applications/{app_uuid}/commits/{bitbucket_commit_id}/vulnerabilities",
    name="get_vulnerabilities",
    response_class=HTMLResponse,
)
def get_vulnerabilities(request: Request, app_uuid: str, bitbucket_commit_id: str, db: DatabaseSession):
    application = application_or_404(db, app_uuid)
    commit = commit_or_404(db, app_uuid, bitbucket_commit_id)
    commits = crud.get_commits_for_application(db, app_uuid)
    comparison = releases.compare(commits, commit)
    counts = releases.counts_for(commit)
    gate = None
    if commit.status != "In Production" and comparison.baseline is not None and comparison.baseline.status == "In Production":
        gate = releases.Counts.of(comparison.new)
    return templates.TemplateResponse(request, "release.html", {
        "application": application,
        "commit": commit,
        "comparison": comparison,
        "counts": counts,
        "gate": gate,
        "production": crud.get_production_commit(db, app_uuid),
        "remediation_statuses": schemas.REMEDIATION_STATUSES,
        "triage_enabled": security_integrations.blackduck_configured(),
    })


# ---------- Actions ----------

@app.put("/applications/{app_uuid}/commits/{bitbucket_commit_id}/status")
def update_status(request_data: schemas.StatusDataRequest, app_uuid: str, bitbucket_commit_id: str, db: DatabaseSession):
    commit = commit_or_404(db, app_uuid, bitbucket_commit_id)
    crud.set_commit_status(db, commit, request_data.status)
    return {"message": "Status updated", "status": commit.status}


@app.put("/process-security-data/")
def process_security_data(request_data: schemas.SecurityDataRequest, db: DatabaseSession):
    """Called by the pipeline after a scan: import the findings for one commit."""
    project_id, version_id = security_integrations.extract_blackduck_uuids(request_data.blackduck_url)
    if not project_id:
        raise HTTPException(status_code=400, detail="Invalid Black Duck URL format")

    created = []  # Removed again if the first import fails, so a failed scan never looks like a clean one
    commit = crud.get_commit_by_bitbucket_commit_id(db, request_data.bitbucket_commit_id)
    if commit is not None and commit.application_uuid != project_id:
        raise HTTPException(status_code=409, detail="This commit ID already belongs to another application")

    application = crud.get_application(db, project_id)
    if application is None:
        if crud.get_application_by_name(db, request_data.name):
            raise HTTPException(status_code=409, detail=f"Another Black Duck project is already called {request_data.name!r}")
        application = crud.create_application(db, project_id, request_data.name)
        created.append(application)

    commit_date = request_data.commit_date.replace(tzinfo=None) if request_data.commit_date else None
    if commit is None:
        commit = crud.create_commit(
            db, project_id, request_data.bitbucket_commit_id, request_data.version_name, version_id, commit_date
        )
        created.append(commit)
    else:
        commit.release_name = request_data.version_name
        commit.version_id = version_id
        if commit_date is not None:
            commit.commit_date = commit_date

    try:
        crud.refresh_security_scan_details(db, commit, request_data.blackduck_url, request_data.snapshot_id)
    except Exception as error:
        db.rollback()
        for record in reversed(created):
            db.delete(record)
        db.commit()
        if isinstance(error, NotConfiguredError):
            raise HTTPException(status_code=503, detail=str(error))
        if isinstance(error, IntegrationError):
            raise HTTPException(status_code=502, detail=str(error))
        logger.exception("Processing security data failed")
        raise HTTPException(status_code=500, detail="Could not process the security data")

    counts = releases.counts_for(commit)
    return {
        "message": "Security data imported",
        "application_data": {
            "application_uuid": project_id,
            "bitbucket_commit_id": commit.bitbucket_commit_id,
            "version_id": commit.version_id,
            **{severity.lower(): getattr(counts, severity.lower()) for severity in releases.SEVERITIES},
        },
    }


@app.put("/api/blackduck/vulnerabilities/update_remediation_status")
def update_remediation_status(request_data: schemas.RemediationUpdateRequest, db: DatabaseSession):
    """Write a triage decision back to Black Duck, then refresh this commit's Black Duck findings."""
    commit = commit_or_404(db, request_data.application_uuid, request_data.bitbucket_commit_id)
    if not security_integrations.blackduck_configured():
        raise HTTPException(status_code=503, detail="Black Duck isn't configured: set BLACKDUCK_URL and BLACKDUCK_API_TOKEN")
    matches = [
        f for f in commit.blackduck_vulnerabilities
        if f.bdsa_id == request_data.bdsa_id
        and (request_data.component_name is None or request_data.component_name == f.component_name)
    ]
    if not matches:
        raise HTTPException(status_code=404, detail="No matching finding in this scan")
    if len(matches) > 1:
        raise HTTPException(status_code=409, detail="Multiple components match. Specify component_name.")
    target_id = matches[0].target_id
    if not target_id:
        raise HTTPException(status_code=409, detail="No unique target. Rescan or triage in Black Duck.")
    if request_data.target_id is not None and request_data.target_id != target_id:
        raise HTTPException(status_code=409, detail="The finding changed. Refresh before triage.")

    try:
        updated = security_integrations.update_blackduck_remediation(
            commit.application_uuid, commit.version_id, request_data.bdsa_id,
            request_data.remediationStatus, request_data.comment, request_data.component_name, target_id,
        )
    except AmbiguousComponentError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except NotConfiguredError as error:
        raise HTTPException(status_code=503, detail=str(error))
    except IntegrationError as error:
        raise HTTPException(status_code=502, detail=str(error))
    if not updated:
        raise HTTPException(status_code=404, detail="Black Duck doesn't list this vulnerability for the selected target")

    blackduck_url = f"{config.blackduckBaseUrl}/api/projects/{commit.application_uuid}/versions/{commit.version_id}"
    try:
        crud.refresh_security_scan_details(db, commit, blackduck_url, None)
    except IntegrationError as error:
        raise HTTPException(status_code=502, detail="Black Duck was updated, but reading it back failed") from error
    return {"message": "Triage saved to Black Duck", "updated": updated}


# ---------- JSON ----------

@app.get("/api/applications/{app_uuid}", response_model=schemas.ApplicationResponse)
def get_application(app_uuid: str, db: DatabaseSession):
    return application_or_404(db, app_uuid)


@app.get("/api/applications/{app_uuid}/production-commit")
def get_current_production_commit(app_uuid: str, db: DatabaseSession):
    application_or_404(db, app_uuid)
    commit = crud.get_production_commit(db, app_uuid)
    return {"bitbucket_commit_id": commit.bitbucket_commit_id if commit else None}
