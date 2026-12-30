"""Runs the app against local mock Black Duck and Coverity servers.

The mocks reject requests with the wrong credentials, headers or body, and return results in pages.
"""
import base64
import json
import os
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import config
import models
import releases
import security_integrations
import seed
from database import Base, get_db
from main import app

BOM = "application/vnd.blackducksoftware.bill-of-materials-6+json"
BASIC = "Basic " + base64.b64encode(b"svc-user:svc-key").decode()


class MockTools(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=None, headers=None):
        data = json.dumps(body if body is not None else {}).encode()
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")

    def bearer_ok(self):
        return self.headers.get("Authorization") == "Bearer bearer-123"

    def do_POST(self):
        url, body, state = urlparse(self.path), self.body(), self.server.state
        if url.path == "/api/tokens/authenticate":
            if self.headers.get("Authorization") != "token bd-token":
                return self.reply(401)
            return self.reply(200, {"bearerToken": "bearer-123"}, {"X-CSRF-TOKEN": "csrf-456"})
        if url.path == "/api/v2/issues/search":
            if state["coverity_down"]:
                return self.reply(503)
            if self.headers.get("Authorization") != BASIC:
                return self.reply(401)
            matcher = body["filters"][0]["matchers"][0]
            if matcher["id"] != "77" or body["snapshotScope"]["show"]["scope"] != "1001":
                return self.reply(400)
            offset = int(parse_qs(url.query)["offset"][0])
            rows = [[{"key": key, "value": value} for key, value in issue.items()] for issue in state["issues"]]
            return self.reply(200, {"totalRows": len(rows), "rows": rows[offset:offset + 2]})
        self.reply(404)

    def do_GET(self):
        url, state = urlparse(self.path), self.server.state
        if url.path == "/api/v2/snapshots/1001":
            return self.reply(200, {"streamId": 77}) if self.headers.get("Authorization") == BASIC else self.reply(401)
        if not self.bearer_ok():
            return self.reply(401)
        if url.path == "/api/projects/proj-1/versions/ver-1/vulnerable-bom-components":
            if self.headers.get("Accept") != BOM:
                return self.reply(406)
            offset = int(parse_qs(url.query)["offset"][0])
            return self.reply(200, {"totalCount": len(state["bom"]), "items": state["bom"][offset:offset + 2]})
        if url.path == "/api/components/log4j/versions/1/upgrade-guidance":
            return self.reply(200, {"shortTerm": {"versionName": "2.17.1"}})
        self.reply(404)

    def do_PUT(self):
        body = self.body()
        if not self.bearer_ok() or self.headers.get("X-CSRF-TOKEN") != "csrf-456" or self.headers.get("Content-Type") != BOM:
            return self.reply(403)
        for item in self.server.state["bom"]:
            if item["_meta"]["href"].endswith(self.path):
                item["vulnerabilityWithRemediation"].update(
                    remediationStatus=body["remediationStatus"], remediationComment=body["comment"]
                )
                return self.reply(202)
        self.reply(404)


def bom_item(base, component, vulnerability, severity, status="NEW"):
    return {
        "componentName": component,
        "componentVersion": f"{base}/api/components/{component}/versions/1",
        "vulnerabilityWithRemediation": {
            "vulnerabilityName": vulnerability, "severity": severity, "remediationStatus": status,
        },
        "_meta": {"href": f"{base}/api/remediation/{component}/{vulnerability}"},
    }


@pytest.fixture
def tools(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockTools)
    base = f"http://127.0.0.1:{server.server_port}"
    server.state = {
        "coverity_down": False,
        "bom": [
            bom_item(base, "log4j", "BDSA-1", "CRITICAL"),
            bom_item(base, "spring", "BDSA-2", "HIGH"),
            bom_item(base, "shaded-log4j", "BDSA-1", "CRITICAL"),
            bom_item(base, "jackson", "BDSA-3", "MEDIUM", "IGNORED"),
        ],
        "issues": [
            {"cid": "10", "displayImpact": "High", "displayType": "SQL injection", "status": "New"},
            {"cid": "11", "displayImpact": "Low", "displayType": "Dead code", "status": "New"},
            {"cid": "12", "displayImpact": "High", "displayType": "XSS", "status": "Fixed"},
        ],
    }
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    for name, value in {
        "blackduckBaseUrl": base, "blackduckApiToken": "bd-token",
        "coverityBaseUrl": base, "coverityUser": "svc-user", "coverityKey": "svc-key",
    }.items():
        monkeypatch.setattr(config, name, value)
    yield server.state
    server.shutdown()
    server.server_close()


@pytest.fixture
def client():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)

    def override():
        db = session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    test_client = TestClient(app)
    test_client.db = session
    yield test_client
    app.dependency_overrides.clear()


SCAN = {
    "blackduck_url": "https://bd.example/api/projects/proj-1/versions/ver-1/components",
    "snapshot_id": 1001, "bitbucket_commit_id": "abc123", "version_name": "release/main", "name": "Demo App",
}
TRIAGE = {
    "application_uuid": "proj-1", "bitbucket_commit_id": "abc123", "bdsa_id": "BDSA-2",
    "remediationStatus": "MITIGATED", "comment": "Not reachable",
}
TRIAGE_URL = "/api/blackduck/vulnerabilities/update_remediation_status"
HTML = {"Accept": "text/html"}


def counts(response):
    data = response.json()["application_data"]
    return [data[key] for key in ("critical", "high", "medium", "low")]


def add_other_app(client, name="Other App", commit_id="zzz999"):
    with client.db() as db:
        db.add(models.Application(uuid="proj-2", name=name))
        db.add(models.Commit(application_uuid="proj-2", bitbucket_commit_id=commit_id, release_name="r1", version_id="v2"))
        db.commit()


# ---------- Import ----------

def test_imports_findings_from_both_tools(client, tools):
    response = client.put("/process-security-data/", json=SCAN)
    assert response.status_code == 200, response.text
    # BDSA-1 is in two components but counts once; IGNORED and Fixed findings don't count
    assert counts(response) == [1, 2, 0, 1]
    with client.db() as db:
        assert db.query(models.BlackduckVulnerability).count() == 3
        log4j = db.query(models.BlackduckVulnerability).filter_by(bdsa_id="BDSA-1").one()
        assert log4j.component_name == "log4j, shaded-log4j"
        assert log4j.recommended_version == "2.17.1"
        assert {row.cid for row in db.query(models.CoverityVulnerability)} == {10, 11}


def test_vulnerability_stays_open_while_any_component_is_open(client, tools):
    tools["bom"][0]["vulnerabilityWithRemediation"]["remediationStatus"] = "IGNORED"  # log4j ignored, shaded-log4j still NEW
    assert counts(client.put("/process-security-data/", json=SCAN))[0] == 1


def test_rescan_replaces_findings(client, tools):
    client.put("/process-security-data/", json=SCAN)
    tools["bom"] = tools["bom"][1:2]
    assert counts(client.put("/process-security-data/", json=SCAN)) == [0, 2, 0, 1]


def test_failed_rescan_keeps_old_findings(client, tools):
    client.put("/process-security-data/", json=SCAN)
    tools["coverity_down"] = True
    assert client.put("/process-security-data/", json=SCAN).status_code == 502
    with client.db() as db:
        assert db.query(models.BlackduckVulnerability).count() == 3
        assert db.query(models.CoverityVulnerability).count() == 2


def test_failed_first_scan_leaves_nothing_behind(client, tools):
    tools["coverity_down"] = True
    assert client.put("/process-security-data/", json=SCAN).status_code == 502
    with client.db() as db:
        assert db.query(models.Commit).count() == 0
        assert db.query(models.Application).count() == 0


def test_invalid_input_is_a_client_error(client, tools):
    assert client.put("/process-security-data/", json={**SCAN, "blackduck_url": "https://x/y"}).status_code == 400
    # Commit IDs end up in URLs
    assert client.put("/process-security-data/", json={**SCAN, "bitbucket_commit_id": "feature/x"}).status_code == 422


def test_commit_of_another_application_is_not_overwritten(client, tools):
    add_other_app(client, commit_id="abc123")
    response = client.put("/process-security-data/", json=SCAN)
    assert response.status_code == 409
    with client.db() as db:
        assert db.query(models.Commit).filter_by(bitbucket_commit_id="abc123").one().application_uuid == "proj-2"


def test_application_name_clash_is_explained(client, tools):
    add_other_app(client, name="Demo App")
    response = client.put("/process-security-data/", json=SCAN)
    assert response.status_code == 409
    assert "Demo App" in response.json()["detail"]


def test_missing_settings_are_reported(client, monkeypatch):
    monkeypatch.setattr(config, "blackduckBaseUrl", "")
    response = client.put("/process-security-data/", json=SCAN)
    assert response.status_code == 503
    assert "BLACKDUCK_URL" in response.json()["detail"]


def test_wrong_credentials_raise_instead_of_returning_nothing(tools, monkeypatch):
    monkeypatch.setattr(config, "blackduckApiToken", "wrong")
    monkeypatch.setattr(config, "coverityKey", "wrong")
    with pytest.raises(security_integrations.IntegrationError):
        security_integrations.get_blackduck_vulnerabilities(SCAN["blackduck_url"])
    with pytest.raises(security_integrations.IntegrationError):
        security_integrations.get_coverity_vulnerabilities(1001)


# ---------- Triage ----------

def test_triage_is_written_to_blackduck(client, tools):
    client.put("/process-security-data/", json=SCAN)
    response = client.put(TRIAGE_URL, json=TRIAGE)
    assert response.status_code == 200, response.text
    assert tools["bom"][1]["vulnerabilityWithRemediation"]["remediationStatus"] == "MITIGATED"
    with client.db() as db:
        spring = db.query(models.BlackduckVulnerability).filter_by(bdsa_id="BDSA-2").one()
        assert (spring.remediation_status, spring.security_comment) == ("MITIGATED", "Not reachable")
        assert db.query(models.CoverityVulnerability).count() == 2


def test_triage_applies_to_every_affected_component(client, tools):
    client.put("/process-security-data/", json=SCAN)
    response = client.put(TRIAGE_URL, json={**TRIAGE, "bdsa_id": "BDSA-1", "remediationStatus": "PATCHED"})
    assert response.json()["updated"] == 2
    assert {item["vulnerabilityWithRemediation"]["remediationStatus"] for item in tools["bom"] if item["componentName"].endswith("log4j")} == {"PATCHED"}


def test_findings_still_needing_work_are_counted(client, tools):
    client.put("/process-security-data/", json=SCAN)
    client.put(TRIAGE_URL, json={**TRIAGE, "remediationStatus": "NEEDS_REVIEW"})
    assert counts(client.put("/process-security-data/", json=SCAN)) == [1, 2, 0, 1]


def test_triage_rejects_unknown_values(client, tools):
    client.put("/process-security-data/", json=SCAN)
    assert client.put(TRIAGE_URL, json={**TRIAGE, "remediationStatus": "WHATEVER"}).status_code == 422
    assert client.put(TRIAGE_URL, json={**TRIAGE, "bdsa_id": "BDSA-404"}).status_code == 404


def test_triage_without_blackduck_settings_says_why(client, monkeypatch):
    add_other_app(client)
    monkeypatch.setattr(config, "blackduckBaseUrl", "")
    response = client.put(TRIAGE_URL, json={**TRIAGE, "application_uuid": "proj-2", "bitbucket_commit_id": "zzz999"})
    assert response.status_code == 503
    assert "BLACKDUCK_URL" in response.json()["detail"]


# ---------- Release status ----------

def test_only_one_commit_is_in_production(client, tools):
    for commit in ("abc123", "def456"):
        client.put("/process-security-data/", json={**SCAN, "bitbucket_commit_id": commit})
        assert client.put(f"/applications/proj-1/commits/{commit}/status", json={"status": "In Production"}).status_code == 200
    with client.db() as db:
        assert {c.bitbucket_commit_id: c.status for c in db.query(models.Commit)} == {
            "abc123": "Archived", "def456": "In Production",
        }


def test_status_change_only_touches_its_own_application(client, tools):
    client.put("/process-security-data/", json=SCAN)
    client.put("/applications/proj-1/commits/abc123/status", json={"status": "In Production"})
    add_other_app(client)
    # proj-2's commit addressed through proj-1's URL
    assert client.put("/applications/proj-1/commits/zzz999/status", json={"status": "In Production"}).status_code == 404
    with client.db() as db:
        assert db.query(models.Commit).filter_by(bitbucket_commit_id="abc123").one().status == "In Production"
        assert db.query(models.Commit).filter_by(bitbucket_commit_id="zzz999").one().status == "In Development"


def test_unknown_status_is_rejected(client, tools):
    client.put("/process-security-data/", json=SCAN)
    assert client.put("/applications/proj-1/commits/abc123/status", json={"status": "Live"}).status_code == 422


# ---------- Pages and the demo data ----------

def run_seed(path):
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "seed.py")],
        env={**os.environ, "REVMP_DATABASE_URL": f"sqlite:///{path.as_posix()}?token=demo-only"},
        capture_output=True, text=True,
    )


def test_seed_preserves_existing_data_and_keeps_database_url_private(tmp_path):
    path = tmp_path / "demo.db"
    first = run_seed(path)
    assert first.returncode == 0, first.stderr
    assert "demo-only" not in first.stdout + first.stderr
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM applications").fetchone() == (4,)
        db.execute("UPDATE applications SET name = 'local change' WHERE name = 'payments-api'")
        db.commit()

    second = run_seed(path)
    assert second.returncode != 0
    assert "Refusing to seed" in second.stderr
    assert "demo-only" not in second.stdout + second.stderr
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM applications WHERE name = 'local change'").fetchone() == (1,)


def test_seed_refuses_unrelated_database_before_creating_tables(tmp_path):
    path = tmp_path / "other.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE unrelated (id INTEGER)")
    result = run_seed(path)
    assert result.returncode != 0
    assert "Refusing to seed" in result.stderr
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall() == [("unrelated",)]


@pytest.fixture
def demo(client):
    with client.db() as db:
        seed.build(db)
    return client


def demo_ids(client, name):
    with client.db() as db:
        app_uuid = db.query(models.Application).filter_by(name=name).one().uuid
        commits = {c.release_name.split("/")[0]: c.bitbucket_commit_id for c in db.query(models.Commit).filter_by(application_uuid=app_uuid)}
    return app_uuid, commits


def test_development_release_is_compared_with_production(demo):
    app_uuid, commits = demo_ids(demo, "payments-api")
    with demo.db() as db:
        history = releases.lane_for(db, db.query(models.Application).filter_by(uuid=app_uuid).one())
        comparison = history.comparison
        assert comparison.baseline.release_name == "2025_Apr_SG/main"
        assert {f.key for f in comparison.new} == {"bd:CVE-2023-24998", "cov:210533"}
        assert {f.key for f in comparison.fixed} == {"bd:CVE-2022-22965", "cov:210488"}
        assert len(comparison.carried) == 5
        carried = {f.key: f.since.release_name for f in comparison.carried}
        assert carried["bd:CVE-2020-36518"] == "2025_Feb_SG/main"
        # Mitigated and ignored findings are listed apart and never counted
        assert {f.ident for f in comparison.closed} == {"CVE-2022-42003", "CVE-2020-8908"}


def test_older_releases_are_compared_with_the_one_before(demo):
    app_uuid, commits = demo_ids(demo, "payments-api")
    with demo.db() as db:
        history = releases.lane_for(db, db.query(models.Application).filter_by(uuid=app_uuid).one()).commits
        feb = next(c for c in history if c.release_name.startswith("2025_Feb"))
        mar = next(c for c in history if c.release_name.startswith("2025_Mar"))
        assert releases.compare(history, mar).baseline.id == feb.id
        assert releases.compare(history, feb).baseline is None


def test_every_page_renders_with_the_demo_data(demo):
    assert demo.get("/", headers=HTML).status_code == 200
    page = demo.get("/applications/", headers=HTML).text
    assert "payments-api" in page and "Not in production yet" in page
    for name in seed.APPS:
        app_uuid, commits = demo_ids(demo, name)
        assert demo.get(f"/applications/{app_uuid}/commits/", headers=HTML).status_code == 200
        for commit_id in commits.values():
            response = demo.get(f"/applications/{app_uuid}/commits/{commit_id}/vulnerabilities", headers=HTML)
            assert response.status_code == 200, (name, commit_id)
    app_uuid, commits = demo_ids(demo, "payments-api")
    page = demo.get(f"/applications/{app_uuid}/commits/{commits['2025_May_SG']}/vulnerabilities", headers=HTML).text
    assert "commons-fileupload" in page and "<b>2 high</b>" in page


def test_missing_pages_get_an_html_error_and_the_api_gets_json(client):
    response = client.get("/applications/nope/commits/", headers=HTML)
    assert response.status_code == 404 and "Not found" in response.text
    response = client.get("/api/applications/nope")
    assert response.status_code == 404 and response.json()["detail"]


def test_application_without_scans_shows_an_empty_page(client):
    with client.db() as db:
        db.add(models.Application(uuid="proj-3", name="Empty"))
        db.commit()
    response = client.get("/applications/proj-3/commits/", headers=HTML)
    assert response.status_code == 200 and "No scans imported" in response.text


# ---------- Edge cases found in review ----------

def make_app(client, name, releases_and_findings):
    """releases_and_findings: [(status, day, [(cid, severity)])], oldest first."""
    from datetime import datetime
    with client.db() as db:
        db.add(models.Application(uuid=name, name=name))
        for i, (status, day, findings) in enumerate(releases_and_findings):
            commit_id = f"{name}{i}"
            db.add(models.Commit(application_uuid=name, bitbucket_commit_id=commit_id, release_name=f"r{i}",
                                 status=status, version_id="v", commit_date=datetime(2025, 1, day)))
            for cid, severity in findings:
                db.add(models.CoverityVulnerability(application_uuid=name, bitbucket_commit_id=commit_id,
                                                    cid=cid, severity=severity, type="t", status="New"))
        db.commit()
    with client.db() as db:
        return releases.lane_for(db, db.query(models.Application).filter_by(uuid=name).one())


def test_findings_without_a_known_severity_still_count(client):
    lane = make_app(client, "audit", [("In Development", 1, [(1, "Audit"), (2, "Unknown")])])
    assert lane.counts[lane.development.id].total == 2


def test_new_medium_findings_are_not_reported_as_nothing_new(client):
    lane = make_app(client, "med", [("In Production", 1, []), ("In Development", 2, [(1, "Medium")])])
    assert lane.headline() == ("1 new medium or low finding waiting to ship", "neutral")


def test_rollback_keeps_the_releases_page_in_order(client):
    # r1 was in production, then the team rolled back to r0. r1 is archived but newer than production.
    lane = make_app(client, "rollback", [("In Production", 1, []), ("Archived", 2, [(1, "High")]), ("In Development", 3, [])])
    assert lane.production.release_name == "r0"
    assert lane.archived is None
    assert lane.development.release_name == "r2"
    # A development release older than production isn't "next"
    lane = make_app(client, "stale", [("In Development", 1, [(1, "High")]), ("In Production", 2, [])])
    assert lane.development is None and lane.headline() == ("No release in development", "neutral")


def test_older_release_page_explains_it_is_older_than_production(demo):
    app_uuid, commits = demo_ids(demo, "payments-api")
    page = demo.get(f"/applications/{app_uuid}/commits/{commits['2025_Feb_SG']}/vulnerabilities", headers=HTML).text
    assert "older than the one in production" in page and "Nothing is in production yet" not in page


def test_triaged_coverity_issues_are_still_imported(client, tools):
    tools["issues"].append({"cid": "13", "displayImpact": "Medium", "displayType": "XXE", "status": "Triaged"})
    assert counts(client.put("/process-security-data/", json=SCAN))[2] == 1
