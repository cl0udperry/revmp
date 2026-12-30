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
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select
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
from database import Base, get_db, initialise_database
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
    # Each affected component counts separately. IGNORED and Fixed findings are closed.
    assert counts(response) == [2, 2, 0, 1]
    with client.db() as db:
        assert db.query(models.BlackduckVulnerability).count() == 4
        affected = db.query(models.BlackduckVulnerability).filter_by(bdsa_id="BDSA-1")
        assert {item.component_name for item in affected} == {"log4j", "shaded-log4j"}
        log4j = affected.filter_by(component_name="log4j").one()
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
        assert db.query(models.BlackduckVulnerability).count() == 4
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


def test_triage_requires_a_component_when_an_advisory_is_shared(client, tools):
    client.put("/process-security-data/", json=SCAN)
    body = {**TRIAGE, "bdsa_id": "BDSA-1", "remediationStatus": "PATCHED"}
    affected = [item for item in tools["bom"] if item["componentName"].endswith("log4j")]
    assert client.put(TRIAGE_URL, json=body).status_code == 409
    assert all(item["vulnerabilityWithRemediation"]["remediationStatus"] == "NEW" for item in affected)

    page = client.get("/applications/proj-1/commits/abc123/vulnerabilities", headers=HTML).text
    for item in affected:
        assert f'data-bdsa="BDSA-1" data-component="{item["componentName"]}"' in page
    assert "component_name: form.dataset.component" in page
    assert "target_id: form.dataset.target" in page
    with client.db() as db:
        target = db.query(models.BlackduckVulnerability).filter_by(
            bdsa_id="BDSA-1", component_name="log4j"
        ).one().target_id
    assert target and f'data-component="log4j" data-target="{target}"' in page
    response = client.put(TRIAGE_URL, json={**body, "component_name": "log4j", "target_id": target})
    assert response.status_code == 200, response.text
    assert response.json()["updated"] == 1
    statuses = {item["componentName"]: item["vulnerabilityWithRemediation"]["remediationStatus"]
                for item in affected}
    assert statuses == {"log4j": "PATCHED", "shaded-log4j": "NEW"}
    with client.db() as db:
        records = db.query(models.BlackduckVulnerability).filter_by(bdsa_id="BDSA-1")
        assert {row.component_name: row.remediation_status for row in records} == statuses


def test_findings_still_needing_work_are_counted(client, tools):
    client.put("/process-security-data/", json=SCAN)
    client.put(TRIAGE_URL, json={**TRIAGE, "remediationStatus": "NEEDS_REVIEW"})
    assert counts(client.put("/process-security-data/", json=SCAN)) == [2, 2, 0, 1]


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
        capture_output=True, text=True, check=False,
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
    app_uuid, _ = demo_ids(demo, "payments-api")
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
    app_uuid, _ = demo_ids(demo, "payments-api")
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
    assert "<h2>No longer open</h2>" in page and "<h2>Fixed</h2>" not in page
    overview = demo.get("/applications/", headers=HTML).text
    history = demo.get(f"/applications/{app_uuid}/commits/", headers=HTML).text
    for html in (overview, history):
        assert "2 no longer open" in html and "2 fixed" not in html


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


# ---------- Release ordering, component identity and upgrades ----------

def scan(client, identifier, timestamp=None):
    body = {**SCAN, "bitbucket_commit_id": identifier}
    if timestamp is not None:
        body["commit_date"] = timestamp
    return client.put("/process-security-data/", json=body)


def scanned_lane(db):
    app = db.query(models.Application).filter_by(uuid="proj-1").one()
    return releases.lane_for(db, app)


def test_late_scan_uses_event_time_even_across_time_zones(client, tools):
    assert scan(client, "live", "2026-10-01T10:00:00Z").status_code == 200
    assert client.put("/applications/proj-1/commits/live/status", json={"status": "In Production"}).is_success
    assert scan(client, "older", "2026-10-01T17:00:00+08:00").status_code == 200
    # A rescan without a timestamp must leave the ordering intact.
    assert scan(client, "older").status_code == 200
    with client.db() as db:
        history = scanned_lane(db)
        assert history.development is None
        assert history.commits[1].commit_date == datetime(2026, 10, 1, 9)
        assert releases.compare(history.commits, history.production).baseline is history.commits[1]
    commits = client.get("/api/applications/proj-1").json()["commits"]
    assert [c["bitbucket_commit_id"] for c in commits] == ["live", "older"]
    assert commits[1]["commit_date"] == "2026-10-01T09:00:00Z"


def test_rescan_can_correct_an_import_date_only_on_success(client, tools):
    assert scan(client, "abc123").is_success
    assert scan(client, "abc123", "2025-01-01T00:00:00Z").is_success
    tools["coverity_down"] = True
    assert scan(client, "abc123", "2026-01-01T00:00:00Z").status_code == 502
    with client.db() as db:
        assert scanned_lane(db).development.commit_date == datetime(2025, 1, 1)


@pytest.mark.parametrize("timestamp", ["2025-01-01T00:00:00", "0001-01-01T00:00:00+08:00"])
def test_timestamp_requires_an_offset_and_valid_utc_time(client, timestamp):
    assert scan(client, "abc123", timestamp).status_code == 422


def test_new_component_is_visible_even_when_the_advisory_is_unchanged(client, tools):
    assert scan(client, "live", "2025-01-01T00:00:00Z").is_success
    assert client.put("/applications/proj-1/commits/live/status", json={"status": "In Production"}).is_success
    tools["bom"][2] = bom_item(config.blackduckBaseUrl, "another-library", "BDSA-1", "HIGH")
    assert scan(client, "rc", "2025-02-01T00:00:00Z").is_success
    with client.db() as db:
        diff = scanned_lane(db).comparison
        assert [(f.ident, f.title) for f in diff.new] == [("BDSA-1", "another-library")]
        assert [f.title for f in diff.fixed] == ["shaded-log4j"]
        assert [f.title for f in diff.carried if f.ident == "BDSA-1"] == ["log4j"]
        assert diff.new[0].since is diff.release
        assert diff.new[0].severity == "High"


def test_ambiguous_or_stale_component_cannot_change_a_different_target(client, tools):
    assert scan(client, "abc123").is_success
    assert client.put(TRIAGE_URL, json={**TRIAGE, "component_name": "missing"}).status_code == 404
    duplicate = bom_item(config.blackduckBaseUrl, "spring", "BDSA-2", "HIGH")
    duplicate["componentVersion"] += "0"
    tools["bom"].append(duplicate)
    assert client.put(TRIAGE_URL, json={**TRIAGE, "component_name": "spring"}).status_code == 409
    assert all(item["vulnerabilityWithRemediation"]["remediationStatus"] == "NEW"
               for item in tools["bom"] if item["componentName"] == "spring")


def test_changed_version_is_blocked_both_before_and_after_rescan(client, tools):
    assert scan(client, "abc123").is_success
    with client.db() as db:
        initial = db.query(models.BlackduckVulnerability).filter_by(component_name="spring").one().target_id
    form = {**TRIAGE, "component_name": "spring", "target_id": initial}
    remote = tools["bom"][1]
    remote["componentVersion"] += "0"
    assert client.put(TRIAGE_URL, json=form).status_code == 409
    assert scan(client, "abc123").is_success
    assert client.put(TRIAGE_URL, json=form).status_code == 409
    assert remote["vulnerabilityWithRemediation"]["remediationStatus"] == "NEW"
    with client.db() as db:
        current = db.query(models.BlackduckVulnerability).filter_by(component_name="spring").one().target_id
    assert client.put(TRIAGE_URL, json={**form, "target_id": current}).is_success
    assert remote["vulnerabilityWithRemediation"]["remediationStatus"] == "MITIGATED"


def test_missing_version_never_authorises_a_write(client, tools):
    del tools["bom"][1]["componentVersion"]
    assert scan(client, "abc123").is_success
    assert client.put(TRIAGE_URL, json=TRIAGE).status_code == 409
    assert tools["bom"][1]["vulnerabilityWithRemediation"]["remediationStatus"] == "NEW"


def test_legacy_database_is_copied_once_without_destroying_original_data(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:
        conn.exec_driver_sql("""
            CREATE TABLE blackduck_vulnerabilities (
                id INTEGER PRIMARY KEY, application_uuid TEXT, bitbucket_commit_id TEXT, bdsa_id TEXT,
                component_name TEXT, severity TEXT, recommended_version TEXT, remediation_status TEXT,
                security_comment TEXT, UNIQUE (application_uuid, bitbucket_commit_id, bdsa_id)
            )
        """)
        conn.exec_driver_sql("""
            INSERT INTO blackduck_vulnerabilities VALUES
              (1, 'proj-1', 'abc', 'BDSA-1', 'one, two', 'High', '1.1', 'NEW', 'pending')
        """)
    initialise_database(engine)
    initialise_database(engine)
    with engine.connect() as conn:
        assert "blackduck_vulnerabilities" in inspect(conn).get_table_names()
        assert conn.exec_driver_sql("SELECT component_name FROM blackduck_vulnerabilities").scalar() == "one, two"
        finding = models.BlackduckVulnerability
        assert set(conn.execute(select(finding.component_name, finding.security_comment))) == {
            ("one", "pending"), ("two", "pending")
        }
    engine.dispose()


def test_failed_sqlite_migration_can_be_retried(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'incomplete.db'}")
    with engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE blackduck_vulnerabilities (id INTEGER PRIMARY KEY)")
        conn.exec_driver_sql("INSERT INTO blackduck_vulnerabilities VALUES (1)")
    with pytest.raises(KeyError):
        initialise_database(engine)
    with engine.connect() as conn:
        assert inspect(conn).get_table_names() == ["blackduck_vulnerabilities"]
        assert conn.exec_driver_sql("SELECT id FROM blackduck_vulnerabilities").scalar() == 1
    engine.dispose()
