"""Runs the app against local mock Black Duck and Coverity servers.

The mocks reject requests with the wrong credentials, headers or body, and return results in pages.
"""
import base64
import json
import os
import sys
import threading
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
import security_integrations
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
    "component_name": "spring", "remediationStatus": "MITIGATED", "comment": "Not reachable",
}


def counts(response):
    data = response.json()["application_data"]
    return [data[key] for key in ("critical", "high", "medium", "low")]


def test_imports_findings_from_both_tools(client, tools):
    response = client.put("/process-security-data/", json=SCAN)
    assert response.status_code == 200, response.text
    # BDSA-1 appears in two components but counts once; IGNORED and Fixed findings don't count
    assert counts(response) == [1, 2, 0, 1]
    with client.db() as db:
        assert db.query(models.BlackduckVulnerability).count() == 3
        log4j = db.query(models.BlackduckVulnerability).filter_by(bdsa_id="BDSA-1").one()
        assert log4j.recommended_version == "2.17.1"
        assert {row.cid for row in db.query(models.CoverityVulnerability)} == {10, 11}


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


def test_invalid_blackduck_url_is_a_client_error(client, tools):
    assert client.put("/process-security-data/", json={**SCAN, "blackduck_url": "https://x/y"}).status_code == 400


def test_triage_is_written_to_blackduck(client, tools):
    client.put("/process-security-data/", json=SCAN)
    response = client.put("/api/blackduck/vulnerabilities/update_remediation_status", json=TRIAGE)
    assert response.status_code == 200, response.text
    assert tools["bom"][1]["vulnerabilityWithRemediation"]["remediationStatus"] == "MITIGATED"
    with client.db() as db:
        spring = db.query(models.BlackduckVulnerability).filter_by(bdsa_id="BDSA-2").one()
        assert (spring.remediation_status, spring.security_comment) == ("MITIGATED", "Not reachable")
        assert db.query(models.CoverityVulnerability).count() == 2


def test_triage_rejects_unknown_values(client, tools):
    client.put("/process-security-data/", json=SCAN)
    url = "/api/blackduck/vulnerabilities/update_remediation_status"
    assert client.put(url, json={**TRIAGE, "remediationStatus": "WHATEVER"}).status_code == 422
    assert client.put(url, json={**TRIAGE, "bdsa_id": "BDSA-404"}).status_code == 404


def test_wrong_credentials_raise_instead_of_returning_nothing(tools, monkeypatch):
    monkeypatch.setattr(config, "blackduckApiToken", "wrong")
    monkeypatch.setattr(config, "coverityKey", "wrong")
    with pytest.raises(security_integrations.IntegrationError):
        security_integrations.get_blackduck_vulnerabilities(SCAN["blackduck_url"])
    with pytest.raises(security_integrations.IntegrationError):
        security_integrations.get_coverity_vulnerabilities(1001)


def test_only_one_commit_is_in_production(client, tools):
    for commit in ("abc123", "def456"):
        client.put("/process-security-data/", json={**SCAN, "bitbucket_commit_id": commit})
        assert client.put(f"/applications/proj-1/commits/{commit}/status", json={"status": "In Production"}).status_code == 200
    with client.db() as db:
        assert {c.bitbucket_commit_id: c.status for c in db.query(models.Commit)} == {
            "abc123": "Archived", "def456": "In Production",
        }


def test_pages_load_with_the_bundled_sample_data():
    sample = TestClient(app)
    uuid = "11111111-1111-1111-1111-111111111111"
    for path in ("/", f"/applications/{uuid}", f"/applications/{uuid}/commits/",
                 f"/applications/{uuid}/commits/6f89c7845/vulnerabilities"):
        assert sample.get(path).status_code == 200, path
