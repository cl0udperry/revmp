# Re:VMP

Re:VMP compares Coverity and Black Duck findings in a release candidate with the version in production.

I built it after reviewing the same findings release after release at a bank. The question I wanted to answer was simple. **What would we introduce if we shipped this version?**

In the `payments-api` demo, both releases have seven open findings. Five carried over, two are no longer open and two new high-severity findings appeared. A total count would hide both new issues.

[Run the demo](#running-the-demo) locally with sample data. This proof of concept has no login. Keep it on localhost.

![The payments-api release adds two high-severity findings](docs/release.png)

## What it shows

- **Releases.** For each application, see the last archived release, the one in production and the newest one in development. Each open finding is one block, worst first. Outlined blocks are new since production.
- **Release history.** See every scanned commit of an application. Releases newer than production are compared with production. Other releases are compared with the previous release, if available.
- **A release.** Compare new, carried-over and closed findings before promoting a release. The **No longer open** column shows everything open in the baseline that is now absent or closed. That includes ignored and mitigated findings, so the count alone cannot confirm a code fix. With Black Duck configured, saving a triage decision writes it back to Black Duck.

![Release overview for four sample applications](docs/releases.png)

## Matching and counting findings

- Re:VMP matches Black Duck findings by advisory ID and component name. If the same advisory moves from one component to another, the second component appears as new. Coverity findings match by CID within the application.
- Black Duck findings marked `NEW`, `NEEDS_REVIEW` or `REMEDIATION_REQUIRED` are open. All other statuses count as closed and appear separately.
- Each affected component counts separately. Multiple versions with the same component name share a row and remain open if any version is open. Use Black Duck for triage if there is no unique target.
- Coverity issues that are new or triaged are open. Dismissed and fixed issues aren't imported.
- Findings without a usable severity (such as Coverity's "Audit") are counted and drawn as hollow blocks.
- Only one release per application can be in production. Promoting one archives the old one.

## Running the demo

Use Python 3.11 or newer. These commands run the demo in a temporary SQLite database in Bash on macOS or Linux.

```bash
git clone https://github.com/cl0udperry/revmp.git
cd revmp
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
(
  demo_dir=$(mktemp -d) || exit 1
  export REVMP_DATABASE_URL="sqlite:///$demo_dir/demo.db"
  unset BLACKDUCK_URL BLACKDUCK_API_TOKEN COVERITY_URL COVERITY_USER COVERITY_KEY
  python seed.py && python -m uvicorn main:app --reload
)
```

Open http://127.0.0.1:8000 and select **payments-api** → **2025_May_SG/main**. Both April production and May development have seven open findings. Five carried over, two are no longer open and two new high-severity findings appeared. The total stayed the same, but the next release adds risk worth reviewing.

`seed.py` loads four fictional applications. The CVE IDs are real. Treat the example versions, severity ratings, triage notes and Coverity issues as demo data. The script refuses to seed a database containing existing rows or unrelated tables.

To start without the demo, run `python -m uvicorn main:app` in the activated environment. The default database is `sql_app.db` in the project directory unless you set `REVMP_DATABASE_URL`.

## Connecting Black Duck and Coverity

Set these before starting the server:

| Variable | Value |
| --- | --- |
| `BLACKDUCK_URL` | Base URL of your Black Duck server |
| `BLACKDUCK_API_TOKEN` | Black Duck API token |
| `COVERITY_URL` | Base URL of Coverity Connect |
| `COVERITY_USER`, `COVERITY_KEY` | Coverity user and authentication key |
| `REQUESTS_CA_BUNDLE` | Optional: your CA bundle if the servers use an internal CA |
| `REVMP_DATABASE_URL` | Optional: a SQLAlchemy URL if you don't want the local SQLite file |

After a scan, send a JSON request to `PUT /process-security-data/` using your project, version, snapshot and commit identifiers.

```json
{
  "blackduck_url": "https://blackduck.example/api/projects/project-1/versions/version-1",
  "snapshot_id": 12345,
  "commit_date": "2025-05-22T06:30:00Z",
  "bitbucket_commit_id": "abc123def456",
  "version_name": "2025_May_SG/main",
  "name": "payments-api"
}
```

Send the commit timestamp in `commit_date` with a time zone so late scans sort correctly. Re:VMP converts it to UTC. If omitted, a new commit uses its first import time and a rescan keeps the previous timestamp. A successful rescan with a timestamp can correct the order.

The import requires a Black Duck project version. Supply a Coverity `snapshot_id` to import both scanners. Omitting it on a rescan leaves any previous Coverity findings for that commit in place. Re:VMP fetches all requested results before replacing the stored findings. If a scanner request fails, the previous results remain available. The full API is at http://127.0.0.1:8000/docs.

## Saving a triage decision

The form sends the component name and an identifier for the scanned Black Duck target. It checks the live target before saving. A shared advisory requires a component selection. Ambiguous or stale targets return a conflict without writing. Refresh the page after rescanning.

**Upgrading an existing database.** Back up the database first. On startup, Re:VMP copies the old Black Duck rows into a new component table once and leaves the original table intact. Earlier releases stored a combined status for each advisory and local import times without a time zone. The copied components inherit that status and old timestamps are treated as UTC. Rescan with `commit_date` to restore exact dates and individual statuses. Migrated rows need a rescan before writeback.

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -W error
```

The tests run against local mock Black Duck and Coverity servers that check credentials, headers and paging. This version hasn't been run against a live Black Duck or Coverity server.

## Code

- `main.py`: pages and API routes
- `releases.py`: open counts and the comparison between releases
- `crud.py`: database reads and writes
- `security_integrations.py`: Black Duck and Coverity API clients
- `seed.py`: demo data

The app uses FastAPI, SQLAlchemy, SQLite and Jinja templates. A small script saves triage and status changes.

## Not done yet

- Login and roles
- Triage for Coverity findings (read only for now)
- Export for management reporting

## License

MIT, see [LICENSE](LICENSE).
