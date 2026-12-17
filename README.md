# Re:VMP

A vulnerability dashboard for teams that scan with Coverity (SAST) and Black Duck (SCA).

When I was doing AppSec at a bank, I kept seeing the same findings in production across several releases, and it was hard to tell what a new release added or fixed. Re:VMP imports both tools' findings for every commit your pipeline scans, keeps track of which release is in production, and compares each new release with it.

It's a personal proof of concept. There's no login yet, so run it locally.

![Releases page](docs/releases.png)

## What it shows

- **Releases.** For each application, the last archived release, the one in production and the newest one in development, with what the next release adds and fixes. Each open finding is one block, worst first. Outlined blocks are new since production.
- **Release history.** Every scanned commit of an application. Releases newer than production are compared with production, the rest with the release before them.
- **A release.** Findings split into new, carried over (with how long they've been open) and fixed. Black Duck findings can be triaged from here and the decision is written back to Black Duck. Before promoting a release, it tells you what it would add to production.

![A release compared with production](docs/release.png)

How findings are matched and counted:

- A finding is the same between releases if it has the same Black Duck vulnerability ID or the same Coverity CID.
- Black Duck findings marked `NEW`, `NEEDS_REVIEW` or `REMEDIATION_REQUIRED` are open. Anything else (mitigated, ignored, patched and so on) is closed: listed, but not counted.
- A vulnerability that affects several components is counted once and stays open until every component is closed. Triage applies to all of them.
- Coverity issues that are new or triaged are open. Dismissed and fixed issues aren't imported.
- Findings without a usable severity (such as Coverity's "Audit") are counted and drawn as hollow blocks.
- Only one release per application can be in production. Promoting one archives the old one.

## Running it

Needs Python 3.11 or newer.

```bash
git clone https://github.com/cl0udperry/revmp.git
cd revmp
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python seed.py          # demo data, optional
uvicorn main:app --reload
```

Open http://127.0.0.1:8000.

`seed.py` loads four made-up applications. Their Black Duck findings are real public CVEs with the right component and fixed version. The applications, releases, triage comments and Coverity issues are invented. Without it you start with an empty database.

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

After a scan, have the pipeline call:

```
PUT /process-security-data/
{
  "blackduck_url": "https://blackduck.example/api/projects/<project>/versions/<version>",
  "snapshot_id": 12345,
  "bitbucket_commit_id": "<commit hash>",
  "version_name": "2025_May_SG/main",
  "name": "payments-api"
}
```

`snapshot_id` can be left out if you only use Black Duck. Scanning the same commit again replaces its findings. If either tool fails, nothing already stored is touched. The full API is at http://127.0.0.1:8000/docs.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests run against local mock Black Duck and Coverity servers that check credentials, headers and paging. This version hasn't been run against a live Black Duck or Coverity server.

## Code

- `main.py`: pages and API routes
- `releases.py`: open counts and the comparison between releases
- `crud.py`: database reads and writes
- `security_integrations.py`: Black Duck and Coverity API clients
- `seed.py`: demo data

FastAPI, SQLAlchemy, SQLite and Jinja templates. No JavaScript framework; the only script on the pages saves triage and status changes.

## Not done yet

- Login and roles
- Triage for Coverity findings (read only for now)
- Export for management reporting

## License

MIT, see [LICENSE](LICENSE).
