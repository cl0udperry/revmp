# 🛡️ Enterprise Vulnerability Management Platform (Re:VMP)

**Re:VMP** is a lightweight dashboard application designed to **visualize and manage vulnerabilities** across the development lifecycle. It pulls findings from **Coverity** and **Black Duck SCA** through their REST APIs, with built-in support for **deduplication** and **commit-level tracking**.

The platform addresses a common challenge faced in many organizations: duplicated "production vulnerabilities" that persist across multiple releases. Re:VMP helps ensure vulnerabilities are actively tracked and remediated during development, without disrupting current CI/CD processes.

This project began as a **personal proof of concept (POC)** to explore a scalable and minimally disruptive solution to a vulnerability data problem. It was built with the intention of solving a real-world challenge **independently and pragmatically**, without overhauling existing deployment pipelines.

---

## ✅ Use Cases

### For Security Teams:
- View vulnerability counts by severity
- Track vulnerabilities by commit and release
- Manage triage status and add comments
- Search across applications by name

### For Developers & Project Teams:
- Track and resolve vulnerabilities per organizational timelines
- Gain visibility on what needs fixing before production
- Improve development accountability with commit-level tracking

### For Reporting:
- Simplifies vulnerability reporting and summaries
- Enables integration with external dashboards for management visibility

---

## ✨ Features

### 📊 Dashboard Summary
- Table of all applications with severity breakdown
- Toggleable bar chart for Coverity and BlackDuck vulnerabilities
- Summary of total vulnerabilities by severity

### 🔍 Per-Commit Vulnerability Detail
- View vulnerabilities by specific commit and release
- Coverity and BlackDuck details with severity and type
- Set the triage status and comment of Black Duck findings, which are written back to Black Duck

### 🧱 Data Model
- Commit-level granularity
- App UUIDs mapped to Bitbucket + BlackDuck metadata
- Each vulnerability is counted once per commit, even if it affects several components

---

## 🛠️ Tech Stack

- **Backend**: Python, FastAPI, SQLAlchemy, SQLite
- **Frontend**: Jinja2 Templates, HTML/CSS, Chart.js
- **Styling**: Responsive layout with clean, minimal UI

---

## ⚙️ Setup & Installation

```bash
# 1. Clone the repository
git clone https://github.com/cl0udperry/revmp.git
cd revmp

# 2. Set up a virtual environment
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the development server
uvicorn main:app --reload
```

Then open http://127.0.0.1:8000. The included `sql_app.db` holds made-up sample data, so the dashboard works without access to Coverity or Black Duck. To start with an empty database, delete `sql_app.db` and run `python init_db.py`.

There is no login yet, so run it locally only.

### Connecting to Black Duck and Coverity

Set these environment variables before starting the server:

| Variable | Value |
| --- | --- |
| `BLACKDUCK_URL` | Base URL of your Black Duck server |
| `BLACKDUCK_API_TOKEN` | Black Duck API token |
| `COVERITY_URL` | Base URL of your Coverity Connect server |
| `COVERITY_USER`, `COVERITY_KEY` | Coverity user and authentication key |
| `REQUESTS_CA_BUNDLE` | Optional: path to your CA bundle if the servers use an internal CA |

Then import a scan by calling `PUT /process-security-data/` from your pipeline. The request format is shown at http://127.0.0.1:8000/docs.

### Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests run against local mock servers. This version has not been tested against a live Black Duck or Coverity server.

---

## 📌 TODO / Future Improvements
- User login and roles
- Coverity triage and comments (currently read-only)
- Enhancements to visualisations and overall design of platform
- Management report export (CSV, PDF)

## 📄 License
This project is licensed under the MIT License.
Feel free to fork, adapt, or contribute to improve it for your own organization or security team.

## 🙏 Acknowledgements
- Coverity
- BlackDuck
- FastAPI
- Chart.js
