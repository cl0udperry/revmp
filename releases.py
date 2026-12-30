"""Turns stored findings into what the pages show: open counts per release and the
difference between a release and the one it's compared with.

Match Black Duck findings by advisory and component, and Coverity findings by CID.
"""
from dataclasses import dataclass, field

import crud
from models import Commit

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}

# Black Duck statuses that still need someone to act. The rest (MITIGATED, IGNORED, PATCHED,
# REMEDIATION_COMPLETE, DUPLICATE) are closed.
OPEN_BLACKDUCK = {"NEW", "NEEDS_REVIEW", "REMEDIATION_REQUIRED"}
OPEN_COVERITY = {"new", "triaged"}


@dataclass
class Finding:
    key: str
    source: str  # "Black Duck" or "Coverity"
    ident: str
    title: str
    detail: str
    severity: str
    status: str
    is_open: bool
    comment: str = ""
    bdsa_id: str = ""
    target_id: str = ""
    since: object = None  # The earliest release this finding was open in, filled in by compare()

    @property
    def rank(self):
        return SEVERITY_RANK.get(self.severity, len(SEVERITIES))

    @property
    def identity(self):
        # A Coverity checker name may change without the CID changing.
        return self.key, self.title if self.source == "Black Duck" else None


@dataclass
class Counts:
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unknown: int = 0  # e.g. Coverity's "Audit" impact or a Black Duck finding without a severity

    @classmethod
    def of(cls, findings):
        counts = cls()
        for finding in findings:
            if finding.is_open:
                name = finding.severity.lower() if finding.severity in SEVERITY_RANK else "unknown"
                setattr(counts, name, getattr(counts, name) + 1)
        return counts

    def as_list(self):
        return [self.critical, self.high, self.medium, self.low, self.unknown]

    @property
    def total(self):
        return sum(self.as_list())

    def __add__(self, other):
        return Counts(*(a + b for a, b in zip(self.as_list(), other.as_list())))


@dataclass
class Comparison:
    release: Commit
    baseline: Commit = None
    new: list = field(default_factory=list)
    carried: list = field(default_factory=list)
    fixed: list = field(default_factory=list)
    open: list = field(default_factory=list)  # Used when there is nothing to compare with
    closed: list = field(default_factory=list)  # Triaged as mitigated, ignored and so on


def normalise_severity(value):
    value = (value or "").title()
    return value if value in SEVERITY_RANK else "Unknown"


def findings_for(commit):
    findings = []
    for vuln in commit.blackduck_vulnerabilities:
        status = (vuln.remediation_status or "NEW").upper()
        fix = f"fix in {vuln.recommended_version}" if vuln.recommended_version else "no fixed version listed"
        findings.append(Finding(
            key=f"bd:{vuln.bdsa_id}",
            source="Black Duck",
            ident=vuln.bdsa_id,
            title=vuln.component_name,
            detail=fix,
            severity=normalise_severity(vuln.severity),
            status=status,
            is_open=status in OPEN_BLACKDUCK,
            comment=vuln.security_comment or "",
            bdsa_id=vuln.bdsa_id,
            target_id=vuln.target_id or "",
        ))
    for vuln in commit.coverity_vulnerabilities:
        findings.append(Finding(
            key=f"cov:{vuln.cid}",
            source="Coverity",
            ident=f"CID {vuln.cid}",
            title=vuln.type,
            detail="triage in Coverity",
            severity=normalise_severity(vuln.severity),
            status=vuln.status,
            is_open=(vuln.status or "").lower() in OPEN_COVERITY,
        ))
    return sorted(findings, key=lambda f: (f.rank, f.source, f.ident, f.title))


def counts_for(commit):
    return Counts.of(findings_for(commit))


def baseline_for(commits, release):
    """What a release is compared with.

    A release newer than production is compared with production: that's what it would replace.
    Production and older releases are compared with the release before them.
    commits must be newest first.
    """
    production = next((c for c in commits if c.status == "In Production"), None)
    if production is not None and commits.index(release) < commits.index(production):
        return production
    older = commits[commits.index(release) + 1:]
    return older[0] if older else None


def compare(commits, release):
    """New, carried over and no longer open findings, with commits ordered newest first."""
    baseline = baseline_for(commits, release)
    current = findings_for(release)
    result = Comparison(release=release, baseline=baseline)
    result.closed = [f for f in current if not f.is_open]
    still_open = [f for f in current if f.is_open]

    first_seen = {}
    for commit in reversed(commits[commits.index(release):]):  # Oldest through this release
        for finding in findings_for(commit):
            if finding.is_open:
                first_seen.setdefault(finding.identity, commit)
    for finding in still_open:
        finding.since = first_seen.get(finding.identity)

    if baseline is None:
        result.open = still_open
        return result

    before = {f.identity: f for f in findings_for(baseline) if f.is_open}
    result.new = [f for f in still_open if f.identity not in before]
    result.carried = [f for f in still_open if f.identity in before]
    now = {f.identity for f in still_open}
    result.fixed = [f for key, f in before.items() if key not in now]
    return result


@dataclass
class Lane:
    application: object
    commits: list
    archived: Commit = None
    production: Commit = None
    development: Commit = None
    counts: dict = field(default_factory=dict)  # commit id -> Counts
    comparison: Comparison = None  # The newest development release against production

    @property
    def production_counts(self):
        return self.counts.get(self.production.id, Counts()) if self.production else Counts()

    def headline(self):
        """One line on what needs attention, and whether it's bad news."""
        if self.production is not None and self.comparison and self.comparison.baseline is self.production:
            new_serious = [f for f in self.comparison.new if f.severity in ("Critical", "High")]
            if new_serious:
                return f"{len(new_serious)} new critical or high finding{'s' if len(new_serious) != 1 else ''} waiting to ship", "bad"
        if self.production is None:
            return "Not in production yet", "neutral"
        prod = self.production_counts
        if prod.critical:
            return f"{prod.critical} critical open in production", "bad"
        if self.development is None:
            return "No release in development", "neutral"
        if self.comparison.new:
            n = len(self.comparison.new)
            return f"{n} new medium or low finding{'s' if n != 1 else ''} waiting to ship", "neutral"
        if self.comparison.fixed:
            return f"{len(self.comparison.fixed)} no longer open in the next release", "neutral"
        return "Nothing new waiting to ship", "neutral"


def lane_for(db, application):
    commits = crud.get_commits_for_application(db, application.uuid)
    lane = Lane(application=application, commits=commits)
    lane.counts = {c.id: counts_for(c) for c in commits}
    lane.production = next((c for c in commits if c.status == "In Production"), None)
    # Only releases newer than production are "next", and only older ones were replaced by it.
    # After a rollback, production can be older than archived or in-development releases.
    cut = commits.index(lane.production) if lane.production else None
    newer = commits[:cut] if cut is not None else commits
    older = commits[cut + 1:] if cut is not None else commits
    lane.development = next((c for c in newer if c.status == "In Development"), None)
    lane.archived = next((c for c in older if c.status == "Archived"), None)
    if lane.development is not None:
        lane.comparison = compare(commits, lane.development)
    return lane


def sort_key(lane):
    prod = lane.production_counts
    waiting = len(lane.comparison.new) if lane.comparison and lane.comparison.baseline else 0
    return (-prod.critical, -prod.high, -waiting, lane.application.name)
