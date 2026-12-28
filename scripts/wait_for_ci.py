"""Wait for every GitHub Actions job on a commit to finish, and report whether they all passed.

Run it after a push. It finds the workflow runs for the commit, follows every job in them, and
exits when all of them have finished, or when its time limit runs out.

Which commit: HEAD, unless --sha names another (anything ``git rev-parse`` understands).
Which repository: the origin remote, unless --repo names another, as OWNER/NAME on github.com
or as HOST/OWNER/NAME. It can be on github.com or on <org>.ghe.com. An SSH remote may use a host
alias from ~/.ssh/config; ``ssh -G`` tells which host the alias stands for.

How it reads GitHub:
    1. Through the gh CLI, when gh is installed and logged in. Checks every 10 seconds.
    2. Otherwise through the GitHub API, signed out. That sees public repositories only, and
       allows 60 requests an hour, so it checks every 60 seconds.
    A private repository needs gh, logged in with an account that can read it. ghe.com has no
    public repositories, so every repository there needs gh.

When it is done: every job has finished, and a second look one interval later finds nothing
new, so a run that starts late is still caught. Only jobs count; a run's own status can lag
behind its jobs. A run that finished without starting a job (a broken workflow file) counts
by its own result.

Exit codes:
    0  every job passed (skipped jobs count as passed)
    1  at least one job failed, was cancelled, or timed out
    2  could not check: no access, commit not on GitHub, rate limit, bad arguments
    3  the time limit ran out with jobs still running
    4  no workflow runs started for the commit

Output: progress goes to stderr, one line each time a job changes state. The verdict goes to
stdout: one line per job, then a line starting with RESULT.

Usage:
    uv run scripts/wait_for_ci.py [--sha SHA] [--repo [HOST/]OWNER/NAME] [--timeout SECONDS]
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

# Version of this helper script itself. Bump on every change so copies in other repos can be
# compared: patch = bugfix, minor = new flag/behavior, major = breaking CLI change.
__version__ = "1.1.0"

EXIT_PASSED = 0
EXIT_FAILED = 1
EXIT_ERROR = 2
EXIT_TIMED_OUT = 3
EXIT_NO_RUNS = 4
EXIT_INTERRUPTED = 130

GH_INTERVAL = 10
PUBLIC_INTERVAL = 60
DEFAULT_TIMEOUT = 540  # fits under a 10-minute command limit
APPEAR_SECONDS = 90  # how long to wait for the first run to show up
MAX_FAILED_POLLS = 3  # checks in a row that may fail to reach GitHub before giving up

GITHUB_COM = "github.com"
API_HOST = "api.github.com"
API_VERSION = "2022-11-28"
PAGE_SIZE = 100
REQUEST_TIMEOUT = 30
GH_AUTH_REQUIRED = 4  # gh's exit code when it is not logged in
USER_AGENT = "wait-for-ci"

# A job or a run passes with one of these conclusions; any other means it did not.
PASSING = frozenset({"success", "skipped", "neutral"})
# A step with one of these conclusions is the one to look at in a job that did not pass.
FAILED_STEP = frozenset({"failure", "cancelled", "timed_out"})

_HTTP_STATUS = re.compile(r"\(HTTP (\d{3})\)")
# The hosts the script reads: github.com, and one name below ghe.com.
_GITHUB_HOST = re.compile(r"github\.com|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.ghe\.com")
_REPO = re.compile(r"(?:(?P<host>[^/]+)/)?(?P<repo>[A-Za-z0-9_-]+/[A-Za-z0-9._-]+)")
_HTTPS_REMOTE = re.compile(
    r"https://(?:[^@/]+@)?(?P<host>[A-Za-z0-9.-]+)/"
    r"(?P<repo>[A-Za-z0-9_-]+/[A-Za-z0-9._-]+?)(?:\.git)?/?"
)
# An SSH remote on any host, as a URL or scp-like (HOST:OWNER/NAME). The host may be an alias
# from ~/.ssh/config. It cannot start with "-", so ssh never reads it as an option.
_SSH_REMOTE = re.compile(
    r"(?:ssh://(?:[^@/]+@)?(?P<url_host>[A-Za-z0-9][A-Za-z0-9._-]*)(?::\d+)?/"
    r"|(?:[^@/:]+@)?(?P<scp_host>[A-Za-z0-9][A-Za-z0-9._-]*):)"
    r"(?P<repo>[A-Za-z0-9_-]+/[A-Za-z0-9._-]+?)(?:\.git)?/?"
)
_SHA = re.compile(r"[0-9a-f]{40}")


class CannotCheck(Exception):
    """The script cannot check the commit: wrong arguments, no access, or nothing to check."""


class ApiError(CannotCheck):
    """A request to GitHub failed.

    Attributes:
        status: The HTTP status, or ``None`` when GitHub gave no answer.
    """

    def __init__(self, message: str, status: int | None = None) -> None:
        """Keep the message and the HTTP status.

        Args:
            message: What failed.
            status: The HTTP status, or ``None`` when GitHub gave no answer.
        """
        super().__init__(message)
        self.status = status

    @property
    def transient(self) -> bool:
        """Whether asking again later may work: no answer, or a server error."""
        return self.status is None or self.status >= 500


class RateLimited(ApiError):
    """GitHub refused a request because the rate limit is used up."""


class Api(Protocol):
    """Reads the GitHub REST API."""

    @property
    def name(self) -> str:
        """How the script reads GitHub, for the progress line."""
        ...

    @property
    def interval(self) -> int:
        """Seconds between checks."""
        ...

    def get(self, path: str) -> Any:
        """Return the decoded JSON body of a GET request.

        Args:
            path: The API path without a leading slash, with any query string.

        Raises:
            ApiError: The request failed.
        """
        ...


class GhApi:
    """Reads GitHub through the gh CLI, as the account gh is logged in with."""

    name = "gh"
    interval = GH_INTERVAL

    def __init__(self, gh: str, host: str) -> None:
        """Remember where gh is and which host to ask.

        Args:
            gh: Full path of the gh executable.
            host: ``github.com`` or ``<org>.ghe.com``.
        """
        self._gh = gh
        self._host = host

    def get(self, path: str) -> Any:
        """Return the decoded JSON body of ``gh api <path>``.

        Args:
            path: The API path without a leading slash, with any query string.

        Returns:
            The decoded body.

        Raises:
            ApiError: gh failed; status 401 when gh is not logged in.
        """
        version = f"X-GitHub-Api-Version: {API_VERSION}"
        command = [self._gh, "api", "--hostname", self._host, "-H", version, path]
        try:
            result = subprocess.run(  # noqa: S603 (gh path from shutil.which, fixed arguments)
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=REQUEST_TIMEOUT * 2,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise ApiError(f"gh api {path} did not answer in time") from error
        if result.returncode == 0:
            return json.loads(result.stdout)
        message = _first_line(result.stderr) or f"gh exited with {result.returncode}"
        if result.returncode == GH_AUTH_REQUIRED:
            raise ApiError(f"gh is not logged in: {message}", status=401)
        found = _HTTP_STATUS.search(result.stderr)
        status = int(found.group(1)) if found else None
        if status in (403, 429) and "rate limit" in result.stderr.casefold():
            raise RateLimited(f"GitHub's rate limit is used up: {message}", status=status)
        raise ApiError(f"gh api {path}: {message}", status=status)


class PublicApi:
    """Reads github.com's API signed out: public repositories only, 60 requests an hour."""

    name = "the GitHub API (signed out)"
    interval = PUBLIC_INTERVAL

    def get(self, path: str) -> Any:
        """Return the decoded JSON body of a signed-out GET request.

        Args:
            path: The API path without a leading slash, with any query string.

        Returns:
            The decoded body.

        Raises:
            RateLimited: The signed-out rate limit is used up.
            ApiError: The request failed.
        """
        connection = http.client.HTTPSConnection(API_HOST, timeout=REQUEST_TIMEOUT)
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": USER_AGENT,
        }
        try:
            connection.request("GET", f"/{path}", headers=headers)
            response = connection.getresponse()
            body = response.read()
        except (OSError, http.client.HTTPException) as error:
            raise ApiError(f"GET {path}: {error}") from error
        finally:
            connection.close()
        if response.status == 200:
            return json.loads(body)
        if response.status in (403, 429) and (
            response.getheader("X-RateLimit-Remaining") == "0" or response.getheader("Retry-After")
        ):
            raise RateLimited(_rate_limit_message(response), status=response.status)
        raise ApiError(f"GET {path}: {response.status} {response.reason}", status=response.status)


def _rate_limit_message(response: http.client.HTTPResponse) -> str:
    """Say when the signed-out rate limit resets, and how to avoid it.

    Args:
        response: GitHub's refusal.

    Returns:
        The message.
    """
    reset = response.getheader("X-RateLimit-Reset")
    when = (
        datetime.fromtimestamp(int(reset), UTC).strftime(" until %H:%M UTC")
        if reset and reset.isdigit()
        else ""
    )
    return (
        f"GitHub's limit for signed-out requests is used up{when}. "
        "Install gh and log in (gh auth login) for a higher limit."
    )


def _first_line(text: str) -> str:
    """Return the first line of ``text`` that is not blank, stripped.

    Args:
        text: Any text.

    Returns:
        The line, or an empty string.
    """
    return next((line.strip() for line in text.splitlines() if line.strip()), "")


@dataclass(frozen=True)
class Job:
    """One job of a workflow run, as GitHub last reported it.

    A run that has no jobs yet, or finished without starting one, stands in as a job of its own
    with ``job_id`` set to ``None``.
    """

    workflow: str
    name: str
    status: str
    conclusion: str | None
    url: str
    job_id: int | None
    failed_step: str | None = None

    @property
    def label(self) -> str:
        """The workflow and job names, as GitHub shows them."""
        return f"{self.workflow} / {self.name}"

    @property
    def finished(self) -> bool:
        """Whether the job has finished, whatever its result."""
        return self.status == "completed"

    @property
    def passed(self) -> bool:
        """Whether the job finished with a passing result."""
        return self.finished and self.conclusion in PASSING

    @property
    def failed(self) -> bool:
        """Whether the job finished without a passing result."""
        return self.finished and not self.passed

    @property
    def state(self) -> str:
        """The result once finished, the status until then."""
        return (self.conclusion or "no result") if self.finished else self.status


class Watcher:
    """Reads the jobs of every workflow run on one commit.

    A run is read again on every check until GitHub reports it finished with all of its jobs
    finished; from then on its jobs are remembered, which saves requests. A re-run is a new
    attempt, read afresh. Workflow names are read once each.
    """

    def __init__(self, api: Api, repo: str, sha: str) -> None:
        """Set the commit to watch.

        Args:
            api: How to read GitHub.
            repo: OWNER/NAME.
            sha: The full commit SHA.
        """
        self._api = api
        self._repo = repo
        self._sha = sha
        self._settled: dict[tuple[int, int], tuple[Job, ...]] = {}
        self._workflows: dict[int, str] = {}

    def jobs(self) -> tuple[Job, ...]:
        """Return every job on the commit, sorted by label.

        Returns:
            The jobs; empty when no run has started.

        Raises:
            ApiError: A request failed.
        """
        runs = _get_all(
            self._api, f"repos/{self._repo}/actions/runs?head_sha={self._sha}", "workflow_runs"
        )
        jobs: list[Job] = []
        for run in runs:
            key = (int(run["id"]), int(run.get("run_attempt") or 1))
            run_jobs = self._settled.get(key)
            if run_jobs is None:
                run_jobs = self._run_jobs(run)
                if run.get("status") == "completed" and all(job.finished for job in run_jobs):
                    self._settled[key] = run_jobs
            jobs.extend(run_jobs)
        return tuple(sorted(jobs, key=lambda job: (job.label, job.job_id or 0)))

    def _run_jobs(self, run: Mapping[str, Any]) -> tuple[Job, ...]:
        """Return the latest attempt's jobs of one run.

        Args:
            run: The run, as the runs list gave it.

        Returns:
            The jobs, or the run standing in as one when it has none.
        """
        workflow = self._workflow(run)
        items = _get_all(
            self._api, f"repos/{self._repo}/actions/runs/{run['id']}/jobs?filter=latest", "jobs"
        )
        if items:
            return tuple(_job(workflow, item) for item in items)
        status = str(run.get("status") or "queued")
        name = "(no jobs)" if status == "completed" else "(waiting for jobs)"
        return (
            Job(
                workflow=workflow,
                name=name,
                status=status,
                conclusion=run.get("conclusion"),
                url=str(run.get("html_url") or ""),
                job_id=None,
            ),
        )

    def _workflow(self, run: Mapping[str, Any]) -> str:
        """Return the name of the run's workflow, as its file names it.

        A run's own name is its run-name, which can carry the branch and the actor.

        Args:
            run: The run, as the runs list gave it.

        Returns:
            The workflow's name; the run's name when the run names no workflow.
        """
        workflow_id = run.get("workflow_id")
        if workflow_id is None:
            return str(run.get("name") or "workflow")
        key = int(workflow_id)
        if key not in self._workflows:
            body = self._api.get(f"repos/{self._repo}/actions/workflows/{key}")
            self._workflows[key] = str(body.get("name") or run.get("name") or "workflow")
        return self._workflows[key]


def _get_all(api: Api, path: str, key: str) -> list[dict[str, Any]]:
    """Return every item of a paged list.

    Args:
        api: How to read GitHub.
        path: The list's path, with a query string already started.
        key: The body's key that holds the items.

    Returns:
        The items of every page.

    Raises:
        ApiError: A request failed.
    """
    items: list[dict[str, Any]] = []
    page = 1
    while True:
        body = api.get(f"{path}&per_page={PAGE_SIZE}&page={page}")
        batch = list(body.get(key) or [])
        items.extend(batch)
        if len(batch) < PAGE_SIZE:
            return items
        page += 1


def _job(workflow: str, item: Mapping[str, Any]) -> Job:
    """Build a job from GitHub's description of it.

    Args:
        workflow: The workflow's name.
        item: The job, as the jobs list gave it.

    Returns:
        The job.
    """
    failed_step = next(
        (
            str(step.get("name"))
            for step in item.get("steps") or []
            if step.get("conclusion") in FAILED_STEP
        ),
        None,
    )
    return Job(
        workflow=workflow,
        name=str(item.get("name")),
        status=str(item.get("status")),
        conclusion=item.get("conclusion"),
        url=str(item.get("html_url") or ""),
        job_id=int(item["id"]),
        failed_step=failed_step,
    )


def _git(*args: str) -> str:
    """Run git in the current directory and return what it printed.

    Args:
        *args: git's arguments.

    Returns:
        The output, stripped.

    Raises:
        CannotCheck: git is missing or failed.
    """
    git = shutil.which("git")
    if git is None:
        raise CannotCheck("git is not installed")
    result = subprocess.run(  # noqa: S603 (git path from shutil.which, fixed arguments)
        [git, *args], capture_output=True, text=True, encoding="utf-8", check=False
    )
    if result.returncode != 0:
        raise CannotCheck(f"git {args[0]} failed: {_first_line(result.stderr) or 'no output'}")
    return result.stdout.strip()


def _ssh_hostname(host: str) -> str | None:
    """Return the host name ssh connects to for ``host``, after ~/.ssh/config applies.

    ``ssh -G`` prints the settings ssh would use for the host, without connecting.

    Args:
        host: A host name or a ``Host`` alias.

    Returns:
        The ``hostname`` setting, lowercased, or ``None`` if ssh is missing or fails.
    """
    ssh = shutil.which("ssh")
    if ssh is None:
        return None
    try:
        result = subprocess.run(  # noqa: S603 (ssh path from shutil.which, host checked by regex)
            [ssh, "-G", host],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=10,
        )
    # Two clauses, not one tuple: for a project pinned to a new Python, ruff drops the
    # parentheses around the tuple, which older Pythons cannot parse.
    except OSError:
        return None
    except subprocess.TimeoutExpired:
        return None
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        key, _, value = line.partition(" ")
        if key == "hostname":
            return value.strip().lower()
    return None


def github_host(name: str) -> str | None:
    """Return ``name`` in lower case if it is a host this script can read.

    Args:
        name: A host name.

    Returns:
        ``github.com`` or ``<org>.ghe.com``, or ``None`` for any other host.
    """
    name = name.lower()
    return name if _GITHUB_HOST.fullmatch(name) else None


def full_name(host: str, repo: str) -> str:
    """Name a repository for a message: with its host, unless that is github.com.

    Args:
        host: ``github.com`` or ``<org>.ghe.com``.
        repo: OWNER/NAME.

    Returns:
        OWNER/NAME or HOST/OWNER/NAME.
    """
    return repo if host == GITHUB_COM else f"{host}/{repo}"


def resolve_repo(repo: str | None) -> tuple[str, str]:
    """Return the repository to check.

    The origin URL is never printed: it can hold a token. An SSH remote whose host is not a
    GitHub host counts when ssh resolves the host, an alias, to one.

    Args:
        repo: OWNER/NAME or HOST/OWNER/NAME from the command line, or ``None`` for the origin
            remote.

    Returns:
        The host, ``github.com`` or ``<org>.ghe.com``, and OWNER/NAME.

    Raises:
        CannotCheck: The name is malformed, or the repository is on another host.
    """
    if repo is not None:
        named = _REPO.fullmatch(repo)
        host = github_host(named.group("host") or GITHUB_COM) if named else None
        if named is None or host is None:
            raise CannotCheck(
                "--repo must look like OWNER/NAME, or HOST/OWNER/NAME with the host github.com "
                f"or <org>.ghe.com, not {repo!r}"
            )
        return host, named.group("repo")
    url = _git("remote", "get-url", "origin")
    https = _HTTPS_REMOTE.fullmatch(url)
    if https is not None:
        host = github_host(https.group("host"))
        if host is not None:
            return host, https.group("repo")
    ssh = _SSH_REMOTE.fullmatch(url)
    if ssh is not None:
        written = ssh.group("url_host") or ssh.group("scp_host")
        host = github_host(written) or github_host(_ssh_hostname(written) or "")
        if host is not None:
            return host, ssh.group("repo")
    raise CannotCheck("the origin remote is not a github.com or ghe.com repository; pass --repo")


def resolve_sha(ref: str) -> str:
    """Return the full SHA of the commit to check.

    Args:
        ref: A full SHA, or anything ``git rev-parse`` understands.

    Returns:
        The full SHA.

    Raises:
        CannotCheck: The ref names no commit here.
    """
    if _SHA.fullmatch(ref.casefold()):
        return ref.casefold()
    try:
        return _git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    except CannotCheck as error:
        raise CannotCheck(f"{ref!r} is not a commit in this repository") from error


def choose_api(host: str, repo: str) -> Api:
    """Pick how to read GitHub: gh when it is installed and logged in, else signed out.

    A repository on ghe.com is only ever read through gh, because nothing there is public.

    Args:
        host: ``github.com`` or ``<org>.ghe.com``.
        repo: OWNER/NAME.

    Returns:
        An API that can read the repository.

    Raises:
        CannotCheck: Neither way can read the repository.
    """
    shown = full_name(host, repo)
    public_host = host == GITHUB_COM
    login = "gh auth login" if public_host else f"gh auth login --hostname {host}"
    gh = shutil.which("gh")
    if gh is not None:
        api = GhApi(gh, host)
        try:
            api.get(f"repos/{repo}")
        except ApiError as error:
            if error.status == 404:
                raise CannotCheck(
                    f"gh cannot see {shown}. Log in with an account that can read it: {login}"
                ) from error
            if error.status != 401:
                raise
        else:
            return api
    problem = "gh is not installed" if gh is None else "gh is not logged in"
    if not public_host:
        fix = "Install gh, then run" if gh is None else "Run"
        raise CannotCheck(f"{problem}, and {shown} can be read only through gh. {fix}: {login}")
    print(f"{problem}; reading GitHub signed out.", file=sys.stderr)
    public = PublicApi()
    try:
        public.get(f"repos/{repo}")
    except ApiError as error:
        if error.status == 404:
            raise CannotCheck(
                f"{shown} is private or does not exist. "
                f"Install gh and log in with an account that can read it: {login}"
            ) from error
        raise
    return public


def check_commit(api: Api, host: str, repo: str, sha: str) -> None:
    """Make sure GitHub has the commit; no run will ever start for one it does not have.

    Args:
        api: How to read GitHub.
        host: The repository's host, for the message.
        repo: OWNER/NAME.
        sha: The full commit SHA.

    Raises:
        CannotCheck: GitHub does not have the commit.
    """
    try:
        api.get(f"repos/{repo}/commits/{sha}")
    except ApiError as error:
        if error.status in (404, 422):
            raise CannotCheck(
                f"GitHub does not have commit {sha[:7]} in {full_name(host, repo)}. Push it."
            ) from error
        raise


def watch(
    api: Api,
    sha: str,
    watcher: Watcher,
    timeout: int,
    *,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Check the jobs until they are all finished or time runs out, then print the verdict.

    Args:
        api: How to read GitHub; sets the time between checks.
        sha: The full commit SHA, for the messages.
        watcher: Reads the jobs.
        timeout: Seconds before giving up on jobs still running.
        clock: Seconds from a fixed point, for measuring time.
        sleep: Waits the given seconds.

    Returns:
        The exit code.

    Raises:
        ApiError: GitHub refused a request, or could not be reached several times in a row.
    """
    start = clock()
    previous: tuple[Job, ...] | None = None
    shown: dict[tuple[str, int | None], str] = {}
    failed_polls = 0
    while True:
        try:
            current = watcher.jobs()
        except ApiError as error:
            failed_polls += 1
            if not error.transient or failed_polls >= MAX_FAILED_POLLS:
                raise
            print(f"Could not reach GitHub ({error}); trying again.", file=sys.stderr)
        else:
            failed_polls = 0
            _show_changes(current, shown)
            elapsed = clock() - start
            if not current and elapsed >= min(APPEAR_SECONDS, timeout):
                return _no_runs(sha, elapsed)
            if current and all(job.finished for job in current) and current == previous:
                return report(current, timeout)
            previous = current
        left = start + timeout - clock()
        if left <= 0:
            return report(previous, timeout) if previous else _no_runs(sha, timeout)
        sleep(min(api.interval, left))


def _no_runs(sha: str, seconds: float) -> int:
    """Print the RESULT line for a commit no run started for, and return the exit code.

    Args:
        sha: The full commit SHA.
        seconds: How long the script waited.

    Returns:
        ``EXIT_NO_RUNS``.
    """
    print(f"RESULT: NO RUNS - no workflow run started for {sha[:7]} in {seconds:.0f} s.")
    return EXIT_NO_RUNS


def _show_changes(jobs: Sequence[Job], shown: dict[tuple[str, int | None], str]) -> None:
    """Print a progress line for each job whose state changed since the last check.

    Args:
        jobs: The jobs now.
        shown: The state last printed for each job; updated.
    """
    for job in jobs:
        key = (job.label, job.job_id)
        if shown.get(key) != job.state:
            shown[key] = job.state
            print(f"  {job.state:<12} {job.label}", file=sys.stderr)


def report(jobs: Sequence[Job], timeout: int) -> int:
    """Print one line per job and the RESULT line, and return the exit code.

    Args:
        jobs: Every job on the commit.
        timeout: The time limit, for the message when jobs are still running.

    Returns:
        ``EXIT_FAILED`` when any job failed, else ``EXIT_TIMED_OUT`` when any is still running,
        else ``EXIT_PASSED``.
    """
    for job in jobs:
        if job.failed:
            step = f', at step "{job.failed_step}"' if job.failed_step else ""
            print(f"FAIL  {job.label} ({job.state}{step})")
            print(f"      {job.url}")
            if job.job_id is not None:
                print(f"      logs: gh run view --job {job.job_id} --log-failed")
        elif not job.finished:
            print(f"WAIT  {job.label} ({job.state})")
        elif job.conclusion == "skipped":
            print(f"SKIP  {job.label}")
        else:
            print(f"PASS  {job.label}")
    failed = sum(job.failed for job in jobs)
    running = sum(not job.finished for job in jobs)
    skipped = sum(job.finished and job.conclusion == "skipped" for job in jobs)
    if failed:
        still = f" {running} still running after {timeout} s." if running else ""
        print(f"RESULT: FAILED - {failed} of {len(jobs)} jobs failed.{still}")
        return EXIT_FAILED
    if running:
        print(f"RESULT: TIMED OUT - {running} of {len(jobs)} jobs still running after {timeout} s.")
        return EXIT_TIMED_OUT
    skips = f", {skipped} skipped" if skipped else ""
    print(f"RESULT: PASSED - {len(jobs) - skipped} jobs passed{skips}.")
    return EXIT_PASSED


def _positive(text: str) -> int:
    """Read a whole number of seconds, at least 1.

    Args:
        text: The command-line value.

    Returns:
        The number.

    Raises:
        argparse.ArgumentTypeError: It is not a whole number of at least 1.
    """
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"must be a whole number of seconds, at least 1: {text!r}")
    return int(text)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Read the command line.

    Args:
        argv: Arguments without the program name. Defaults to ``sys.argv[1:]``.

    Returns:
        The parsed arguments.
    """
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--sha", default="HEAD", help="commit to check (default: HEAD)")
    parser.add_argument("--repo", help="[HOST/]OWNER/NAME (default: the origin remote)")
    parser.add_argument(
        "--timeout",
        type=_positive,
        default=DEFAULT_TIMEOUT,
        help=f"seconds to wait for jobs to finish (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser.parse_args(argv)


def main(
    argv: Sequence[str] | None = None,
    *,
    api: Api | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Wait for the commit's jobs and print the verdict.

    Args:
        argv: Arguments without the program name. Defaults to ``sys.argv[1:]``.
        api: How to read GitHub. Defaults to gh when it is logged in, else signed out.
        clock: Seconds from a fixed point, for measuring time.
        sleep: Waits the given seconds.

    Returns:
        The exit code; see the module docstring.
    """
    args = parse_args(argv)
    try:
        host, repo = resolve_repo(args.repo)
        sha = resolve_sha(args.sha)
        if api is None:
            api = choose_api(host, repo)
        check_commit(api, host, repo, sha)
        print(
            f"Waiting for GitHub Actions on {sha[:7]} in {full_name(host, repo)}, "
            f"through {api.name}, "
            f"checking every {api.interval} s for up to {args.timeout} s.",
            file=sys.stderr,
        )
        return watch(api, sha, Watcher(api, repo, sha), args.timeout, clock=clock, sleep=sleep)
    except CannotCheck as error:
        print(f"RESULT: COULD NOT CHECK - {error}")
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("RESULT: STOPPED - interrupted.")
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    sys.exit(main())
