# SPDX-License-Identifier: MPL-2.0
"""Runner inventory and the five-minute queue rule. R4 / F2.

A Dependabot run never leaves the home runners, whether through the EC2
launch, the label fallback, or a cancel.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from overflow_watcher.labels import labels_admitted
from overflow_watcher.types import QUEUE_SECONDS, Decision, Job, QueuedJob, RepoSpec

_DEPENDABOT_LOGIN = "dependabot[bot]"


@dataclass(frozen=True)
class HttpPage:
    status: int
    headers: dict[str, str]
    body: object
    url: str


class Transport(Protocol):
    def get(self, url: str) -> HttpPage: ...


def reservations_released_by_ec2(index_count: int | None, described_empty: bool) -> bool:
    """R1: EC2 reads and index counts never release a reservation."""
    _ = (index_count, described_empty)
    return False


def _header(headers: dict[str, str], name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def rate_limit_error(headers: dict[str, str], has_next: bool) -> str | None:
    """Missing or exhausted rate-limit headers fail closed.

    A final page that reports zero remaining has exhausted the budget for any
    further read, so the inventory is not treated as complete.
    """
    raw = _header(headers, "X-RateLimit-Remaining")
    if raw is None:
        return "missing-rate-limit"
    try:
        remaining = int(raw)
    except ValueError:
        return "malformed-rate-limit"
    if remaining <= 0:
        return "exhausted-rate-limit"
    _ = has_next
    return None


def next_link(headers: dict[str, str]) -> str | None:
    link = _header(headers, "Link")
    if not link:
        return None
    for part in link.split(","):
        if 'rel="next"' in part:
            url = part.split(";", 1)[0].strip()
            if url.startswith("<") and url.endswith(">"):
                return url[1:-1]
    return None


def parse_epoch(text: str | None) -> int | None:
    if not text:
        return None
    try:
        when = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(when.timestamp())


def _runner_label_names(runner: dict) -> set[str]:
    names: set[str] = set()
    for label in runner.get("labels") or []:
        if isinstance(label, str):
            names.add(label)
        elif isinstance(label, dict) and isinstance(label.get("name"), str):
            names.add(label["name"])
    return names


def matching_capacity(
    runners: list[dict], job_labels: tuple[str, ...], required_slots: tuple[str, ...]
) -> str:
    """Require a busy, online label match for every configured local slot."""
    expected = set(required_slots)
    labels = set(job_labels)
    busy_slots: set[str] = set()
    available = False
    for runner in runners:
        if runner.get("status") != "online":
            continue
        if not labels.issubset(_runner_label_names(runner)):
            continue
        busy = runner.get("busy")
        if type(busy) is not bool:
            return "malformed"
        if not busy:
            available = True
            continue
        name = runner.get("name")
        if isinstance(name, str):
            # Ephemeral local registrations append a Unix timestamp to the slot name.
            slot, _, generation = name.rpartition("-")
            if name in expected:
                busy_slots.add(name)
            elif len(generation) == 10 and generation.isdecimal() and slot in expected:
                busy_slots.add(slot)
    if expected and not available and busy_slots == expected:
        return "saturated"
    return "wait"


def fetch_collection(
    transport: Transport, url: str, key: str, *, page_cap: int = 50
) -> tuple[list[dict] | None, str | None]:
    """Return (items, error). items is None when the read is not fully known."""
    items: list[dict] = []
    seen = 0
    while url:
        seen += 1
        if seen > page_cap:
            return None, "pagination-limit"
        page = transport.get(url)
        if page.status in (401, 403):
            return None, "unauthorized"
        if page.status != 200:
            return None, f"http-{page.status}"
        nxt = next_link(page.headers)
        limit_error = rate_limit_error(page.headers, nxt is not None)
        if limit_error:
            return None, limit_error
        if not isinstance(page.body, dict):
            return None, "malformed"
        chunk = page.body.get(key)
        if not isinstance(chunk, list):
            return None, "malformed"
        for entry in chunk:
            if not isinstance(entry, dict):
                return None, "malformed"
            items.append(entry)
        if not nxt:
            break
        url = nxt
    return items, None


def judge_jobs(
    *,
    runners: list[dict] | None,
    runner_error: str | None,
    jobs: list[dict],
    now: int,
    repo: RepoSpec,
    workflow_name: str,
    workflow_run_id: str,
    dependabot: bool = False,
) -> Decision:
    if runners is None or runner_error:
        return Decision(True, runner_error or "unknown-runners", ())
    eligible: list[Job] = []
    seen: list[str] = []
    for job in jobs:
        raw_id = job.get("id")
        if type(raw_id) is int and raw_id > 0:
            seen.append(str(raw_id))
    if dependabot:
        return Decision(
            False,
            "empty-runner-inventory" if not runners else "assessed",
            (),
            tuple(seen),
        )
    for job in jobs:
        if job.get("status") != "queued":
            continue
        raw_labels = job.get("labels")
        if not isinstance(raw_labels, list) or not all(isinstance(item, str) for item in raw_labels):
            continue
        labels = tuple(raw_labels)
        if not labels_admitted(labels):
            continue
        queued = parse_epoch(job.get("created_at") if isinstance(job.get("created_at"), str) else None)
        if queued is None or now - queued < QUEUE_SECONDS:
            continue
        raw_id = job.get("id")
        if type(raw_id) is not int or raw_id <= 0:
            continue
        capacity = matching_capacity(runners, labels, repo.required_local_runners)
        if capacity == "malformed":
            return Decision(True, "malformed", (), tuple(seen))
        if capacity != "saturated":
            continue
        name = job.get("name")
        job_name = name if isinstance(name, str) and name else ""
        eligible.append(
            Job(
                owner=repo.owner,
                repo_name=repo.name,
                installation=repo.installation,
                workflow_name=workflow_name,
                job_name=job_name,
                workflow_run_id=workflow_run_id,
                labels=labels,
                queued_epoch=queued,
                repo_id=repo.repo_id,
                job_id=str(raw_id),
            )
        )
    return Decision(
        False,
        "empty-runner-inventory" if not runners else "assessed",
        tuple(eligible),
        tuple(seen),
    )


def assess_repo(transport: Transport, repo: RepoSpec, now: int) -> Decision:
    base = f"https://api.github.com/repos/{repo.owner}/{repo.name}"
    runners, runner_error = fetch_collection(
        transport, f"{base}/actions/runners?per_page=100", "runners"
    )
    if runners is None or runner_error:
        return Decision(True, runner_error or "unknown-runners", ())
    runs, run_error = fetch_collection(
        transport,
        f"{base}/actions/runs?status=queued&per_page=100",
        "workflow_runs",
    )
    if runs is None or run_error:
        return Decision(True, run_error or "unknown-runs", ())
    collected: list[Job] = []
    seen: list[str] = []
    queued: list[QueuedJob] = []
    for run in runs:
        if run.get("status") not in (None, "queued", "pending", "waiting"):
            continue
        run_id = run.get("id")
        if not isinstance(run_id, int):
            return Decision(True, "malformed", ())
        workflow_name = run.get("name") if isinstance(run.get("name"), str) else ""
        jobs, job_error = fetch_collection(
            transport,
            f"{base}/actions/runs/{run_id}/jobs?per_page=100",
            "jobs",
        )
        if jobs is None or job_error:
            return Decision(True, job_error or "unknown-jobs", ())
        dependabot = _dependabot_run(run)
        queued.extend(_queued_jobs(jobs, str(run_id), dependabot))
        decision = judge_jobs(
            runners=runners,
            runner_error=None,
            jobs=jobs,
            now=now,
            repo=repo,
            workflow_name=workflow_name,
            workflow_run_id=str(run_id),
            dependabot=dependabot,
        )
        seen.extend(decision.seen_job_ids)
        if decision.uncertain:
            return Decision(True, decision.reason, (), tuple(seen))
        collected.extend(decision.jobs)
    reason = "empty-runner-inventory" if not runners else "assessed"
    return Decision(
        False,
        reason,
        tuple(collected),
        tuple(seen),
        online_labels=_online_labels(runners),
        idle_online_labels=_idle_online_labels(runners),
        queued=tuple(queued),
    )


def _online_labels(runners: list[dict]) -> tuple[tuple[str, ...], ...]:
    return tuple(
        tuple(sorted(_runner_label_names(runner)))
        for runner in runners
        if runner.get("status") == "online"
    )


def _idle_online_labels(runners: list[dict]) -> tuple[tuple[str, ...], ...]:
    """Idle means online and busy is exactly False. Anything else is not idle."""
    found: list[tuple[str, ...]] = []
    for runner in runners:
        if runner.get("status") != "online":
            continue
        busy = runner.get("busy")
        if type(busy) is not bool or busy:
            continue
        found.append(tuple(sorted(_runner_label_names(runner))))
    return tuple(found)


def _actor_login(run: dict, key: str) -> str | None:
    actor = run.get(key)
    if isinstance(actor, dict) and isinstance(actor.get("login"), str):
        return actor["login"]
    return None


def _dependabot_run(run: dict) -> bool:
    if _actor_login(run, "actor") == _DEPENDABOT_LOGIN:
        return True
    if _actor_login(run, "triggering_actor") == _DEPENDABOT_LOGIN:
        return True
    branch = run.get("head_branch")
    return isinstance(branch, str) and branch.startswith("dependabot/")


def _queued_jobs(jobs: list[dict], run_id: str, dependabot: bool) -> list[QueuedJob]:
    found: list[QueuedJob] = []
    for job in jobs:
        if job.get("status") != "queued":
            continue
        labels = job.get("labels")
        if not isinstance(labels, list) or not all(isinstance(item, str) for item in labels):
            continue
        created = job.get("created_at")
        queued = parse_epoch(created if isinstance(created, str) else None)
        if queued is None:
            continue
        found.append(QueuedJob(tuple(labels), queued, run_id, dependabot))
    return found
