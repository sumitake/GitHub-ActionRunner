# SPDX-License-Identifier: MPL-2.0
"""Admission requires a complete inventory and busy local runners on both hosts."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from support import NOW, watcher_env

from overflow_watcher.config import load_config

from overflow_watcher.inventory import HttpPage, assess_repo
from overflow_watcher.types import RepoSpec

SLOTS = ("rhonas-gateway", "labmacpro-gateway", "labmacpro-gateway-2")
REPO = RepoSpec("101", "example", "keicrew", "201", required_local_runners=SLOTS)
BASE = "https://api.github.com/repos/example/keicrew"


def _busy_local():
    return [
        {"name": slot, "status": "online", "busy": True, "labels": ["self-hosted", "Linux"]}
        for slot in SLOTS
    ]



def _stamp(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _page(body, status: int = 200, remaining: str | None = "20", link: str | None = None) -> HttpPage:
    headers: dict[str, str] = {}
    if remaining is not None:
        headers["X-RateLimit-Remaining"] = remaining
    if link:
        headers["Link"] = link
    return HttpPage(status, headers, body, BASE)


class ScriptTransport:
    def __init__(self, routes: dict[str, list[HttpPage]]) -> None:
        self.routes = {key: list(value) for key, value in routes.items()}

    def get(self, url: str) -> HttpPage:
        queue = self.routes.get(url)
        if not queue:
            return _page(None, status=500, remaining="20")
        return queue.pop(0)


def _routes(runners, jobs=None, *, runner_pages: list[HttpPage] | None = None) -> dict[str, list[HttpPage]]:
    if jobs is None:
        jobs = ["self-hosted", "Linux"]
    created = _stamp(NOW - 600)
    job_body = {
        "jobs": [
            {
                "id": 4242,
                "status": "queued",
                "name": "test",
                "labels": list(jobs),
                "created_at": created,
            }
        ]
    }
    return {
        f"{BASE}/actions/runners?per_page=100": runner_pages
        or [_page({"runners": runners})],
        f"{BASE}/actions/runs?status=queued&per_page=100": [
            _page({"workflow_runs": [{"id": 7, "status": "queued", "name": "CI"}]})
        ],
        f"{BASE}/actions/runs/7/jobs?per_page=100": [_page(job_body)],
    }


class InventoryTests(unittest.TestCase):
    def test_empty_inventory_waits_for_local_hosts(self) -> None:
        decision = assess_repo(ScriptTransport(_routes([])), REPO, NOW)
        self.assertFalse(decision.uncertain)
        self.assertEqual(decision.jobs, ())
        self.assertEqual(decision.reason, "empty-runner-inventory")

    def test_all_configured_slots_must_match_and_be_busy(self) -> None:
        for idx in range(len(SLOTS)):
            for changes in ({"status": "offline"}, {"busy": False}, {"labels": ["Linux"]},
                            {"name": "overflow-123"}, {"busy": None}):
                with self.subTest(slot=SLOTS[idx], changes=changes):
                    runners = _busy_local()
                    runners[idx].update(changes)
                    self.assertEqual(assess_repo(ScriptTransport(_routes(runners)), REPO, NOW).jobs, ())
        runners = _busy_local()
        self.assertEqual(assess_repo(ScriptTransport(_routes(runners[1:])), REPO, NOW).jobs, ())
        runners[0]["name"] += "-1796086004"
        self.assertEqual(len(assess_repo(ScriptTransport(_routes(runners)), REPO, NOW).jobs), 1)
        runners.append(dict(runners[0], name="overflow-123", busy=False))
        self.assertEqual(assess_repo(ScriptTransport(_routes(runners)), REPO, NOW).jobs, ())

    def test_watched_repo_roster_and_upgrade_from_legacy_config(self) -> None:
        env = watcher_env()
        entry = json.loads(env["WATCHED_REPOS"])[0]
        legacy = load_config(env)
        self.assertTrue(legacy.ok)
        self.assertEqual(assess_repo(ScriptTransport(_routes(_busy_local())), legacy.repos[0], NOW).jobs, ())
        for slots, valid in ((SLOTS, True), ([SLOTS[0]], False), (["overflow-x", SLOTS[1]], False),
                             ("rhonas-gateway", False)):
            with self.subTest(slots=slots):
                env["WATCHED_REPOS"] = json.dumps([dict(entry, requiredLocalRunners=slots)])
                parsed = load_config(env)
                self.assertEqual(parsed.ok, valid)
                if valid:
                    self.assertEqual(parsed.repos[0].required_local_runners, SLOTS)

    def test_r4_partial_malformed_or_unauthorized_does_not_launch(self) -> None:
        partial = _routes(
            [],
            ["self-hosted", "Linux"],
            runner_pages=[
                _page({"runners": []}, link='<https://api.github.com/runners-next>; rel="next"'),
                _page({"runners": []}, status=500),
            ],
        )
        partial["https://api.github.com/runners-next"] = [_page({"runners": []}, status=500)]
        self.assertTrue(assess_repo(ScriptTransport(partial), REPO, NOW).uncertain)

        malformed = _routes([])
        malformed[f"{BASE}/actions/runners?per_page=100"] = [_page(["not-an-object"])]
        self.assertTrue(assess_repo(ScriptTransport(malformed), REPO, NOW).uncertain)

        denied = _routes([])
        denied[f"{BASE}/actions/runners?per_page=100"] = [_page({"runners": []}, status=401)]
        self.assertTrue(assess_repo(ScriptTransport(denied), REPO, NOW).uncertain)

        missing_limit = _routes([])
        missing_limit[f"{BASE}/actions/runners?per_page=100"] = [_page({"runners": []}, remaining=None)]
        self.assertTrue(assess_repo(ScriptTransport(missing_limit), REPO, NOW).uncertain)

        recent = _routes(_busy_local())
        recent[f"{BASE}/actions/runs/7/jobs?per_page=100"] = [
            _page(
                {
                    "jobs": [
                        {
                            "id": 4242,
                            "status": "queued",
                            "name": "test",
                            "labels": ["self-hosted", "Linux"],
                            "created_at": _stamp(NOW - 60),
                        }
                    ]
                }
            )
        ]
        self.assertEqual(assess_repo(ScriptTransport(recent), REPO, NOW).jobs, ())

        denied_label = assess_repo(
            ScriptTransport(_routes(_busy_local(), ["self-hosted", "ubuntu-24.04"])), REPO, NOW
        )
        self.assertEqual(denied_label.jobs, ())
        self.assertFalse(denied_label.uncertain)

        online = _routes(
            [{"status": "online", "busy": False, "labels": [{"name": "self-hosted"}, {"name": "Linux"}]}]
        )
        idle = assess_repo(ScriptTransport(online), REPO, NOW)
        self.assertEqual(idle.jobs, ())
        self.assertFalse(idle.uncertain)

        offline = _routes([{"status": "offline", "labels": [{"name": "self-hosted"}, {"name": "Linux"}]}])
        self.assertEqual(assess_repo(ScriptTransport(offline), REPO, NOW).jobs, ())

    def test_dependabot_runs_are_not_admitted_when_local_runners_are_saturated(self) -> None:
        admitted = assess_repo(ScriptTransport(_routes(_busy_local())), REPO, NOW)
        self.assertFalse(admitted.uncertain)
        self.assertEqual(len(admitted.jobs), 1)
        self.assertEqual(admitted.jobs[0].workflow_run_id, "7")
        self.assertEqual(admitted.seen_job_ids, ("4242",))
        for run in (
            {"id": 7, "status": "queued", "name": "CI", "actor": {"login": "dependabot[bot]"}},
            {"id": 7, "status": "queued", "name": "CI", "triggering_actor": {"login": "dependabot[bot]"}},
            {"id": 7, "status": "queued", "name": "CI", "head_branch": "dependabot/npm_and_yarn/x"},
        ):
            with self.subTest(run=run):
                routes = _routes(_busy_local())
                routes[f"{BASE}/actions/runs?status=queued&per_page=100"] = [
                    _page({"workflow_runs": [run]})
                ]
                decision = assess_repo(ScriptTransport(routes), REPO, NOW)
                self.assertFalse(decision.uncertain)
                self.assertEqual(decision.jobs, ())
                self.assertEqual(decision.seen_job_ids, ("4242",))


if __name__ == "__main__":
    unittest.main()
