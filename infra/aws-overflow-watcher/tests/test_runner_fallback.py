# SPDX-License-Identifier: MPL-2.0
"""Home-first runner fallback: switch a repo variable to a hosted label and back."""

from __future__ import annotations

import io
import json
import re
import unittest
import urllib.error
from unittest.mock import patch

from fakes import FakeEc2, FakeGitHub
from support import NOW, cfg, fresh_store, watcher_env
from test_b1_b3 import _filter_patterns
from test_template_concurrency import ROOT, load_template, resolve

from overflow_watcher.budget import AlertLog
from overflow_watcher.config import load_config
from overflow_watcher.controller import run_poll
from overflow_watcher.github_api import LiveGitHub
from overflow_watcher.inventory import HttpPage, assess_repo
from overflow_watcher.runner_fallback import FallbackRule, apply_fallback, rule_for
from overflow_watcher.types import CancelUnavailable, Decision, QueuedJob, RepoSpec

REPO = RepoSpec(repo_id="101", owner="example", name="keicrew", installation="201")
RULE = FallbackRule(
    repo="keicrew",
    variable="RUNNER_LABEL",
    home_label="homelab-linux",
    hosted_label="ubuntu-latest",
    after_seconds=1800,
    recover_seconds=600,
)
HOME = ("homelab-linux",)
_RUNNER_KIND = re.compile(r'^\{ \$\.kind = "(runner-[a-z-]+)" \}$')


def rules_env(rules: list[dict]) -> dict[str, str]:
    return watcher_env(RUNNER_FALLBACK=json.dumps(rules))


class MemoryMarkers:
    """The two marker calls the fallback uses, kept in memory."""

    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict] = {}

    def get_marker(self, pk: str, sk: str) -> dict | None:
        item = self.items.get((pk, sk))
        return dict(item) if item is not None else None

    def update_marker(self, pk: str, sk: str, attributes: dict) -> None:
        self.items.setdefault((pk, sk), {"pk": pk, "sk": sk}).update(attributes)


class VariableGitHub:
    def __init__(self) -> None:
        self.variables: list[tuple[str, str, str, str]] = []
        self.variable_error: str | None = None
        self.cancel_calls: list[tuple[str, str, str]] = []
        self.cancel_error: str | None = None

    def set_actions_variable(self, owner: str, repo: str, name: str, value: str) -> str | None:
        if self.variable_error:
            return self.variable_error
        self.variables.append((owner, repo, name, value))
        return None

    def cancel_workflow_run(self, owner: str, repo: str, run_id: str) -> str:
        self.cancel_calls.append((owner, repo, run_id))
        if self.cancel_error:
            raise CancelUnavailable(self.cancel_error)
        return "requested"


def job(labels: tuple[str, ...], epoch: int, run_id: str, dependabot: bool = False) -> QueuedJob:
    return QueuedJob(labels, epoch, run_id, dependabot)


def decision(
    *,
    online: bool = True,
    idle: bool | None = None,
    queued: tuple = (),
    uncertain: bool = False,
) -> Decision:
    labels = (("self-hosted", "Linux", "X64", "homelab-linux"),) if online else ()
    if idle is None:
        idle = online
    idle_labels = labels if idle else ()
    return Decision(
        uncertain,
        "assessed",
        (),
        (),
        online_labels=labels,
        idle_online_labels=idle_labels,
        queued=queued,
    )


class ConfigTests(unittest.TestCase):
    def test_unset_means_no_rules(self) -> None:
        cfg = load_config(watcher_env())
        self.assertTrue(cfg.ok, cfg.reason)
        self.assertEqual(cfg.fallback_rules, ())

    def test_rule_parses_with_defaults(self) -> None:
        cfg = load_config(
            rules_env([{"repo": "keicrew", "variable": "RUNNER_LABEL", "homeLabel": "homelab-linux", "hostedLabel": "ubuntu-latest"}])
        )
        self.assertTrue(cfg.ok, cfg.reason)
        self.assertEqual(cfg.fallback_rules, (RULE,))
        self.assertEqual(rule_for(cfg.fallback_rules, "keicrew"), RULE)
        self.assertIsNone(rule_for(cfg.fallback_rules, "agent-collab-workspace"))

    def test_invalid_rules_fail_closed(self) -> None:
        good = {"repo": "keicrew", "variable": "RUNNER_LABEL", "homeLabel": "homelab-linux", "hostedLabel": "ubuntu-latest"}
        cases = [
            {**good, "repo": "agent-collab-workspace"},  # not a watched repo in this env
            {**good, "variable": "GITHUB_TOKEN"},
            {**good, "variable": "bad name"},
            {**good, "homeLabel": "ubuntu-latest"},
            {**good, "hostedLabel": "homelab-linux"},
            {**good, "afterSeconds": 60},
            {**good, "recoverSeconds": 0},
        ]
        for case in cases:
            with self.subTest(case=case):
                cfg = load_config(rules_env([case]))
                self.assertFalse(cfg.ok)
                self.assertIn("RUNNER_FALLBACK invalid", cfg.reason)
        self.assertFalse(load_config(watcher_env(RUNNER_FALLBACK="not json")).ok)
        self.assertFalse(load_config(rules_env([good, good])).ok)


class FakeTransport:
    def __init__(self, pages: dict[str, object]) -> None:
        self.pages = pages

    def get(self, url: str) -> HttpPage:
        for suffix, body in self.pages.items():
            if url.endswith(suffix):
                return HttpPage(200, {"X-RateLimit-Remaining": "4000"}, body, url)
        return HttpPage(404, {"X-RateLimit-Remaining": "4000"}, None, url)


class InventoryTests(unittest.TestCase):
    def test_assess_reports_online_labels_and_queued_jobs(self) -> None:
        runners = {
            "runners": [
                {"name": "a", "status": "online", "busy": False, "labels": [{"name": "homelab-linux"}]},
                {"name": "b", "status": "offline", "busy": False, "labels": [{"name": "other"}]},
            ]
        }
        runs = {"workflow_runs": [{"id": 7, "status": "queued", "name": "Deploy"}]}
        jobs = {"jobs": [{"id": 70, "status": "queued", "labels": ["homelab-linux"], "created_at": "2026-11-15T19:00:00Z"}]}
        transport = FakeTransport(
            {
                "/actions/runners?per_page=100": runners,
                "/actions/runs?status=queued&per_page=100": runs,
                "/actions/runs/7/jobs?per_page=100": jobs,
            }
        )
        result = assess_repo(transport, REPO, NOW)
        self.assertFalse(result.uncertain)
        self.assertEqual(result.online_labels, (("homelab-linux",),))
        self.assertEqual(result.idle_online_labels, (("homelab-linux",),))
        self.assertEqual(result.queued, (job(HOME, NOW - 3600, "7"),))

    def _assess(self, run: dict, runner: dict) -> Decision:
        jobs = {"jobs": [{"id": 70, "status": "queued", "labels": ["homelab-linux"], "created_at": "2026-11-15T19:00:00Z"}]}
        transport = FakeTransport(
            {
                "/actions/runners?per_page=100": {"runners": [runner]},
                "/actions/runs?status=queued&per_page=100": {"workflow_runs": [run]},
                "/actions/runs/7/jobs?per_page=100": jobs,
            }
        )
        return assess_repo(transport, REPO, NOW)

    def test_assess_marks_dependabot_from_actor_or_head_branch(self) -> None:
        runner = {"name": "a", "status": "online", "busy": False, "labels": [{"name": "homelab-linux"}]}
        cases = [
            ({"id": 7, "status": "queued", "actor": {"login": "dependabot[bot]"}}, True),
            ({"id": 7, "status": "queued", "triggering_actor": {"login": "dependabot[bot]"}}, True),
            ({"id": 7, "status": "queued", "head_branch": "dependabot/npm_and_yarn/x"}, True),
            ({"id": 7, "status": "queued"}, False),
            ({"id": 7, "status": "queued", "actor": {"login": "octocat"}, "head_branch": "main"}, False),
            ({"id": 7, "status": "queued", "head_branch": "dependabot"}, False),
            ({"id": 7, "status": "queued", "actor": "dependabot[bot]"}, False),
        ]
        for run, dependabot in cases:
            with self.subTest(run=run):
                result = self._assess(run, runner)
                self.assertFalse(result.uncertain)
                self.assertEqual(result.queued, (job(HOME, NOW - 3600, "7", dependabot),))

    def test_malformed_busy_is_not_idle(self) -> None:
        # Keep the job younger than the five-minute admission window so a
        # malformed busy value is judged only by the fallback idle parse.
        run = {"id": 7, "status": "queued", "name": "CI"}
        jobs = {
            "jobs": [
                {
                    "id": 70,
                    "status": "queued",
                    "labels": ["homelab-linux"],
                    "created_at": "2026-11-15T19:59:00Z",
                }
            ]
        }
        for busy in (None, "false", 0, 1, "true"):
            with self.subTest(busy=busy):
                runner = {"name": "a", "status": "online", "labels": [{"name": "homelab-linux"}]}
                if busy is not None:
                    runner["busy"] = busy
                transport = FakeTransport(
                    {
                        "/actions/runners?per_page=100": {"runners": [runner]},
                        "/actions/runs?status=queued&per_page=100": {"workflow_runs": [run]},
                        "/actions/runs/7/jobs?per_page=100": jobs,
                    }
                )
                result = assess_repo(transport, REPO, NOW)
                self.assertFalse(result.uncertain)
                self.assertEqual(result.online_labels, (("homelab-linux",),))
                self.assertEqual(result.idle_online_labels, ())
        busy_runner = {"name": "a", "status": "online", "busy": True, "labels": [{"name": "homelab-linux"}]}
        busy = self._assess(run, busy_runner)
        self.assertEqual(busy.online_labels, (("homelab-linux",),))
        self.assertEqual(busy.idle_online_labels, ())


class ApplyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = MemoryMarkers()
        self.github = VariableGitHub()
        self.alerts = AlertLog()

    def run_at(self, now: int, view: Decision) -> str:
        return apply_fallback(self.store, self.github, self.alerts, RULE, REPO, view, now)

    def kinds(self) -> list[str]:
        return [alert.kind for alert in self.alerts.items]

    def test_healthy_runners_change_nothing(self) -> None:
        self.assertEqual(self.run_at(NOW, decision()), "home")
        self.assertEqual(self.github.variables, [])
        self.assertEqual(self.alerts.items, [])

    def test_offline_switches_only_after_the_window(self) -> None:
        self.assertEqual(self.run_at(NOW, decision(online=False)), "home-unhealthy")
        self.assertEqual(self.run_at(NOW + 1799, decision(online=False)), "home-unhealthy")
        self.assertEqual(self.github.variables, [])
        self.assertEqual(self.run_at(NOW + 1800, decision(online=False)), "switched-to-hosted")
        self.assertEqual(self.github.variables, [("example", "keicrew", "RUNNER_LABEL", "ubuntu-latest")])
        self.assertEqual(self.kinds(), ["runner-fallback"])
        self.assertTrue(self.alerts.items[0].logged)
        self.assertIn("offline", self.alerts.items[0].cause)
        self.assertEqual(self.run_at(NOW + 1860, decision(online=False)), "hosted")
        self.assertEqual(len(self.github.variables), 1)

    def test_runner_back_before_window_resets_the_clock(self) -> None:
        self.run_at(NOW, decision(online=False))
        self.run_at(NOW + 1000, decision())
        self.assertEqual(self.run_at(NOW + 1900, decision(online=False)), "home-unhealthy")
        self.assertEqual(self.github.variables, [])

    def test_stuck_job_switches_and_cancels_its_run(self) -> None:
        queued = (
            job(HOME, NOW - 1800, "55"),
            job(HOME, NOW - 1900, "55"),
            job(HOME, NOW - 60, "56"),
            job(("other",), NOW - 4000, "57"),
        )
        self.assertEqual(self.run_at(NOW, decision(queued=queued)), "switched-to-hosted")
        self.assertEqual(self.github.cancel_calls, [("example", "keicrew", "55")])
        self.assertIn("55", self.alerts.items[0].cause)

    def test_busy_home_runners_with_backlog_do_not_fallback(self) -> None:
        queued = (job(HOME, NOW - 3600, "55"),)
        self.assertEqual(self.run_at(NOW, decision(idle=False, queued=queued)), "home")
        self.assertEqual(self.github.variables, [])
        self.assertEqual(self.github.cancel_calls, [])
        self.assertEqual(self.alerts.items, [])

    def test_idle_runner_with_only_dependabot_jobs_does_not_fallback(self) -> None:
        jobs = {
            "jobs": [
                {
                    "id": 70,
                    "status": "queued",
                    "labels": ["homelab-linux"],
                    "created_at": "2026-11-15T19:00:00Z",
                }
            ]
        }
        runner = {"name": "a", "status": "online", "busy": False, "labels": [{"name": "homelab-linux"}]}
        runs = [
            {"id": 7, "status": "queued", "actor": {"login": "dependabot[bot]"}},
            {"id": 7, "status": "queued", "head_branch": "dependabot/npm_and_yarn/x"},
        ]
        for run in runs:
            with self.subTest(run=run):
                self.store = MemoryMarkers()
                self.github = VariableGitHub()
                self.alerts = AlertLog()
                transport = FakeTransport(
                    {
                        "/actions/runners?per_page=100": {"runners": [runner]},
                        "/actions/runs?status=queued&per_page=100": {"workflow_runs": [run]},
                        "/actions/runs/7/jobs?per_page=100": jobs,
                    }
                )
                view = assess_repo(transport, REPO, NOW)
                self.assertFalse(view.uncertain)
                self.assertEqual(self.run_at(NOW, view), "home")
                self.assertEqual(self.github.variables, [])
                self.assertEqual(self.github.cancel_calls, [])
                self.assertEqual(self.alerts.items, [])

    def test_offline_cancels_only_non_dependabot_runs(self) -> None:
        queued = (job(HOME, NOW - 1800, "91"), job(HOME, NOW - 1800, "92", dependabot=True))
        self.assertEqual(self.run_at(NOW, decision(online=False, queued=queued)), "home-unhealthy")
        self.assertEqual(self.run_at(NOW + 1800, decision(online=False, queued=queued)), "switched-to-hosted")
        self.assertEqual(self.github.cancel_calls, [("example", "keicrew", "91")])
        self.assertNotIn("92", [run_id for _, _, run_id in self.github.cancel_calls])
        self.assertIn("91", self.alerts.items[0].cause)
        self.assertNotIn("92", self.alerts.items[0].cause)

    def test_one_idle_home_runner_with_stuck_job_falls_back(self) -> None:
        runners = {
            "runners": [
                {"name": "busy", "status": "online", "busy": True, "labels": [{"name": "homelab-linux"}]},
                {"name": "idle", "status": "online", "busy": False, "labels": [{"name": "homelab-linux"}]},
            ]
        }
        jobs = {
            "jobs": [
                {
                    "id": 70,
                    "status": "queued",
                    "labels": ["homelab-linux"],
                    "created_at": "2026-11-15T19:00:00Z",
                }
            ]
        }
        transport = FakeTransport(
            {
                "/actions/runners?per_page=100": runners,
                "/actions/runs?status=queued&per_page=100": {
                    "workflow_runs": [{"id": 7, "status": "queued", "name": "CI"}]
                },
                "/actions/runs/7/jobs?per_page=100": jobs,
            }
        )
        view = assess_repo(transport, REPO, NOW)
        self.assertFalse(view.uncertain)
        self.assertEqual(self.run_at(NOW, view), "switched-to-hosted")
        self.assertEqual(self.github.cancel_calls, [("example", "keicrew", "7")])

    def test_mixed_dependabot_and_other_stuck_jobs_cancel_only_the_other_run(self) -> None:
        jobs = {
            "jobs": [
                {
                    "id": 70,
                    "status": "queued",
                    "labels": ["homelab-linux"],
                    "created_at": "2026-11-15T19:00:00Z",
                }
            ]
        }
        runner = {"name": "a", "status": "online", "busy": False, "labels": [{"name": "homelab-linux"}]}
        transport = FakeTransport(
            {
                "/actions/runners?per_page=100": {"runners": [runner]},
                "/actions/runs?status=queued&per_page=100": {
                    "workflow_runs": [
                        {"id": 7, "status": "queued", "name": "CI"},
                        {"id": 8, "status": "queued", "actor": {"login": "dependabot[bot]"}},
                    ]
                },
                "/actions/runs/7/jobs?per_page=100": jobs,
                "/actions/runs/8/jobs?per_page=100": {
                    "jobs": [
                        {
                            "id": 80,
                            "status": "queued",
                            "labels": ["homelab-linux"],
                            "created_at": "2026-11-15T19:00:00Z",
                        }
                    ]
                },
            }
        )
        view = assess_repo(transport, REPO, NOW)
        self.assertFalse(view.uncertain)
        self.assertEqual(self.run_at(NOW, view), "switched-to-hosted")
        self.assertEqual(self.github.cancel_calls, [("example", "keicrew", "7")])
        self.assertNotIn("8", [run_id for _, _, run_id in self.github.cancel_calls])

    def test_hosted_recovery_ignores_busy_runner_backlog(self) -> None:
        queued = (job(HOME, NOW - 3600, "55"),)
        self.run_at(NOW, decision(online=False))
        self.run_at(NOW + 1800, decision(online=False))
        self.assertEqual(self.run_at(NOW + 2000, decision(idle=False, queued=queued)), "hosted-recovering")
        self.assertEqual(self.run_at(NOW + 2600, decision(idle=False, queued=queued)), "switched-to-home")
        self.assertEqual(self.github.variables[-1], ("example", "keicrew", "RUNNER_LABEL", "homelab-linux"))
        self.assertEqual(self.kinds(), ["runner-fallback", "runner-recovered"])

    def test_cancel_failure_still_switches(self) -> None:
        self.github.cancel_error = "http-403"
        self.assertEqual(self.run_at(NOW, decision(queued=(job(HOME, NOW - 2000, "9"),))), "switched-to-hosted")
        self.assertIn("could not cancel", self.alerts.items[0].cause)

    def test_uncertain_read_holds_state(self) -> None:
        self.run_at(NOW, decision(online=False))
        self.assertEqual(self.run_at(NOW + 3600, decision(online=False, uncertain=True)), "unknown")
        self.assertEqual(self.github.variables, [])

    def test_variable_failure_alerts_once_and_retries(self) -> None:
        self.github.variable_error = "http-403"
        self.run_at(NOW, decision(online=False))
        self.assertEqual(self.run_at(NOW + 1800, decision(online=False)), "switch-failed")
        self.assertEqual(self.run_at(NOW + 1860, decision(online=False)), "switch-failed")
        self.assertEqual(self.kinds(), ["runner-fallback-failed"])
        self.github.variable_error = None
        self.assertEqual(self.run_at(NOW + 1920, decision(online=False)), "switched-to-hosted")
        self.assertEqual(self.kinds(), ["runner-fallback-failed", "runner-fallback"])

    def test_recovery_switches_back_after_runners_stay_online(self) -> None:
        self.run_at(NOW, decision(online=False))
        self.run_at(NOW + 1800, decision(online=False))
        self.assertEqual(self.run_at(NOW + 2000, decision()), "hosted-recovering")
        self.assertEqual(self.run_at(NOW + 2300, decision(online=False)), "hosted")
        self.assertEqual(self.run_at(NOW + 2400, decision()), "hosted-recovering")
        self.assertEqual(self.run_at(NOW + 2999, decision()), "hosted-recovering")
        self.assertEqual(self.run_at(NOW + 3000, decision()), "switched-to-home")
        self.assertEqual(self.github.variables[-1], ("example", "keicrew", "RUNNER_LABEL", "homelab-linux"))
        self.assertEqual(self.kinds(), ["runner-fallback", "runner-recovered"])
        self.assertEqual(self.run_at(NOW + 3060, decision()), "home")


class _Response(io.BytesIO):
    def __init__(self, status: int) -> None:
        super().__init__(b"")
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None


class LiveVariableTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = LiveGitHub(load_config(watcher_env()), token="test-token")
        self.requests: list[tuple[str, str, dict]] = []

    def _urlopen(self, statuses: list[int]):
        def urlopen(request, timeout=None):
            del timeout
            self.requests.append((request.get_method(), request.full_url, json.loads(request.data)))
            status = statuses.pop(0)
            if status >= 400:
                raise urllib.error.HTTPError(request.full_url, status, "", {}, None)
            return _Response(status)

        return urlopen

    def test_patch_updates_an_existing_variable(self) -> None:
        with patch("overflow_watcher.github_api.urllib.request.urlopen", self._urlopen([204])):
            self.assertIsNone(self.client.set_actions_variable("example", "keicrew", "RUNNER_LABEL", "ubuntu-latest"))
        self.assertEqual(
            self.requests,
            [
                (
                    "PATCH",
                    "https://api.github.com/repos/example/keicrew/actions/variables/RUNNER_LABEL",
                    {"name": "RUNNER_LABEL", "value": "ubuntu-latest"},
                )
            ],
        )

    def test_missing_variable_is_created(self) -> None:
        with patch("overflow_watcher.github_api.urllib.request.urlopen", self._urlopen([404, 201])):
            self.assertIsNone(self.client.set_actions_variable("example", "keicrew", "RUNNER_LABEL", "ubuntu-latest"))
        self.assertEqual([method for method, _, _ in self.requests], ["PATCH", "POST"])
        self.assertEqual(self.requests[1][1], "https://api.github.com/repos/example/keicrew/actions/variables")

    def test_refusal_is_reported(self) -> None:
        with patch("overflow_watcher.github_api.urllib.request.urlopen", self._urlopen([403])):
            self.assertEqual(
                self.client.set_actions_variable("example", "keicrew", "RUNNER_LABEL", "ubuntu-latest"), "http-403"
            )


class CountingGitHub(FakeGitHub):
    def __init__(self) -> None:
        super().__init__()
        self.assess_calls = 0

    def assess(self, repo, now: int) -> Decision:
        self.assess_calls += 1
        return super().assess(repo, now)


class PollTests(unittest.TestCase):
    """DynamoDB Local backed: the poll wires the fallback in, even when launch is blocked."""

    RULES = json.dumps(
        [{"repo": "keicrew", "variable": "RUNNER_LABEL", "homeLabel": "homelab-linux", "hostedLabel": "ubuntu-latest"}]
    )

    def _poll(self, *, blocked: bool, rules: str | None):
        store = fresh_store()
        ec2 = FakeEc2()
        ec2.list_fails = blocked
        github = CountingGitHub()
        github.decision = decision(online=False)
        store.update_marker("FALLBACK#101", "STATE", {"mode": "home", "offlineSince": NOW - 1800})
        config = cfg(RUNNER_FALLBACK=rules) if rules else cfg()
        result = run_poll(store, ec2, ec2, github, config, NOW)
        return result, github, store

    def test_poll_switches_to_hosted(self) -> None:
        result, github, store = self._poll(blocked=False, rules=self.RULES)
        self.assertEqual(github.variables, [("example", "keicrew", "RUNNER_LABEL", "ubuntu-latest")])
        self.assertEqual(store.get_marker("FALLBACK#101", "STATE")["mode"], "hosted")
        self.assertIn("runner-fallback", [alert.kind for alert in result.alerts.items])

    def test_fallback_runs_when_launch_is_blocked(self) -> None:
        result, github, _ = self._poll(blocked=True, rules=self.RULES)
        self.assertEqual(result.blocked_reason, "unknown-inventory")
        self.assertEqual(github.variables, [("example", "keicrew", "RUNNER_LABEL", "ubuntu-latest")])

    def test_blocked_poll_without_rules_reads_no_repo(self) -> None:
        result, github, _ = self._poll(blocked=True, rules=None)
        self.assertEqual(result.blocked_reason, "unknown-inventory")
        self.assertEqual(github.assess_calls, 0)
        self.assertEqual(github.variables, [])


class TemplateTests(unittest.TestCase):
    def test_fallback_is_off_by_default_and_wired_to_the_controller(self) -> None:
        template = load_template()
        self.assertEqual(template["Parameters"]["RunnerFallback"]["Default"], "")
        self.assertEqual(template["Parameters"]["RunnerHealthEmail"]["Default"], "")
        env = template["Resources"]["ControllerFunction"]["Properties"]["Environment"]["Variables"]
        self.assertEqual(env["RUNNER_FALLBACK"], {"Ref": "RunnerFallback"})

    def test_alarms_publish_to_the_runner_health_topic(self) -> None:
        resources = load_template()["Resources"]
        for name, metric in (("RunnerFallbackAlarm", "RunnerFallback"), ("RunnerRecoveredAlarm", "RunnerRecovered")):
            props = resources[name]["Properties"]
            self.assertEqual(props["MetricName"], metric)
            self.assertEqual(props["AlarmActions"], [{"Ref": "RunnerHealthTopic"}])
        metrics = {
            name: resources[name]["Properties"]["MetricTransformations"][0]["MetricName"]
            for name in ("RunnerFallbackMetricFilter", "RunnerFallbackFailedMetricFilter", "RunnerRecoveredMetricFilter")
        }
        self.assertEqual(set(metrics.values()), {"RunnerFallback", "RunnerRecovered"})

    def test_filters_match_the_lines_the_fallback_writes(self) -> None:
        # CloudWatch compares the whole string, so runner-fallback does not match runner-fallback-failed.
        patterns = _filter_patterns((ROOT / "template.yaml").read_text(encoding="utf-8"))
        kinds = [match.group(1) for match in map(_RUNNER_KIND.fullmatch, patterns) if match]
        self.assertEqual(kinds, ["runner-fallback", "runner-fallback-failed", "runner-recovered"])
        apply_kinds = set(re.findall(r'"(runner-[a-z-]+)"', (ROOT / "src" / "overflow_watcher" / "runner_fallback.py").read_text()))
        # runner-fallback-error is a log-only line for an exception inside the fallback.
        self.assertEqual(apply_kinds - {"runner-fallback-error"}, set(kinds))

    def test_email_subscription_only_when_an_address_is_given(self) -> None:
        template = load_template()
        self.assertEqual(template["Resources"]["RunnerHealthSubscription"]["Condition"], "HasRunnerHealthEmail")
        body = template["Conditions"]["HasRunnerHealthEmail"]
        self.assertFalse(resolve(body, {"RunnerHealthEmail": ""}, {}))
        self.assertTrue(resolve(body, {"RunnerHealthEmail": "operator@example.invalid"}, {}))


if __name__ == "__main__":
    unittest.main()
