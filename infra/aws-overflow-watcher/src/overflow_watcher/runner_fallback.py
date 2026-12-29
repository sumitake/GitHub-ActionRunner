# SPDX-License-Identifier: MPL-2.0
"""Home-first runner fallback.

A watched repo can route jobs through a repository Actions variable, for
example `runs-on: ${{ vars.RUNNER_LABEL || 'homelab-linux' }}`. When the home
runners stay unhealthy for `afterSeconds`, the watcher sets that variable to a
GitHub-hosted label, cancels the non-Dependabot runs waiting on the home
label, and logs a `runner-fallback` alert. Once an online home runner has
been seen for `recoverSeconds` in a row and no job is stuck, it sets the
variable back and logs `runner-recovered`.

Unhealthy means no online runner carries the home label, or at least one
online home-label runner is idle and a non-Dependabot job that asks for the
home label has waited at least `afterSeconds`. A queue while every online
home runner is busy is backlog, not an outage. A Dependabot run never
leaves the home runners, whether through the EC2 launch, the label
fallback, or a cancel. A failed test run is not a health signal. An
uncertain GitHub read changes nothing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from overflow_watcher.budget import Alert, AlertLog, write_alert_line
from overflow_watcher.labels import labels_admitted
from overflow_watcher.money import month_key
from overflow_watcher.types import CancelUnavailable, Decision, RepoSpec

DEFAULT_AFTER_SECONDS = 1800
DEFAULT_RECOVER_SECONDS = 600
MIN_AFTER_SECONDS = 300
MIN_RECOVER_SECONDS = 60
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class FallbackRule:
    repo: str
    variable: str
    home_label: str
    hosted_label: str
    after_seconds: int = DEFAULT_AFTER_SECONDS
    recover_seconds: int = DEFAULT_RECOVER_SECONDS


def _seconds(entry: dict, key: str, default: int, floor: int) -> int | None:
    if key not in entry:
        return default
    value = entry.get(key)
    if type(value) is not int or value < floor:
        return None
    return value


def parse_rules(raw: str | None, repo_names: set[str], errors: list[str]) -> tuple[FallbackRule, ...]:
    """Unset or empty means no fallback. Anything malformed fails the config closed."""
    if raw is None or raw.strip() == "":
        return ()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        errors.append("RUNNER_FALLBACK invalid")
        return ()
    if not isinstance(parsed, list):
        errors.append("RUNNER_FALLBACK invalid")
        return ()
    rules: list[FallbackRule] = []
    seen: set[str] = set()
    for entry in parsed:
        if not isinstance(entry, dict):
            errors.append("RUNNER_FALLBACK invalid")
            return ()
        repo = entry.get("repo")
        variable = entry.get("variable")
        home = entry.get("homeLabel")
        hosted = entry.get("hostedLabel")
        after = _seconds(entry, "afterSeconds", DEFAULT_AFTER_SECONDS, MIN_AFTER_SECONDS)
        recover = _seconds(entry, "recoverSeconds", DEFAULT_RECOVER_SECONDS, MIN_RECOVER_SECONDS)
        if (
            not isinstance(repo, str)
            or repo not in repo_names
            or repo in seen
            or not isinstance(variable, str)
            or _VARIABLE.fullmatch(variable) is None
            or variable.upper().startswith("GITHUB_")
            or not isinstance(home, str)
            or not labels_admitted((home,))
            or not isinstance(hosted, str)
            or not hosted.startswith("ubuntu-")
            or after is None
            or recover is None
        ):
            errors.append("RUNNER_FALLBACK invalid")
            return ()
        seen.add(repo)
        rules.append(FallbackRule(repo, variable, home, hosted, after, recover))
    return tuple(rules)


def rule_for(rules: tuple[FallbackRule, ...], repo_name: str) -> FallbackRule | None:
    for rule in rules:
        if rule.repo == repo_name:
            return rule
    return None


def _marker_key(repo: RepoSpec) -> tuple[str, str]:
    return f"FALLBACK#{repo.repo_id}", "STATE"


def _alert(alerts: AlertLog, kind: str, now: int, cause: str) -> None:
    alert = Alert(
        audience="operator",
        kind=kind,
        month=month_key(now),
        estimated_cents=0,
        overage_cents=0,
        cause=cause,
    )
    # Log now: the state change is already stored, so the line must not wait on the handler.
    write_alert_line(alert)
    alerts.emit(alert)


def _cancel_stuck(github: Any, repo: RepoSpec, run_ids: list[str]) -> tuple[list[str], list[str]]:
    cancelled: list[str] = []
    failed: list[str] = []
    for run_id in run_ids:
        try:
            github.cancel_workflow_run(repo.owner, repo.name, run_id)
        except CancelUnavailable:
            failed.append(run_id)
            continue
        cancelled.append(run_id)
    return cancelled, failed


def apply_fallback(
    store: Any,
    github: Any,
    alerts: AlertLog,
    rule: FallbackRule,
    repo: RepoSpec,
    decision: Decision,
    now: int,
) -> str:
    """Advance the fallback state for one repo. Returns the outcome for logs and tests."""
    if decision.uncertain:
        return "unknown"
    pk, sk = _marker_key(repo)
    state = store.get_marker(pk, sk) or {}
    mode = state.get("mode", "home")
    online = any(rule.home_label in labels for labels in decision.online_labels)
    idle_home = any(rule.home_label in labels for labels in decision.idle_online_labels)
    waiting = [
        item
        for item in decision.queued
        if not item.dependabot
        and rule.home_label in item.labels
        and now - item.queued_epoch >= rule.after_seconds
    ]
    stuck = waiting if idle_home else []

    if mode == "hosted":
        if not online or stuck:
            store.update_marker(pk, sk, {"healthySince": 0})
            return "hosted"
        since = int(state.get("healthySince") or 0) or now
        if now - since < rule.recover_seconds:
            store.update_marker(pk, sk, {"healthySince": since})
            return "hosted-recovering"
        error = github.set_actions_variable(repo.owner, repo.name, rule.variable, rule.home_label)
        if error:
            store.update_marker(pk, sk, {"healthySince": since})
            return "switch-back-failed"
        store.update_marker(pk, sk, {"mode": "home", "offlineSince": 0, "healthySince": 0, "failedAlerted": 0, "switchedAt": now})
        _alert(
            alerts,
            "runner-recovered",
            now,
            f"{repo.name}: home runners labelled {rule.home_label} online for "
            f"{(now - since) // 60} min; set {rule.variable}={rule.home_label}",
        )
        return "switched-to-home"

    offline_since = int(state.get("offlineSince") or 0)
    if online:
        offline_since = 0
    elif not offline_since:
        offline_since = now
    offline_long = not online and now - offline_since >= rule.after_seconds
    if not offline_long and not stuck:
        store.update_marker(pk, sk, {"mode": "home", "offlineSince": offline_since})
        return "home-unhealthy" if offline_since else "home"

    if offline_long:
        reason = f"offline for {(now - offline_since) // 60} min"
    else:
        oldest = min(item.queued_epoch for item in stuck)
        reason = f"left a job queued for {(now - oldest) // 60} min"
    error = github.set_actions_variable(repo.owner, repo.name, rule.variable, rule.hosted_label)
    if error:
        if not int(state.get("failedAlerted") or 0):
            _alert(
                alerts,
                "runner-fallback-failed",
                now,
                f"{repo.name}: home runners labelled {rule.home_label} {reason}; "
                f"could not set {rule.variable}={rule.hosted_label} ({error})",
            )
        store.update_marker(pk, sk, {"mode": "home", "offlineSince": offline_since, "failedAlerted": 1})
        return "switch-failed"
    store.update_marker(
        pk, sk, {"mode": "hosted", "offlineSince": 0, "healthySince": 0, "failedAlerted": 0, "switchedAt": now}
    )
    run_ids = sorted({item.run_id for item in waiting})
    cancelled, failed = _cancel_stuck(github, repo, run_ids)
    cause = (
        f"{repo.name}: home runners labelled {rule.home_label} {reason}; "
        f"set {rule.variable}={rule.hosted_label}"
    )
    if cancelled:
        cause += f"; cancelled stuck runs {', '.join(cancelled)}"
    if failed:
        cause += f"; could not cancel runs {', '.join(failed)}"
    _alert(alerts, "runner-fallback", now, cause)
    return "switched-to-hosted"


def note_fallback_error(repo_name: str, exc: BaseException) -> None:
    """One log line. A logging failure must not skip the rest of the poll."""
    payload = {"kind": "runner-fallback-error", "repo": repo_name, "error": type(exc).__name__}
    try:
        print(json.dumps(payload, sort_keys=True), flush=True)
    except Exception:
        return
