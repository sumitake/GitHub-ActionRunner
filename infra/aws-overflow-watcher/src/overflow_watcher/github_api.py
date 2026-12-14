# SPDX-License-Identifier: MPL-2.0
"""GitHub App calls used by the poll. Tests inject a fake instead."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from overflow_watcher.config import Config
from overflow_watcher.github_auth import installation_token
from overflow_watcher.inventory import HttpPage, assess_repo
from overflow_watcher.types import CancelUnavailable, Decision, RepoSpec


class LiveGitHub:
    """Installation-token client. Minting failure yields an uncertain decision."""

    def __init__(self, cfg: Config, token: str | None = None) -> None:
        self._cfg = cfg
        self._token = token

    def assess(self, repo: RepoSpec, now: int) -> Decision:
        token = self._token_for(repo.installation, now)
        if not token:
            return Decision(True, "github-token-unavailable", ())
        return assess_repo(_UrllibTransport(token), repo, now)

    def cancel_workflow_run(self, owner: str, repo: str, run_id: str) -> str:
        """Cancel one workflow run. Requires the Actions write permission."""
        token = self._token_for(self._installation(owner, repo), now=0)
        if not token:
            raise CancelUnavailable("github-token-unavailable")
        url = f"https://api.github.com/repos/{owner}/{repo}/actions/runs/{run_id}/cancel"
        request = urllib.request.Request(url, data=b"", method="POST")
        request.add_header("Authorization", f"Bearer {token}")
        request.add_header("Accept", "application/vnd.github+json")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if response.status not in (202, 201, 204):
                    raise CancelUnavailable(f"http-{response.status}")
        except urllib.error.HTTPError as exc:
            raise CancelUnavailable(f"http-{exc.code}") from exc
        except urllib.error.URLError as exc:
            raise CancelUnavailable("network") from exc
        return "requested"

    def set_actions_variable(self, owner: str, repo: str, name: str, value: str) -> str | None:
        """Set one repository Actions variable. None means done; otherwise an error code.

        Requires the Variables repository permission (write). A missing
        variable is created.
        """
        token = self._token_for(self._installation(owner, repo), now=0)
        if not token:
            return "github-token-unavailable"
        base = f"https://api.github.com/repos/{owner}/{repo}/actions/variables"
        body = json.dumps({"name": name, "value": value}).encode("utf-8")
        status = _send(token, f"{base}/{name}", "PATCH", body)
        if status == 404:
            status = _send(token, base, "POST", body)
        if status in (201, 204):
            return None
        return "network" if status is None else f"http-{status}"

    def mint_jitconfig(
        self,
        *,
        owner: str,
        repo: str,
        installation: str,
        runner_name: str,
        labels: tuple[str, ...] | list[str],
        runner_group_id: int,
        now: int,
    ) -> dict[str, object] | None:
        """POST generate-jitconfig. None means the mint did not yield a secret."""
        token = self._token_for(installation, now)
        if not token:
            return None
        payload = {
            "name": runner_name,
            "runner_group_id": runner_group_id,
            "labels": list(labels),
            "work_folder": "_work",
        }
        url = f"https://api.github.com/repos/{owner}/{repo}/actions/runners/generate-jitconfig"
        request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST")
        request.add_header("Authorization", f"Bearer {token}")
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if response.status not in (200, 201):
                    return None
                body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, OSError):
            return None
        return _jit_secret(body)

    def workflow_completed(self, owner: str, repo: str, run_id: str) -> bool | None:
        token = self._token_for(self._installation(owner, repo), now=0)
        if not token:
            return None
        url = f"https://api.github.com/repos/{owner}/{repo}/actions/runs/{run_id}"
        request = urllib.request.Request(url, method="GET")
        request.add_header("Authorization", f"Bearer {token}")
        request.add_header("Accept", "application/vnd.github+json")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
            return None
        status = body.get("status") if isinstance(body, dict) else None
        if status == "completed":
            return True
        if isinstance(status, str):
            return False
        return None

    def get_runner(self, owner: str, repo: str, runner_id: int) -> tuple[int | None, bool | None]:
        """GET one repository runner. Returns (http_status, busy).

        None status means no HTTP response (missing token or network). A 404 is
        the real status and is not folded into failure. busy is set only when a
        200 body carries a boolean busy; offline with busy false stays false.
        """
        token = self._token_for(self._installation(owner, repo), now=0)
        if not token:
            return None, None
        url = f"https://api.github.com/repos/{owner}/{repo}/actions/runners/{runner_id}"
        page = _UrllibTransport(token).get(url)
        if page.status == 599:
            # The transport uses 599 when the socket fails. That is not an HTTP status.
            return None, None
        busy: bool | None = None
        if page.status == 200 and isinstance(page.body, dict):
            raw = page.body.get("busy")
            if type(raw) is bool:
                busy = raw
        return page.status, busy

    def delete_runner(self, owner: str, repo: str, runner_id: int) -> int | None:
        """DELETE one repository runner. None means no HTTP response.

        The returned code is the real HTTP status, including 404.
        """
        token = self._token_for(self._installation(owner, repo), now=0)
        if not token:
            return None
        url = f"https://api.github.com/repos/{owner}/{repo}/actions/runners/{runner_id}"
        request = urllib.request.Request(url, method="DELETE")
        request.add_header("Authorization", f"Bearer {token}")
        request.add_header("Accept", "application/vnd.github+json")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return int(response.status)
        except urllib.error.HTTPError as exc:
            return int(exc.code)
        except urllib.error.URLError:
            return None

    def _installation(self, owner: str, repo: str) -> str:
        for spec in self._cfg.repos:
            if spec.owner == owner and spec.name == repo:
                return spec.installation
        return ""

    def _token_for(self, installation: str, now: int) -> str | None:
        if self._token:
            return self._token
        if not installation:
            return None
        stamp = now if now else int(time.time())
        return installation_token(self._cfg, installation, stamp)


def _send(token: str, url: str, method: str, body: bytes) -> int | None:
    """Write request. Returns the HTTP status, or None when no response came back."""
    request = urllib.request.Request(url, data=body, method=method)
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def _jit_secret(body: object) -> dict[str, object] | None:
    if not isinstance(body, dict):
        return None
    secret = body.get("encoded_jit_config")
    if not isinstance(secret, str) or secret == "":
        return None
    parsed: dict[str, object] = {"encoded_jit_config": secret}
    runner = body.get("runner")
    if isinstance(runner, dict) and type(runner.get("id")) is int:
        parsed["github_runner_id"] = runner["id"]
    return parsed


class _UrllibTransport:
    def __init__(self, token: str) -> None:
        self._token = token

    def get(self, url: str) -> HttpPage:
        request = urllib.request.Request(url, method="GET")
        request.add_header("Authorization", f"Bearer {self._token}")
        request.add_header("Accept", "application/vnd.github+json")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                raw = response.read().decode("utf-8")
                headers = {key: value for key, value in response.headers.items()}
                try:
                    body = json.loads(raw)
                except json.JSONDecodeError:
                    body = None
                return HttpPage(response.status, headers, body, url)
        except urllib.error.HTTPError as exc:
            return HttpPage(exc.code, dict(exc.headers.items()), None, url)
        except urllib.error.URLError:
            return HttpPage(599, {}, None, url)
        except (TimeoutError, OSError):
            # HTTPError and URLError subclass OSError, so those branches stay first.
            return HttpPage(599, {}, None, url)
