# SPDX-License-Identifier: MPL-2.0
"""A timed-out or dropped GitHub read is an uncertain minute, not a crash."""

from __future__ import annotations

import http.client
import unittest
from unittest.mock import patch

from support import NOW

from overflow_watcher.github_api import _UrllibTransport
from overflow_watcher.inventory import HttpPage, assess_repo, fetch_collection
from overflow_watcher.types import RepoSpec

REPO = RepoSpec("101", "example", "keicrew", "201")
RUNNERS = "https://api.github.com/repos/example/keicrew/actions/runners?per_page=100"


class GitHubReadFailureTests(unittest.TestCase):
    def _fail(self, exc: BaseException):
        def urlopen(request, timeout=None):
            raise exc

        return urlopen

    def test_get_returns_599_for_timeout_and_disconnect(self) -> None:
        transport = _UrllibTransport("test-token")
        failures = (
            TimeoutError("The read operation timed out"),
            http.client.RemoteDisconnected(),
        )
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                with patch("overflow_watcher.github_api.urllib.request.urlopen", self._fail(failure)):
                    page = transport.get(RUNNERS)
                self.assertEqual(page, HttpPage(599, {}, None, RUNNERS))

    def test_assess_repo_is_uncertain_when_the_read_times_out_or_drops(self) -> None:
        transport = _UrllibTransport("test-token")
        failures = (
            TimeoutError("The read operation timed out"),
            http.client.RemoteDisconnected(),
        )
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                with patch("overflow_watcher.github_api.urllib.request.urlopen", self._fail(failure)):
                    items, error = fetch_collection(transport, RUNNERS, "runners")
                    decision = assess_repo(transport, REPO, NOW)
                self.assertIsNone(items)
                self.assertEqual(error, "http-599")
                self.assertTrue(decision.uncertain)
                self.assertEqual(decision.reason, "http-599")
                self.assertEqual(decision.jobs, ())


if __name__ == "__main__":
    unittest.main()
