# SPDX-License-Identifier: MPL-2.0
"""In-process EC2, GitHub, and SSM stand-ins. No network."""

from __future__ import annotations

from botocore.exceptions import ClientError

from overflow_watcher.types import (
    AmbiguousLaunch,
    CancelUnavailable,
    CapacityRefused,
    Decision,
    InstanceView,
)


class FakeEc2:
    def __init__(self) -> None:
        self.by_token: dict[str, str] = {}
        self.calls: list[str] = []
        self.quota = False
        self.ambiguous = False
        self.views: dict[str, InstanceView] = {}
        self.tagged: list[str] = []
        self.list_fails = False
        self.terminate_calls: list[list[str]] = []
        self.index = 0
        self._seq = 0
        self.last_params: dict | None = None

    def run_instances(self, token: str, params: dict) -> str:
        self.last_params = params
        self.calls.append(token)
        if self.ambiguous:
            raise AmbiguousLaunch("timeout")
        if token in self.by_token:
            return self.by_token[token]
        if self.quota:
            raise CapacityRefused("VcpuLimitExceeded")
        self._seq += 1
        instance_id = f"i-{self._seq}"
        self.by_token[token] = instance_id
        self.views[instance_id] = InstanceView(instance_id, "running", True, False)
        if instance_id not in self.tagged:
            self.tagged.append(instance_id)
        return instance_id

    def describe_instances(self, ids: list[str]) -> dict[str, InstanceView]:
        return {
            instance_id: self.views.get(
                instance_id, InstanceView(instance_id, None, False, True)
            )
            for instance_id in ids
        }

    def list_tagged_ids(self) -> list[str] | None:
        if self.list_fails:
            return None
        return list(self.tagged)

    def index_count(self) -> int:
        return self.index

    def terminate_instances(self, InstanceIds: list[str]) -> None:
        self.terminate_calls.append(list(InstanceIds))
        for instance_id in InstanceIds:
            current = self.views.get(instance_id)
            has_tag = True if current is None else current.has_tag
            self.views[instance_id] = InstanceView(instance_id, "terminated", has_tag, False)


class FakeGitHub:
    def __init__(self) -> None:
        self.decision = Decision(False, "assessed", ())
        self.cancel_calls: list[tuple[str, str, str]] = []
        self.cancel_error: str | None = None
        self.completed: set[str] = set()
        self.ambiguous_completion = False
        self.mint_calls: list[dict] = []
        self.mint_error: str | None = None
        self.mint_secret = "jit-secret-test"
        self.mint_runner_id: int | None = 4242
        self.runner_gets: list[tuple] = []
        self.runner_deletes: list[tuple] = []
        # Default busy so an unexpected reap does not terminate a runner under test.
        self.runner_get: tuple[int | None, bool | None] = (200, True)
        self.runner_by_id: dict[int, tuple[int | None, bool | None]] = {}
        self.delete_status: int | None = 204
        self.delete_by_id: dict[int, int | None] = {}
        self.fail_get = False
        self.variables: list[tuple[str, str, str, str]] = []

    def assess(self, repo, now: int) -> Decision:
        del repo, now
        return self.decision

    def set_actions_variable(self, owner: str, repo: str, name: str, value: str) -> str | None:
        self.variables.append((owner, repo, name, value))
        return None

    def cancel_workflow_run(self, owner: str, repo: str, run_id: str) -> str:
        self.cancel_calls.append((owner, repo, run_id))
        if self.cancel_error:
            raise CancelUnavailable(self.cancel_error)
        return "requested"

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
    ) -> dict | None:
        self.mint_calls.append(
            {
                "owner": owner,
                "repo": repo,
                "installation": installation,
                "runner_name": runner_name,
                "labels": tuple(labels),
                "runner_group_id": runner_group_id,
                "now": now,
            }
        )
        if self.mint_error:
            return None
        minted: dict = {"encoded_jit_config": self.mint_secret}
        if self.mint_runner_id is not None:
            minted["github_runner_id"] = self.mint_runner_id
        return minted

    def get_runner(self, owner: str, repo: str, runner_id: int) -> tuple[int | None, bool | None]:
        self.runner_gets.append((owner, repo, runner_id))
        if self.fail_get:
            raise RuntimeError("github read failed")
        if runner_id in self.runner_by_id:
            return self.runner_by_id[runner_id]
        return self.runner_get

    def delete_runner(self, owner: str, repo: str, runner_id: int) -> int | None:
        self.runner_deletes.append((owner, repo, runner_id))
        if runner_id in self.delete_by_id:
            return self.delete_by_id[runner_id]
        return self.delete_status

    def workflow_completed(self, owner: str, repo: str, run_id: str) -> bool | None:
        del owner, repo
        if self.ambiguous_completion:
            return None
        return run_id in self.completed


def _client_error(code: str, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


class FakeSsm:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.puts: list[str] = []
        self.deletes: list[str] = []
        self.fail_put = False
        self.fail_code = "ServiceUnavailable"

    def put_parameter(self, **kwargs) -> dict:
        name = kwargs["Name"]
        self.puts.append(name)
        if self.fail_put:
            raise _client_error(self.fail_code, "PutParameter")
        if name in self.values and not kwargs.get("Overwrite", False):
            raise _client_error("ParameterAlreadyExists", "PutParameter")
        self.values[name] = kwargs["Value"]
        return {}

    def delete_parameter(self, **kwargs) -> dict:
        name = kwargs["Name"]
        self.deletes.append(name)
        if name not in self.values:
            raise _client_error("ParameterNotFound", "DeleteParameter")
        del self.values[name]
        return {}
