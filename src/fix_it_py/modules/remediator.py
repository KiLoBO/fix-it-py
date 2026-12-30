import json
import shutil
import subprocess
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path
from threading import Event
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from fix_it_py.modules.join_data import Remediation
from fix_it_py.modules.network_config import DEFAULT_HOST_TIMEOUT, DEFAULT_MAX_WORKERS

RegistryStatus = Literal[
    "success", "failed", "unreachable", "connection_error", "skipped"
]
HiveName = Literal["HKCU", "HKLM"]


class RegistryActionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str | None = None
    requested_computer: str
    computer: str
    hive: HiveName
    sid: str | None = None
    sub_path: str
    value_name: str
    property_type: Literal[
        "DWord", "QWord", "String", "ExpandString", "MultiString", "Binary"
    ]
    value: Any = None
    status: RegistryStatus
    error: str | None = None


class RegistryBatchSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    succeeded: int
    failed: int
    unreachable: int
    skipped: int


class RegistryScriptResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hive: HiveName
    ok: bool
    error: str | None = None
    summary: RegistryBatchSummary
    results: list[RegistryActionResult]


class CommandActionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str | None = None
    requested_computer: str
    computer: str
    step_index: int
    command: str
    exit_code: int | None = None
    output: str | None = None
    status: RegistryStatus
    error: str | None = None


class CommandScriptResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ok: bool
    error: str | None = None
    summary: RegistryBatchSummary
    results: list[CommandActionResult]


class RemediationRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hkcu: RegistryScriptResponse | None = None
    hklm: RegistryScriptResponse | None = None
    commands: CommandScriptResponse | None = None

    @property
    def all_results(self) -> list[RegistryActionResult]:
        items: list[RegistryActionResult] = []
        if self.hkcu:
            items.extend(self.hkcu.results)
        if self.hklm:
            items.extend(self.hklm.results)
        return items

    @property
    def all_command_results(self) -> list[CommandActionResult]:
        if self.commands:
            return list(self.commands.results)
        return []

    @property
    def summary(self) -> RegistryBatchSummary:
        responses = [r for r in (self.hkcu, self.hklm, self.commands) if r is not None]
        return RegistryBatchSummary(
            total=sum(r.summary.total for r in responses),
            succeeded=sum(r.summary.succeeded for r in responses),
            failed=sum(r.summary.failed for r in responses),
            unreachable=sum(r.summary.unreachable for r in responses),
            skipped=sum(r.summary.skipped for r in responses),
        )


def get_ps_script_path(hive: HiveName) -> Path:
    script_name = "hkcu_reg.ps1" if hive == "HKCU" else "hklm_reg.ps1"
    return Path(str(files("fix_it_py").joinpath("ps_scripts").joinpath(script_name)))


def get_cmd_script_path() -> Path:
    return Path(str(files("fix_it_py").joinpath("ps_scripts").joinpath("run_cmd.ps1")))


def build_hive_payload(
    remediations: Iterable[Remediation], hive: HiveName
) -> dict[str, Any]:
    """Build a JSON payload grouping settings per unique host set for a given hive."""
    host_to_settings: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_per_host: dict[str, set[tuple[str, str, str]]] = defaultdict(set)

    for rem in remediations:
        for reg in rem.rule.fix.registry:
            if reg.hive != hive:
                continue

            setting = {
                "rule_id": rem.rule.id,
                "sub_path": reg.path,
                "value_name": reg.value_name,
                "value": reg.value,
                "property_type": reg.value_type,
            }
            dedup_key = (rem.rule.id.upper(), reg.path.lower(), reg.value_name.lower())

            for host in rem.hosts:
                if dedup_key not in seen_per_host[host]:
                    seen_per_host[host].add(dedup_key)
                    host_to_settings[host].append(setting)

    targets = [
        {"computers": [host], "settings": settings}
        for host, settings in sorted(host_to_settings.items())
    ]
    return {"targets": targets}


def build_command_payload(remediations: Iterable[Remediation]) -> dict[str, Any]:
    """Build a JSON payload grouping ordered command steps per target host."""
    host_to_commands: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_per_host: dict[str, set[tuple[str, int, str]]] = defaultdict(set)

    for rem in remediations:
        for step_index, cmd_fix in enumerate(rem.rule.fix.command, start=1):
            cmd_entry = {
                "rule_id": rem.rule.id,
                "step_index": step_index,
                "cmd": cmd_fix.cmd,
            }
            dedup_key = (rem.rule.id.upper(), step_index, cmd_fix.cmd)

            for host in rem.hosts:
                if dedup_key not in seen_per_host[host]:
                    seen_per_host[host].add(dedup_key)
                    host_to_commands[host].append(cmd_entry)

    targets = [
        {"computers": [host], "commands": commands}
        for host, commands in sorted(host_to_commands.items())
    ]
    return {"targets": targets}


def invoke_registry_script(
    hive: HiveName,
    payload: dict[str, Any],
    *,
    powershell_exe: str | None = None,
    script_path: Path | None = None,
    timeout: int | None = 300,
) -> RegistryScriptResponse:
    """Invoke hkcu_reg.ps1 or hklm_reg.ps1 with a JSON payload over stdin."""
    exe = powershell_exe or shutil.which("powershell.exe") or shutil.which("pwsh")
    if not exe:
        raise RuntimeError(
            "PowerShell executable ('powershell.exe' or 'pwsh') was not found on PATH."
        )

    resolved_script = script_path or get_ps_script_path(hive)
    if not resolved_script.is_file():
        raise FileNotFoundError(
            f"PowerShell remediation script not found: {resolved_script}"
        )

    cmd = [
        exe,
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(resolved_script),
        "-UseStdin",
    ]

    proc = subprocess.run(
        cmd,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
        check=False,
    )

    stdout = proc.stdout.strip()
    if not stdout:
        stderr = proc.stderr.strip()
        raise RuntimeError(
            f"{resolved_script.name} exited with code {proc.returncode} and produced no JSON output."
            + (f" Stderr: {stderr}" if stderr else "")
        )

    response = RegistryScriptResponse.model_validate_json(stdout)
    if not response.ok and response.error:
        raise RuntimeError(f"{resolved_script.name} error: {response.error}")

    return response


def invoke_command_script(
    payload: dict[str, Any],
    *,
    powershell_exe: str | None = None,
    script_path: Path | None = None,
    timeout: int | None = 300,
) -> CommandScriptResponse:
    """Invoke run_cmd.ps1 with a JSON payload over stdin."""
    exe = powershell_exe or shutil.which("powershell.exe") or shutil.which("pwsh")
    if not exe:
        raise RuntimeError(
            "PowerShell executable ('powershell.exe' or 'pwsh') was not found on PATH."
        )

    resolved_script = script_path or get_cmd_script_path()
    if not resolved_script.is_file():
        raise FileNotFoundError(
            f"PowerShell command remediation script not found: {resolved_script}"
        )

    cmd = [
        exe,
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(resolved_script),
        "-UseStdin",
    ]

    proc = subprocess.run(
        cmd,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
        check=False,
    )

    stdout = proc.stdout.strip()
    if not stdout:
        stderr = proc.stderr.strip()
        raise RuntimeError(
            f"{resolved_script.name} exited with code {proc.returncode} and produced no JSON output."
            + (f" Stderr: {stderr}" if stderr else "")
        )

    response = CommandScriptResponse.model_validate_json(stdout)
    if not response.ok and response.error:
        raise RuntimeError(f"{resolved_script.name} error: {response.error}")

    return response


def run_remediations(
    remediations: Iterable[Remediation],
    *,
    powershell_exe: str | None = None,
    timeout: int | None = DEFAULT_HOST_TIMEOUT,
    max_workers: int = DEFAULT_MAX_WORKERS,
    on_host_complete: Callable[["HostProgressEvent"], None] | None = None,
    cancel_event: Event | None = None,
) -> RemediationRunResult:
    """Execute registry (HKCU and HKLM) and command remediations concurrently across hosts."""
    if max_workers < 1:
        raise ValueError(f"max_workers must be >= 1, got {max_workers}")

    rem_list = list(remediations)
    host_plans = _build_host_work_plans(rem_list)
    if not host_plans:
        return RemediationRunResult()

    total_hosts = len(host_plans)
    effective_workers = min(max_workers, total_hosts)

    hkcu_results: list[RegistryActionResult] = []
    hklm_results: list[RegistryActionResult] = []
    cmd_results: list[CommandActionResult] = []
    completed_hosts = 0

    def _record_outcome(outcome: _HostExecutionOutcome) -> None:
        nonlocal completed_hosts
        completed_hosts += 1
        hkcu_results.extend(outcome.hkcu)
        hklm_results.extend(outcome.hklm)
        cmd_results.extend(outcome.commands)

        if on_host_complete is not None:
            host_statuses = [
                *(r.status for r in outcome.hkcu),
                *(r.status for r in outcome.hklm),
                *(r.status for r in outcome.commands),
            ]
            summary = _summarize_statuses(host_statuses)
            on_host_complete(
                HostProgressEvent(
                    computer=outcome.computer,
                    completed_hosts=completed_hosts,
                    total_hosts=total_hosts,
                    succeeded=summary.succeeded,
                    failed=summary.failed,
                    unreachable=summary.unreachable,
                    skipped=summary.skipped,
                )
            )

    if effective_workers == 1:
        for plan in host_plans:
            outcome = _execute_host_plan(
                plan,
                powershell_exe=powershell_exe,
                timeout=timeout,
                cancel_event=cancel_event,
            )
            _record_outcome(outcome)
    else:
        with ThreadPoolExecutor(max_workers=effective_workers) as executor:
            futures = [
                executor.submit(
                    _execute_host_plan,
                    plan,
                    powershell_exe=powershell_exe,
                    timeout=timeout,
                    cancel_event=cancel_event,
                )
                for plan in host_plans
            ]
            for future in as_completed(futures):
                _record_outcome(future.result())

    host_order = {plan.computer: idx for idx, plan in enumerate(host_plans)}
    hkcu_results.sort(key=lambda r: host_order.get(r.requested_computer, 0))
    hklm_results.sort(key=lambda r: host_order.get(r.requested_computer, 0))
    cmd_results.sort(key=lambda r: host_order.get(r.requested_computer, 0))

    has_hkcu = any(plan.hkcu_settings for plan in host_plans)
    has_hklm = any(plan.hklm_settings for plan in host_plans)
    has_cmds = any(plan.commands for plan in host_plans)

    return RemediationRunResult(
        hkcu=_build_registry_response("HKCU", hkcu_results) if has_hkcu else None,
        hklm=_build_registry_response("HKLM", hklm_results) if has_hklm else None,
        commands=_build_command_response(cmd_results) if has_cmds else None,
    )


@dataclass(frozen=True)
class HostProgressEvent:
    """Progress snapshot emitted as each target host finishes remediation."""

    computer: str
    completed_hosts: int
    total_hosts: int
    succeeded: int
    failed: int
    unreachable: int
    skipped: int


@dataclass(frozen=True)
class _HostWorkPlan:
    computer: str
    hkcu_settings: list[dict[str, Any]] = field(default_factory=list)
    hklm_settings: list[dict[str, Any]] = field(default_factory=list)
    commands: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class _HostExecutionOutcome:
    computer: str
    hkcu: list[RegistryActionResult]
    hklm: list[RegistryActionResult]
    commands: list[CommandActionResult]


def _build_host_work_plans(remediations: Sequence[Remediation]) -> list[_HostWorkPlan]:
    hkcu_payload = build_hive_payload(remediations, "HKCU")
    hklm_payload = build_hive_payload(remediations, "HKLM")
    cmd_payload = build_command_payload(remediations)

    hkcu_by_host = {
        t["computers"][0]: list(t["settings"]) for t in hkcu_payload["targets"]
    }
    hklm_by_host = {
        t["computers"][0]: list(t["settings"]) for t in hklm_payload["targets"]
    }
    cmd_by_host = {
        t["computers"][0]: list(t["commands"]) for t in cmd_payload["targets"]
    }

    all_hosts = sorted(set(hkcu_by_host) | set(hklm_by_host) | set(cmd_by_host))
    return [
        _HostWorkPlan(
            computer=host,
            hkcu_settings=hkcu_by_host.get(host, []),
            hklm_settings=hklm_by_host.get(host, []),
            commands=cmd_by_host.get(host, []),
        )
        for host in all_hosts
    ]


def _fallback_registry_results(
    computer: str,
    hive: HiveName,
    settings: Sequence[dict[str, Any]],
    *,
    status: RegistryStatus,
    error: str,
) -> list[RegistryActionResult]:
    return [
        RegistryActionResult(
            rule_id=s.get("rule_id"),
            requested_computer=computer,
            computer=computer,
            hive=hive,
            sid=None,
            sub_path=s["sub_path"],
            value_name=s["value_name"],
            property_type=s["property_type"],
            value=s.get("value"),
            status=status,
            error=error,
        )
        for s in settings
    ]


def _fallback_command_results(
    computer: str,
    commands: Sequence[dict[str, Any]],
    *,
    status: RegistryStatus,
    error: str,
) -> list[CommandActionResult]:
    return [
        CommandActionResult(
            rule_id=c.get("rule_id"),
            requested_computer=computer,
            computer=computer,
            step_index=int(c["step_index"]),
            command=c["cmd"],
            exit_code=None,
            output=None,
            status=status,
            error=error,
        )
        for c in commands
    ]


def _execute_host_plan(
    plan: _HostWorkPlan,
    *,
    powershell_exe: str | None,
    timeout: int | None,
    cancel_event: Event | None,
) -> _HostExecutionOutcome:
    if cancel_event is not None and cancel_event.is_set():
        cancel_msg = "Remediation cancelled before host execution started."
        return _HostExecutionOutcome(
            computer=plan.computer,
            hkcu=_fallback_registry_results(
                plan.computer,
                "HKCU",
                plan.hkcu_settings,
                status="skipped",
                error=cancel_msg,
            ),
            hklm=_fallback_registry_results(
                plan.computer,
                "HKLM",
                plan.hklm_settings,
                status="skipped",
                error=cancel_msg,
            ),
            commands=_fallback_command_results(
                plan.computer,
                plan.commands,
                status="skipped",
                error=cancel_msg,
            ),
        )

    hkcu_res: list[RegistryActionResult] = []
    hklm_res: list[RegistryActionResult] = []
    cmd_res: list[CommandActionResult] = []

    if plan.hkcu_settings:
        payload = {
            "targets": [{"computers": [plan.computer], "settings": plan.hkcu_settings}]
        }
        try:
            resp = invoke_registry_script(
                "HKCU",
                payload,
                powershell_exe=powershell_exe,
                timeout=timeout,
            )
            hkcu_res.extend(resp.results)
        except subprocess.TimeoutExpired:
            hkcu_res.extend(
                _fallback_registry_results(
                    plan.computer,
                    "HKCU",
                    plan.hkcu_settings,
                    status="connection_error",
                    error=f"HKCU script timed out after {timeout}s on '{plan.computer}'.",
                )
            )
        except Exception as exc:  # noqa: BLE001
            hkcu_res.extend(
                _fallback_registry_results(
                    plan.computer,
                    "HKCU",
                    plan.hkcu_settings,
                    status="connection_error",
                    error=str(exc),
                )
            )

    if plan.hklm_settings:
        payload = {
            "targets": [{"computers": [plan.computer], "settings": plan.hklm_settings}]
        }
        try:
            resp = invoke_registry_script(
                "HKLM",
                payload,
                powershell_exe=powershell_exe,
                timeout=timeout,
            )
            hklm_res.extend(resp.results)
        except subprocess.TimeoutExpired:
            hklm_res.extend(
                _fallback_registry_results(
                    plan.computer,
                    "HKLM",
                    plan.hklm_settings,
                    status="connection_error",
                    error=f"HKLM script timed out after {timeout}s on '{plan.computer}'.",
                )
            )
        except Exception as exc:  # noqa: BLE001
            hklm_res.extend(
                _fallback_registry_results(
                    plan.computer,
                    "HKLM",
                    plan.hklm_settings,
                    status="connection_error",
                    error=str(exc),
                )
            )

    if plan.commands:
        payload = {
            "targets": [{"computers": [plan.computer], "commands": plan.commands}]
        }
        try:
            cmd_resp = invoke_command_script(
                payload,
                powershell_exe=powershell_exe,
                timeout=timeout,
            )
            cmd_res.extend(cmd_resp.results)
        except subprocess.TimeoutExpired:
            cmd_res.extend(
                _fallback_command_results(
                    plan.computer,
                    plan.commands,
                    status="connection_error",
                    error=f"Command script timed out after {timeout}s on '{plan.computer}'.",
                )
            )
        except Exception as exc:  # noqa: BLE001
            cmd_res.extend(
                _fallback_command_results(
                    plan.computer,
                    plan.commands,
                    status="connection_error",
                    error=str(exc),
                )
            )

    return _HostExecutionOutcome(
        computer=plan.computer,
        hkcu=hkcu_res,
        hklm=hklm_res,
        commands=cmd_res,
    )


def _summarize_statuses(statuses: Sequence[RegistryStatus]) -> RegistryBatchSummary:
    succeeded = sum(1 for s in statuses if s == "success")
    failed = sum(1 for s in statuses if s in ("failed", "connection_error"))
    unreachable = sum(1 for s in statuses if s == "unreachable")
    skipped = sum(1 for s in statuses if s == "skipped")
    return RegistryBatchSummary(
        total=len(statuses),
        succeeded=succeeded,
        failed=failed,
        unreachable=unreachable,
        skipped=skipped,
    )


def _build_registry_response(
    hive: HiveName,
    results: list[RegistryActionResult],
) -> RegistryScriptResponse:
    summary = _summarize_statuses([r.status for r in results])
    return RegistryScriptResponse(
        hive=hive,
        ok=(summary.failed == 0 and summary.unreachable == 0),
        error=None,
        summary=summary,
        results=results,
    )


def _build_command_response(
    results: list[CommandActionResult],
) -> CommandScriptResponse:
    summary = _summarize_statuses([r.status for r in results])
    return CommandScriptResponse(
        ok=(summary.failed == 0 and summary.unreachable == 0),
        error=None,
        summary=summary,
        results=results,
    )
