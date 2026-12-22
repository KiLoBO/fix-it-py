import json
import shutil
import subprocess
from collections import defaultdict
from collections.abc import Iterable
from importlib.resources import files
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from fix_it_py.modules.join_data import Remediation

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
    timeout: int | None = 300,
) -> RemediationRunResult:
    """Execute all registry (HKCU and HKLM) and command remediations."""
    rem_list = list(remediations)

    hkcu_payload = build_hive_payload(rem_list, "HKCU")
    hklm_payload = build_hive_payload(rem_list, "HKLM")
    cmd_payload = build_command_payload(rem_list)

    hkcu_resp: RegistryScriptResponse | None = None
    hklm_resp: RegistryScriptResponse | None = None
    cmd_resp: CommandScriptResponse | None = None

    if hkcu_payload["targets"]:
        hkcu_resp = invoke_registry_script(
            "HKCU",
            hkcu_payload,
            powershell_exe=powershell_exe,
            timeout=timeout,
        )

    if hklm_payload["targets"]:
        hklm_resp = invoke_registry_script(
            "HKLM",
            hklm_payload,
            powershell_exe=powershell_exe,
            timeout=timeout,
        )

    if cmd_payload["targets"]:
        cmd_resp = invoke_command_script(
            cmd_payload,
            powershell_exe=powershell_exe,
            timeout=timeout,
        )

    return RemediationRunResult(
        hkcu=hkcu_resp,
        hklm=hklm_resp,
        commands=cmd_resp,
    )
