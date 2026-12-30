import subprocess
from ipaddress import IPv4Address
from pathlib import Path
from threading import Barrier, Event, Lock
from typing import Any
from unittest.mock import patch

import pandas as pd
import pytest
from typer.testing import CliRunner

from fix_it_py.cli import app
from fix_it_py.modules.excel_loader import Finding, VulnEngine
from fix_it_py.modules.join_data import Remediation
from fix_it_py.modules.models import FixType, RiskLevel, Severity
from fix_it_py.modules.network_config import load_network_config
from fix_it_py.modules.remediator import (
    CommandActionResult,
    CommandScriptResponse,
    HiveName,
    HostProgressEvent,
    RegistryActionResult,
    RegistryBatchSummary,
    RegistryScriptResponse,
    run_remediations,
)
from fix_it_py.modules.rules_loader import CommandFix, Fix, RegistryFix, Rule
from fix_it_py.modules.services import (
    FindingFilterCriteria,
    build_remediation_plan,
    compute_export_summary,
    execute_remediation_plan,
)

runner = CliRunner()


def _make_finding(
    stig_id: str, hostname: str, ip: str, plugin_id: int = 1001
) -> Finding:
    return Finding(
        plugin_id=plugin_id,
        plugin_name=f"noCCE:{stig_id} - Rule Title:SV-1_rule:WIN11_STIG:1",
        rule_title="Rule Title",
        stig_id=stig_id,
        rule_id="SV-1_rule",
        stig_name="WIN11_STIG",
        severity=Severity.high,
        ip=IPv4Address(ip),
        netbios=hostname,
        hostname=hostname,
    )


def test_load_network_config_reads_execution_workers_and_timeout(
    tmp_path: Path,
) -> None:
    cfg_file = tmp_path / "fix-it.kdl"
    cfg_file.write_text(
        """
        vpn_subnets {
            subnet "10.240.0.0/16" label="Corp VPN"
        }
        execution {
            max_workers 16
            host_timeout 120
        }
        """,
        encoding="utf-8",
    )
    cfg = load_network_config(cfg_file)
    assert cfg.max_workers == 16
    assert cfg.host_timeout == 120

    bad_cfg = tmp_path / "bad.kdl"
    bad_cfg.write_text("execution { max_workers 0 }\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_workers"):
        load_network_config(bad_cfg)


def test_run_remediations_executes_hosts_concurrently_and_emits_progress() -> None:
    rule = Rule(
        id="WN11-PAR-01",
        name="Parallel HKLM Rule",
        severity=Severity.high,
        fix=Fix(
            risk="low",
            registry=RegistryFix(
                hive="HKLM",
                path=r"SOFTWARE\Policies\Parallel",
                value_name="Enabled",
                value=1,
                value_type="DWord",
            ),
        ),
    )
    hosts = ["HOST01", "HOST02", "HOST03", "HOST04"]
    rem = Remediation(
        rule=rule,
        findings=tuple(
            _make_finding("WN11-PAR-01", h, f"10.0.0.{i + 1}")
            for i, h in enumerate(hosts)
        ),
    )

    barrier = Barrier(parties=4, timeout=5.0)
    lock = Lock()
    active = 0
    peak_concurrency = 0

    def _fake_invoke_registry(
        hive: HiveName,
        payload: dict[str, Any],
        **_: Any,
    ) -> RegistryScriptResponse:
        nonlocal active, peak_concurrency
        comp = payload["targets"][0]["computers"][0]
        with lock:
            active += 1
            peak_concurrency = max(peak_concurrency, active)
        try:
            barrier.wait()
        finally:
            with lock:
                active -= 1

        return RegistryScriptResponse(
            hive=hive,
            ok=True,
            error=None,
            summary=RegistryBatchSummary(
                total=1, succeeded=1, failed=0, unreachable=0, skipped=0
            ),
            results=[
                RegistryActionResult(
                    rule_id="WN11-PAR-01",
                    requested_computer=comp,
                    computer=comp,
                    hive=hive,
                    sid=None,
                    sub_path=r"SOFTWARE\Policies\Parallel",
                    value_name="Enabled",
                    property_type="DWord",
                    value=1,
                    status="success",
                    error=None,
                )
            ],
        )

    events: list[HostProgressEvent] = []
    with patch(
        "fix_it_py.modules.remediator.invoke_registry_script",
        side_effect=_fake_invoke_registry,
    ):
        res = run_remediations(
            [rem],
            max_workers=4,
            on_host_complete=events.append,
        )

    assert peak_concurrency == 4
    assert res.summary.total == 4
    assert res.summary.succeeded == 4
    assert [r.requested_computer for r in res.all_results] == hosts
    assert len(events) == 4
    assert [e.completed_hosts for e in events] == [1, 2, 3, 4]
    assert {e.computer for e in events} == set(hosts)


def test_run_remediations_isolates_timeout_and_honors_cancel_event() -> None:
    rule = Rule(
        id="WN11-CMD-99",
        name="Command Rule",
        severity=Severity.medium,
        fix=Fix(
            risk="medium",
            command=[
                CommandFix(cmd="step-one"),
                CommandFix(cmd="step-two"),
            ],
        ),
    )
    rem = Remediation(
        rule=rule,
        findings=(
            _make_finding("WN11-CMD-99", "HOST_OK", "10.0.0.10"),
            _make_finding("WN11-CMD-99", "HOST_TIMEOUT", "10.0.0.11"),
        ),
    )

    def _fake_cmd(payload: dict[str, Any], **_: Any) -> CommandScriptResponse:
        comp = payload["targets"][0]["computers"][0]
        if comp == "HOST_TIMEOUT":
            raise subprocess.TimeoutExpired(cmd="powershell.exe", timeout=5)
        return CommandScriptResponse(
            ok=True,
            error=None,
            summary=RegistryBatchSummary(
                total=2, succeeded=2, failed=0, unreachable=0, skipped=0
            ),
            results=[
                CommandActionResult(
                    rule_id="WN11-CMD-99",
                    requested_computer=comp,
                    computer=comp,
                    step_index=idx,
                    command=f"step-{idx}",
                    exit_code=0,
                    output="ok",
                    status="success",
                    error=None,
                )
                for idx in (1, 2)
            ],
        )

    with patch(
        "fix_it_py.modules.remediator.invoke_command_script",
        side_effect=_fake_cmd,
    ):
        res = run_remediations([rem], max_workers=2, timeout=5)

    assert res.summary.total == 4
    assert res.summary.succeeded == 2
    assert res.summary.failed == 2
    by_host = {(r.requested_computer, r.step_index): r for r in res.all_command_results}
    assert by_host[("HOST_OK", 1)].status == "success"
    assert by_host[("HOST_TIMEOUT", 1)].status == "connection_error"
    assert "timed out" in (by_host[("HOST_TIMEOUT", 1)].error or "")

    cancel = Event()
    cancel.set()
    cancelled_res = run_remediations([rem], max_workers=1, cancel_event=cancel)
    assert cancelled_res.summary.skipped == 4
    assert all(r.status == "skipped" for r in cancelled_res.all_command_results)


def test_services_workflow_and_cli_workers_flag(tmp_path: Path) -> None:
    rules_file = tmp_path / "rules.kdl"
    rules_file.write_text(
        """
        rules {
            rule id="WN11-SVC-01" {
                name "Service Layer Rule"
                severity "high"
                fix {
                    risk "low"
                    registry {
                        hive "HKLM"
                        path #"SOFTWARE\\Policies\\Svc"#
                        value_name "Val"
                        value 1
                        value_type "DWord"
                    }
                }
                references { plugin_id 5001 }
            }
        }
        """,
        encoding="utf-8",
    )

    export_csv = tmp_path / "acas.csv"
    pd.DataFrame(
        [
            {
                "Plugin": 5001,
                "Plugin Name": "noCCE:WN11-SVC-01 - Svc Finding:SV-5_rule:WIN11_STIG:1",
                "Severity": "High",
                "IP Address": "164.251.130.10",
                "NetBIOS Name": r"CORP\VPNHOST01",
            },
            {
                "Plugin": 5001,
                "Plugin Name": "noCCE:WN11-SVC-01 - Svc Finding:SV-5_rule:WIN11_STIG:1",
                "Severity": "High",
                "IP Address": "10.20.30.40",
                "NetBIOS Name": r"CORP\LANHOST02",
            },
        ]
    ).to_csv(export_csv, index=False)

    net_cfg = load_network_config()
    summary = compute_export_summary(export_csv, rules_path=rules_file, net_cfg=net_cfg)
    assert summary.total_findings == 2
    assert summary.fixable_findings == 2
    assert summary.vpn_findings_count == 1
    assert summary.vpn_hosts_count == 1

    criteria = FindingFilterCriteria(risk=RiskLevel.low, fix_type=FixType.registry)
    plan_bundle = build_remediation_plan(
        export_csv, criteria, rules_path=rules_file, net_cfg=net_cfg
    )
    assert plan_bundle.target_hosts == ["LANHOST02", "VPNHOST01"]

    def _one_ok_one_timeout(
        hive: HiveName, payload: dict[str, Any], **_: Any
    ) -> RegistryScriptResponse:
        comp = payload["targets"][0]["computers"][0]
        if comp == "VPNHOST01":
            raise subprocess.TimeoutExpired(cmd="powershell.exe", timeout=10)
        return RegistryScriptResponse(
            hive=hive,
            ok=True,
            error=None,
            summary=RegistryBatchSummary(
                total=1, succeeded=1, failed=0, unreachable=0, skipped=0
            ),
            results=[
                RegistryActionResult(
                    rule_id="WN11-SVC-01",
                    requested_computer=comp,
                    computer=comp,
                    hive=hive,
                    sid=None,
                    sub_path=r"SOFTWARE\Policies\Svc",
                    value_name="Val",
                    property_type="DWord",
                    value=1,
                    status="success",
                    error=None,
                )
            ],
        )

    log_dir = tmp_path / "logs"
    with patch(
        "fix_it_py.modules.remediator.invoke_registry_script",
        side_effect=_one_ok_one_timeout,
    ):
        exec_bundle = execute_remediation_plan(
            export_csv,
            plan_bundle.match,
            net_cfg=net_cfg,
            criteria=criteria,
            max_workers=2,
            timeout=10,
            log_dir=log_dir,
        )

    assert exec_bundle.run_result.summary.succeeded == 1
    assert exec_bundle.run_result.summary.failed == 1
    assert exec_bundle.artifacts is not None
    assert exec_bundle.artifacts.retry_csv is not None

    retry_findings = VulnEngine(exec_bundle.artifacts.retry_csv).get_all()
    assert len(retry_findings) == 1
    assert retry_findings[0].hostname == "VPNHOST01"

    with patch(
        "fix_it_py.modules.remediator.invoke_registry_script",
        side_effect=_one_ok_one_timeout,
    ):
        cli_res = runner.invoke(
            app,
            [
                "fix",
                str(export_csv),
                "--rules",
                str(rules_file),
                "--workers",
                "4",
                "--timeout",
                "15",
                "--no-log",
                "--yes",
            ],
        )
    assert cli_res.exit_code == 0
    assert "Parallel workers: 2" in cli_res.stdout
    assert "succeeded=1" in cli_res.stdout
    assert "failed=1" in cli_res.stdout
