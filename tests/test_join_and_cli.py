from ipaddress import IPv4Address
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import pytest
from typer.testing import CliRunner

from fix_it_py.cli import app
from fix_it_py.modules.excel_loader import Finding
from fix_it_py.modules.join_data import match_findings
from fix_it_py.modules.models import Severity
from fix_it_py.modules.remediator import (
    CommandActionResult,
    CommandScriptResponse,
    RegistryActionResult,
    RegistryBatchSummary,
    RegistryScriptResponse,
    run_remediations,
)
from fix_it_py.modules.rules_loader import RuleEngine

runner = CliRunner()


@pytest.fixture
def sample_rules_file(tmp_path: Path) -> Path:
    kdl = tmp_path / "rules.kdl"
    kdl.write_text(
        """
        rules {
            rule id="WIN11-01" {
                name "HKCU Fix"
                severity "high"
                fix {
                    risk "low"
                    registry {
                        hive "HKCU"
                        path #"Software\\Policies\\Test"#
                        value_name "SettingA"
                        value 1
                        value_type "DWord"
                    }
                }
                references {
                    plugin_id 1001
                }
            }
            rule id="WIN11-02" {
                name "Command Fix"
                severity "medium"
                fix {
                    risk "medium"
                    command {
                        cmd "gpupdate /force"
                    }
                }
                references {
                    plugin_id 1002
                }
            }
        }
        """,
        encoding="utf-8",
    )
    return kdl


@pytest.fixture
def sample_export_csv(tmp_path: Path) -> Path:
    csv_path = tmp_path / "acas.csv"
    rows = [
        {
            "Plugin": 1001,
            "Plugin Name": "noCCE:WIN11-01 - HKCU Finding:SV-1_rule:WIN11_STIG:1",
            "Severity": "High",
            "IP Address": "10.0.0.10",
            "NetBIOS Name": r"DOM\HOST01",
        },
        {
            "Plugin": 1002,
            "Plugin Name": "noCCE:WIN11-02 - Cmd Finding:SV-2_rule:WIN11_STIG:1",
            "Severity": "Medium",
            "IP Address": "10.0.0.11",
            "NetBIOS Name": None,
        },
        {
            "Plugin": 9999,
            "Plugin Name": "noCCE:WIN11-99 - Unmatched Finding:SV-9_rule:WIN11_STIG:1",
            "Severity": "Low",
            "IP Address": "10.0.0.12",
            "NetBIOS Name": r"DOM\HOST03",
        },
    ]
    pd.DataFrame(rows).to_csv(csv_path, index=False)
    return csv_path


def test_match_findings_hosts_fallback_and_coverage(sample_rules_file: Path) -> None:
    engine = RuleEngine(sample_rules_file)

    empty_match = match_findings([], engine)
    assert empty_match.coverage == 0.0

    findings = [
        Finding(
            plugin_id=999999,
            plugin_name="p",
            rule_title="t",
            stig_id="WIN11-01",
            rule_id="r",
            stig_name="sn",
            severity=Severity.high,
            ip=IPv4Address("10.1.1.5"),
            netbios="",
            hostname="",
        ),
        Finding(
            plugin_id=1001,
            plugin_name="p",
            rule_title="t",
            stig_id="",
            rule_id="r",
            stig_name="sn",
            severity=Severity.high,
            ip=IPv4Address("10.1.1.6"),
            netbios="HOSTB",
            hostname="HOSTB",
        ),
        Finding(
            plugin_id=8888,
            plugin_name="p",
            rule_title="t",
            stig_id="UNMATCHED-STIG",
            rule_id="r",
            stig_name="sn",
            severity=Severity.low,
            ip=IPv4Address("10.1.1.7"),
            netbios="HOSTC",
            hostname="HOSTC",
        ),
    ]

    result = match_findings(findings, engine)
    assert len(result.remediations) == 1
    assert result.remediations[0].rule.id == "WIN11-01"
    assert len(result.unmatched) == 1
    assert result.remediations[0].hosts == ["10.1.1.5", "HOSTB"]
    assert result.coverage == pytest.approx(2 / 3)


def test_run_remediations_executes_registry_and_commands(
    sample_rules_file: Path,
) -> None:
    engine = RuleEngine(sample_rules_file)
    findings = [
        Finding(
            plugin_id=1001,
            plugin_name="p",
            rule_title="t",
            stig_id="WIN11-01",
            rule_id="r",
            stig_name="sn",
            severity=Severity.high,
            ip=IPv4Address("10.0.0.10"),
            netbios="HOST01",
            hostname="HOST01",
        ),
        Finding(
            plugin_id=1002,
            plugin_name="p",
            rule_title="t",
            stig_id="WIN11-02",
            rule_id="r",
            stig_name="sn",
            severity=Severity.medium,
            ip=IPv4Address("10.0.0.11"),
            netbios="HOST02",
            hostname="HOST02",
        ),
    ]
    match = match_findings(findings, engine)

    fake_hkcu = RegistryScriptResponse(
        hive="HKCU",
        ok=True,
        error=None,
        summary=RegistryBatchSummary(
            total=1, succeeded=1, failed=0, unreachable=0, skipped=0
        ),
        results=[
            RegistryActionResult(
                rule_id="WIN11-01",
                requested_computer="HOST01",
                computer="HOST01",
                hive="HKCU",
                sid="S-1-5-21-1-2-3-1001",
                sub_path=r"Software\Policies\Test",
                value_name="SettingA",
                property_type="DWord",
                value=1,
                status="success",
                error=None,
            )
        ],
    )
    fake_cmd = CommandScriptResponse(
        ok=True,
        error=None,
        summary=RegistryBatchSummary(
            total=1, succeeded=1, failed=0, unreachable=0, skipped=0
        ),
        results=[
            CommandActionResult(
                rule_id="WIN11-02",
                requested_computer="HOST02",
                computer="HOST02",
                step_index=1,
                command="gpupdate /force",
                exit_code=0,
                output="Computer Policy update has completed successfully.",
                status="success",
                error=None,
            )
        ],
    )

    with (
        patch(
            "fix_it_py.modules.remediator.invoke_registry_script",
            return_value=fake_hkcu,
        ) as mock_reg,
        patch(
            "fix_it_py.modules.remediator.invoke_command_script",
            return_value=fake_cmd,
        ) as mock_cmd,
    ):
        run_res = run_remediations(match.remediations)

    mock_reg.assert_called_once()
    mock_cmd.assert_called_once()
    assert run_res.hkcu is not None
    assert run_res.hklm is None
    assert run_res.commands is not None
    assert run_res.summary.total == 2
    assert run_res.summary.succeeded == 2
    assert run_res.all_command_results[0].rule_id == "WIN11-02"


def test_cli_summary_plan_and_fix_abort_or_confirm(
    sample_export_csv: Path,
    sample_rules_file: Path,
) -> None:
    summary_res = runner.invoke(
        app, ["summary", str(sample_export_csv), "--rules", str(sample_rules_file)]
    )
    assert summary_res.exit_code == 0
    assert "2 of 3 fixable (67%)" in summary_res.stdout

    abort_res = runner.invoke(
        app,
        ["fix", str(sample_export_csv), "--rules", str(sample_rules_file)],
        input="n\n",
    )
    assert abort_res.exit_code != 0

    fake_hkcu = RegistryScriptResponse(
        hive="HKCU",
        ok=True,
        error=None,
        summary=RegistryBatchSummary(
            total=1, succeeded=1, failed=0, unreachable=0, skipped=0
        ),
        results=[
            RegistryActionResult(
                rule_id="WIN11-01",
                requested_computer="HOST01",
                computer="HOST01",
                hive="HKCU",
                sid="S-1-5-21-1-2-3-1001",
                sub_path=r"Software\Policies\Test",
                value_name="SettingA",
                property_type="DWord",
                value=1,
                status="success",
                error=None,
            )
        ],
    )
    fake_cmd = CommandScriptResponse(
        ok=True,
        error=None,
        summary=RegistryBatchSummary(
            total=1, succeeded=1, failed=0, unreachable=0, skipped=0
        ),
        results=[
            CommandActionResult(
                rule_id="WIN11-02",
                requested_computer="HOST02",
                computer="HOST02",
                step_index=1,
                command="gpupdate /force",
                exit_code=0,
                output=None,
                status="success",
                error=None,
            )
        ],
    )

    with (
        patch(
            "fix_it_py.modules.remediator.invoke_registry_script",
            return_value=fake_hkcu,
        ),
        patch(
            "fix_it_py.modules.remediator.invoke_command_script",
            return_value=fake_cmd,
        ),
    ):
        fix_res = runner.invoke(
            app,
            [
                "fix",
                str(sample_export_csv),
                "--rules",
                str(sample_rules_file),
                "--log-dir",
                str(sample_export_csv.parent / "logs"),
                "--yes",
            ],
        )

    assert fix_res.exit_code == 0
    assert "REGISTRY RESULTS" in fix_res.stdout
    assert "COMMAND RESULTS" in fix_res.stdout
    assert "succeeded=2" in fix_res.stdout
    assert "Audit JSON:" in fix_res.stdout
