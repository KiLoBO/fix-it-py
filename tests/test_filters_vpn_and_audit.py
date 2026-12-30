import json
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import pytest
from typer.testing import CliRunner

from fix_it_py.cli import app
from fix_it_py.modules.audit_log import write_audit_artifacts
from fix_it_py.modules.excel_loader import VulnEngine
from fix_it_py.modules.join_data import filter_match_result, match_findings
from fix_it_py.modules.models import FixType, RiskLevel
from fix_it_py.modules.network_config import load_network_config
from fix_it_py.modules.remediator import (
    CommandActionResult,
    CommandScriptResponse,
    RegistryActionResult,
    RegistryBatchSummary,
    RegistryScriptResponse,
    RemediationRunResult,
)
from fix_it_py.modules.rules_loader import RuleEngine

runner = CliRunner()


@pytest.fixture
def vpn_rules_file(tmp_path: Path) -> Path:
    kdl = tmp_path / "rules.kdl"
    kdl.write_text(
        """
        rules {
            rule id="WN11-00-000010" {
                name "Low Risk Registry Fix"
                severity "high"
                fix {
                    risk "low"
                    registry {
                        hive "HKCU"
                        path #"Software\\Policies\\Test"#
                        value_name "EnableThing"
                        value 1
                        value_type "DWord"
                    }
                }
                references {
                    plugin_id 2001
                }
            }
            rule id="WN11-00-000020" {
                name "High Risk Command Fix"
                severity "medium"
                fix {
                    risk "high"
                    command {
                        cmd "gpupdate /force"
                    }
                }
                references {
                    plugin_id 2002
                }
            }
        }
        """,
        encoding="utf-8",
    )
    return kdl


@pytest.fixture
def vpn_export_csv(tmp_path: Path) -> Path:
    csv_path = tmp_path / "acas.csv"
    rows = [
        {
            "Plugin": 2001,
            "Plugin Name": "noCCE:WN11-00-000010 - Low Risk Registry Fix:SV-1_rule:Microsoft_Windows_11_STIG:1",
            "Severity": "High",
            "IP Address": "10.240.15.20",
            "NetBIOS Name": r"CORP\LAPTOP01",
            "MAC Address": "00:11:22:33:44:55",
        },
        {
            "Plugin": 2001,
            "Plugin Name": "noCCE:WN11-00-000010 - Low Risk Registry Fix:SV-1_rule:Microsoft_Windows_11_STIG:1",
            "Severity": "High",
            "IP Address": "10.10.5.50",
            "NetBIOS Name": r"CORP\DESK01",
            "MAC Address": "00:11:22:33:44:66",
        },
        {
            "Plugin": 2002,
            "Plugin Name": "noCCE:WN11-00-000020 - High Risk Command Fix:SV-2_rule:Microsoft_Windows_11_STIG:1",
            "Severity": "Medium",
            "IP Address": "10.240.15.21",
            "NetBIOS Name": r"CORP\LAPTOP02",
            "MAC Address": "00:11:22:33:44:77",
        },
    ]
    pd.DataFrame(rows).to_csv(csv_path, index=False, encoding="utf-8-sig")
    return csv_path


def test_load_network_config_from_kdl_and_cli_extras(tmp_path: Path) -> None:
    cfg_file = tmp_path / "vpn.kdl"
    cfg_file.write_text(
        """
        vpn_subnets {
            subnet "10.240.0.0/16" label="Primary VPN"
        }
        """,
        encoding="utf-8",
    )

    cfg = load_network_config(cfg_file, extra_vpn_subnets=["172.31.0.0/20"])
    assert cfg.is_vpn_ip(IPv4Address("10.240.15.20")) is True
    assert cfg.vpn_label(IPv4Address("10.240.15.20")) == "Primary VPN"
    assert cfg.is_vpn_ip(IPv4Address("172.31.4.9")) is True
    assert cfg.is_vpn_ip(IPv4Address("10.10.5.50")) is False


def test_vuln_engine_subnet_vpn_and_case_insensitive_filters(
    vpn_export_csv: Path,
) -> None:
    ve = VulnEngine(vpn_export_csv)

    vpn_only = ve.get_all(vpn_subnets=["10.240.0.0/16"], vpn_mode="only")
    assert [f.hostname for f in vpn_only] == ["LAPTOP01", "LAPTOP02"]

    non_vpn = ve.get_all(vpn_subnets=["10.240.0.0/16"], vpn_mode="exclude")
    assert [f.hostname for f in non_vpn] == ["DESK01"]

    by_subnet_and_stig = ve.get_all(
        subnets=["10.10.5.0/24"],
        stig_id="wn11-00-000010",
        stig_name="microsoft_windows_11_stig",
        plugin_id=2001,
    )
    assert len(by_subnet_and_stig) == 1
    assert by_subnet_and_stig[0].hostname == "DESK01"

    with pytest.raises(ValueError, match="requires at least one configured VPN subnet"):
        ve.get_all(vpn_mode="only")


def test_filter_match_result_by_risk_and_fix_type(
    vpn_export_csv: Path, vpn_rules_file: Path
) -> None:
    findings = VulnEngine(vpn_export_csv).get_all()
    match = match_findings(findings, RuleEngine(vpn_rules_file))
    assert len(match.remediations) == 2

    low_reg = filter_match_result(match, risk=RiskLevel.low, fix_type=FixType.registry)
    assert [r.rule.id for r in low_reg.remediations] == ["WN11-00-000010"]
    assert len(low_reg.unmatched) == 1

    cmd_only = filter_match_result(match, fix_type=FixType.command)
    assert [r.rule.id for r in cmd_only.remediations] == ["WN11-00-000020"]


def test_audit_log_and_retry_csv_round_trip(
    tmp_path: Path, vpn_export_csv: Path, vpn_rules_file: Path
) -> None:
    ve = VulnEngine(vpn_export_csv)
    match = match_findings(ve.get_all(), RuleEngine(vpn_rules_file))
    net_cfg = load_network_config(extra_vpn_subnets=["10.240.0.0/16"])

    # DESK01 succeeds, LAPTOP01 has no loaded HKCU hive (skipped -> unfixed), LAPTOP02 is unreachable
    run_result = RemediationRunResult(
        hkcu=RegistryScriptResponse(
            hive="HKCU",
            ok=True,
            error=None,
            summary=RegistryBatchSummary(
                total=2, succeeded=1, failed=0, unreachable=0, skipped=1
            ),
            results=[
                RegistryActionResult(
                    rule_id="WN11-00-000010",
                    requested_computer="DESK01",
                    computer="DESK01",
                    hive="HKCU",
                    sid="S-1-5-21-1-2-3-1001",
                    sub_path=r"Software\Policies\Test",
                    value_name="EnableThing",
                    property_type="DWord",
                    value=1,
                    status="success",
                    error=None,
                ),
                RegistryActionResult(
                    rule_id="WN11-00-000010",
                    requested_computer="LAPTOP01",
                    computer="LAPTOP01",
                    hive="HKCU",
                    sid="NoneLoaded",
                    sub_path=r"Software\Policies\Test",
                    value_name="EnableThing",
                    property_type="DWord",
                    value=1,
                    status="skipped",
                    error="No matching user hives currently loaded in HKEY_USERS.",
                ),
            ],
        ),
        commands=CommandScriptResponse(
            ok=False,
            error=None,
            summary=RegistryBatchSummary(
                total=1, succeeded=0, failed=0, unreachable=1, skipped=0
            ),
            results=[
                CommandActionResult(
                    rule_id="WN11-00-000020",
                    requested_computer="LAPTOP02",
                    computer="LAPTOP02",
                    step_index=1,
                    command="gpupdate /force",
                    exit_code=None,
                    output=None,
                    status="unreachable",
                    error="Host did not respond to ping (Test-Connection).",
                )
            ],
        ),
    )

    fixed_ts = datetime(2026, 12, 30, 14, 5, 0, tzinfo=UTC)
    log_dir = tmp_path / "logs"
    artifacts = write_audit_artifacts(
        export_path=vpn_export_csv,
        remediations=match.remediations,
        run_result=run_result,
        log_dir=log_dir,
        network_config=net_cfg,
        applied_filters={"vpn_only": False},
        now=fixed_ts,
    )

    assert artifacts.json_log == log_dir / "remediation_20261230_140500.json"
    assert artifacts.csv_log == log_dir / "remediation_20261230_140500.csv"
    assert artifacts.retry_csv == log_dir / "retry_20261230_140500.csv"
    assert artifacts.unfixed_count == 2
    assert artifacts.unfixed_hosts == ["LAPTOP01", "LAPTOP02"]

    manifest = json.loads(artifacts.json_log.read_text(encoding="utf-8"))
    assert manifest["unfixed_count"] == 2
    assert all(u["is_vpn"] is True for u in manifest["unfixed_findings"])

    # Reload the retry CSV straight back into VulnEngine to confirm ACAS compatibility
    assert artifacts.retry_csv is not None
    retry_findings = VulnEngine(artifacts.retry_csv).get_all()
    assert len(retry_findings) == 2
    assert {f.hostname for f in retry_findings} == {"LAPTOP01", "LAPTOP02"}

    # Extra ACAS columns (like MAC Address) are preserved in retry CSV
    retry_df = pd.read_csv(artifacts.retry_csv)
    assert "MAC Address" in retry_df.columns


def test_cli_plan_vpn_badges_and_fix_retry_output(
    tmp_path: Path, vpn_export_csv: Path, vpn_rules_file: Path
) -> None:
    plan_res = runner.invoke(
        app,
        [
            "plan",
            str(vpn_export_csv),
            "--rules",
            str(vpn_rules_file),
            "--vpn-subnet",
            "10.240.0.0/16",
            "--vpn-only",
            "--risk",
            "low",
        ],
    )
    assert plan_res.exit_code == 0
    assert "LAPTOP01 [VPN]" in plan_res.stdout
    assert "DESK01" not in plan_res.stdout
    assert "WN11-00-000020" not in plan_res.stdout

    fake_unreachable = RegistryScriptResponse(
        hive="HKCU",
        ok=False,
        error=None,
        summary=RegistryBatchSummary(
            total=1, succeeded=0, failed=0, unreachable=1, skipped=0
        ),
        results=[
            RegistryActionResult(
                rule_id="WN11-00-000010",
                requested_computer="LAPTOP01",
                computer="LAPTOP01",
                hive="HKCU",
                sid=None,
                sub_path=r"Software\Policies\Test",
                value_name="EnableThing",
                property_type="DWord",
                value=1,
                status="unreachable",
                error="Host offline",
            )
        ],
    )

    log_dir = tmp_path / "cli_logs"
    with patch(
        "fix_it_py.modules.remediator.invoke_registry_script",
        return_value=fake_unreachable,
    ):
        fix_res = runner.invoke(
            app,
            [
                "fix",
                str(vpn_export_csv),
                "--rules",
                str(vpn_rules_file),
                "--vpn-subnet",
                "10.240.0.0/16",
                "--vpn-only",
                "--fix-type",
                "registry",
                "--log-dir",
                str(log_dir),
                "--yes",
            ],
        )

    assert fix_res.exit_code == 0
    normalized_stdout = " ".join(fix_res.stdout.split())
    assert "Retry CSV:" in normalized_stdout
    assert "1 unfixed finding(s) across 1 host(s)" in normalized_stdout
    retry_files = list(log_dir.glob("retry_*.csv"))
    assert len(retry_files) == 1
