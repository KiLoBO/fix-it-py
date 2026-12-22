from ipaddress import IPv4Address
from pathlib import Path

import pandas as pd
import pytest

from fix_it_py.modules.excel_loader import VulnEngine, load_findings
from fix_it_py.modules.models import Severity


def _sample_rows() -> list[dict[str, object]]:
    return [
        {
            "Plugin": 1043853,
            "Plugin Name": (
                "noCCE:WN11-SO-000280 - Passwords for enabled local Administrator "
                "accounts must be changed at least every 60 days.:"
                "SV-253476r1210304_rule:Microsoft_Windows_11_STIG:1"
            ),
            "Severity": "High",
            "IP Address": "10.20.30.10",
            "NetBIOS Name": r"CONTOSO\WORKSTATION01",
        },
        {
            "Plugin": 1040907,
            "Plugin Name": (
                "CCE-12345:DTOO315 - VBA Macros not digitally signed must be blocked "
                "in Excel.:SV-223311r1_rule:Microsoft_Office_365_ProPlus_STIG:2"
            ),
            "Severity": "Medium",
            "IP Address": "10.20.30.11",
            "NetBIOS Name": None,
        },
    ]


def test_load_findings_parses_csv_with_bom_and_netbios(tmp_path: Path) -> None:
    csv_path = tmp_path / "export.csv"
    pd.DataFrame(_sample_rows()).to_csv(csv_path, index=False, encoding="utf-8-sig")

    findings = load_findings(csv_path)
    assert len(findings) == 2

    first = findings[0]
    assert first.plugin_id == 1043853
    assert first.stig_id == "WN11-SO-000280"
    assert (
        first.rule_title
        == "Passwords for enabled local Administrator accounts must be changed at least every 60 days."
    )
    assert first.rule_id == "SV-253476r1210304_rule"
    assert first.stig_name == "Microsoft_Windows_11_STIG"
    assert first.severity == Severity.high
    assert first.ip == IPv4Address("10.20.30.10")
    assert first.hostname == "WORKSTATION01"

    second = findings[1]
    assert second.netbios == ""
    assert second.hostname == ""
    assert second.severity == Severity.medium


def test_load_findings_supports_xlsx(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "export.xlsx"
    pd.DataFrame(_sample_rows()).to_excel(xlsx_path, index=False)

    findings = load_findings(xlsx_path)
    assert [f.plugin_id for f in findings] == [1043853, 1040907]


def test_load_findings_rejects_unsupported_extension(tmp_path: Path) -> None:
    json_path = tmp_path / "export.json"
    json_path.write_text("[]", encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported export format"):
        load_findings(json_path)


def test_load_findings_rejects_missing_required_columns(tmp_path: Path) -> None:
    csv_path = tmp_path / "incomplete.csv"
    pd.DataFrame([{"Plugin": 1, "Plugin Name": "x:y - z:r:s"}]).to_csv(
        csv_path, index=False
    )

    with pytest.raises(ValueError, match="Export is missing expected columns"):
        load_findings(csv_path)


def test_vuln_engine_filters_and_normalizes_fqdn_hostname(tmp_path: Path) -> None:
    csv_path = tmp_path / "export.csv"
    pd.DataFrame(_sample_rows()).to_csv(csv_path, index=False)

    engine = VulnEngine(csv_path)
    assert len(engine.get_all()) == 2

    by_fqdn = engine.get_all(hostname="workstation01.contoso.mil")
    assert len(by_fqdn) == 1
    assert by_fqdn[0].plugin_id == 1043853

    by_combined = engine.get_all(
        severity=Severity.medium,
        ip=IPv4Address("10.20.30.11"),
        stig_id="DTOO315",
    )
    assert len(by_combined) == 1
    assert by_combined[0].plugin_id == 1040907

    assert engine.get_all(severity=Severity.critical) == []
