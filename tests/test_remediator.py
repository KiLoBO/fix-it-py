import json
import subprocess
import uuid
import winreg
from collections.abc import Iterator
from ipaddress import IPv4Address

import pytest

from fix_it_py.modules.excel_loader import Finding
from fix_it_py.modules.join_data import Remediation
from fix_it_py.modules.models import Severity
from fix_it_py.modules.remediator import (
    HiveName,
    RegistryScriptResponse,
    build_hive_payload,
    get_ps_script_path,
    invoke_registry_script,
)
from fix_it_py.modules.rules_loader import CommandFix, Fix, RegistryFix, Rule


def _make_finding(stig_id: str, hostname: str, plugin_id: int = 1000) -> Finding:
    return Finding(
        plugin_id=plugin_id,
        plugin_name=f"{stig_id} - Title:SV-1_rule:STIG",
        rule_title="Title",
        stig_id=stig_id,
        rule_id="SV-1_rule",
        stig_name="STIG",
        severity=Severity.high,
        ip=IPv4Address("10.0.0.1"),
        netbios=hostname,
        hostname=hostname,
    )


@pytest.fixture
def temp_hkcu_subpath() -> Iterator[str]:
    subpath = f"Software\\FixItPyUnitTest_{uuid.uuid4().hex}"
    try:
        yield subpath
    finally:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subpath)
        except OSError:
            pass


def test_build_hive_payload_groups_per_host_and_filters_hive() -> None:
    rule_hkcu_1 = Rule(
        id="O365-EX-000001",
        name="HKCU Rule 1",
        severity=Severity.high,
        fix=Fix(
            risk="low",
            registry=RegistryFix(
                hive="HKCU",
                path=r"Software\Policies\Test",
                value_name="ValA",
                value=1,
                value_type="DWord",
            ),
        ),
    )
    rule_hkcu_2 = Rule(
        id="O365-EX-000002",
        name="HKCU Rule 2",
        severity=Severity.medium,
        fix=Fix(
            risk="low",
            registry=RegistryFix(
                hive="HKCU",
                path=r"Software\Policies\Test2",
                value_name="ValB",
                value="enabled",
                value_type="String",
            ),
        ),
    )
    rule_hklm = Rule(
        id="WN11-SO-000280",
        name="HKLM Rule",
        severity=Severity.high,
        fix=Fix(
            risk="medium",
            registry=RegistryFix(
                hive="HKLM",
                path=r"SOFTWARE\Policies\System",
                value_name="Consent",
                value=0,
                value_type="DWord",
            ),
        ),
    )
    rule_cmd = Rule(
        id="WN11-CM-000001",
        name="Cmd Rule",
        severity=Severity.low,
        fix=Fix(risk="low", command=CommandFix(cmd="echo hi")),
    )

    rule_multi = Rule(
        id="DTOO607",
        name="Multi Hive Rule",
        severity=Severity.high,
        fix=Fix(
            risk="low",
            registry=[
                RegistryFix(
                    hive="HKCU",
                    path=r"Software\Policies\OneDrive",
                    value_name="ValOne",
                    value=1,
                    value_type="DWord",
                ),
                RegistryFix(
                    hive="HKCU",
                    path=r"Software\Policies\OneDrive",
                    value_name="ValTwo",
                    value=2,
                    value_type="DWord",
                ),
                RegistryFix(
                    hive="HKLM",
                    path=r"SOFTWARE\Policies\OneDrive",
                    value_name="MachineVal",
                    value=1,
                    value_type="DWord",
                ),
            ],
        ),
    )

    rems = [
        Remediation(
            rule=rule_hkcu_1,
            findings=(
                _make_finding("O365-EX-000001", "HOSTA"),
                _make_finding("O365-EX-000001", "HOSTB"),
            ),
        ),
        Remediation(
            rule=rule_hkcu_2,
            findings=(_make_finding("O365-EX-000002", "HOSTA"),),
        ),
        Remediation(
            rule=rule_hklm,
            findings=(_make_finding("WN11-SO-000280", "HOSTB"),),
        ),
        Remediation(
            rule=rule_multi,
            findings=(_make_finding("DTOO607", "HOSTA"),),
        ),
        Remediation(
            rule=rule_cmd,
            findings=(_make_finding("WN11-CM-000001", "HOSTA"),),
        ),
    ]

    hkcu_payload = build_hive_payload(rems, "HKCU")
    assert len(hkcu_payload["targets"]) == 2
    assert hkcu_payload["targets"][0]["computers"] == ["HOSTA"]
    assert [
        (s["rule_id"], s["value_name"]) for s in hkcu_payload["targets"][0]["settings"]
    ] == [
        ("O365-EX-000001", "ValA"),
        ("O365-EX-000002", "ValB"),
        ("DTOO607", "ValOne"),
        ("DTOO607", "ValTwo"),
    ]
    assert hkcu_payload["targets"][1]["computers"] == ["HOSTB"]
    assert [s["rule_id"] for s in hkcu_payload["targets"][1]["settings"]] == [
        "O365-EX-000001"
    ]

    hklm_payload = build_hive_payload(rems, "HKLM")
    assert len(hklm_payload["targets"]) == 2
    assert hklm_payload["targets"][0]["computers"] == ["HOSTA"]
    assert hklm_payload["targets"][0]["settings"][0]["rule_id"] == "DTOO607"
    assert hklm_payload["targets"][0]["settings"][0]["value_name"] == "MachineVal"
    assert hklm_payload["targets"][1]["computers"] == ["HOSTB"]
    assert hklm_payload["targets"][1]["settings"][0]["rule_id"] == "WN11-SO-000280"


def test_hkcu_script_batch_stdin_writes_and_returns_json(
    temp_hkcu_subpath: str,
) -> None:
    payload = {
        "targets": [
            {
                "computers": ["localhost"],
                "settings": [
                    {
                        "rule_id": 1040907,
                        "sub_path": temp_hkcu_subpath,
                        "value_name": "DwordSetting",
                        "value": 3,
                        "property_type": "DWord",
                    },
                    {
                        "rule_id": 1040969,
                        "sub_path": temp_hkcu_subpath,
                        "value_name": "StringSetting",
                        "value": '{"mode":"strict"}',
                        "property_type": "String",
                    },
                    {
                        "rule_id": 1040970,
                        "sub_path": temp_hkcu_subpath,
                        "value_name": "HexDwordSetting",
                        "value": "0x23C00",
                        "property_type": "DWord",
                    },
                ],
            }
        ]
    }

    resp = invoke_registry_script("HKCU", payload)
    assert resp.hive == "HKCU"
    assert resp.ok is True
    assert resp.error is None
    assert resp.summary.succeeded >= 3
    assert resp.summary.failed == 0

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, temp_hkcu_subpath) as key:
        val_dword, reg_type_dword = winreg.QueryValueEx(key, "DwordSetting")
        assert val_dword == 3
        assert reg_type_dword == winreg.REG_DWORD

        val_str, reg_type_str = winreg.QueryValueEx(key, "StringSetting")
        assert val_str == '{"mode":"strict"}'
        assert reg_type_str == winreg.REG_SZ

        val_hex, reg_type_hex = winreg.QueryValueEx(key, "HexDwordSetting")
        assert val_hex == 0x23C00
        assert reg_type_hex == winreg.REG_DWORD


@pytest.mark.parametrize("hive", ["HKLM", "HKCU"])
def test_unreachable_host_json(hive: HiveName) -> None:
    unreachable_host = "nonexistent-host-fixitpy-invalid.local"
    payload = {
        "targets": [
            {
                "computers": [unreachable_host],
                "settings": [
                    {
                        "rule_id": 555,
                        "sub_path": r"SOFTWARE\Policies\Test",
                        "value_name": "TestVal",
                        "value": 1,
                        "property_type": "DWord",
                    }
                ],
            }
        ]
    }

    resp = invoke_registry_script(hive, payload)
    assert resp.hive == hive
    assert resp.ok is False
    assert resp.error is None
    assert resp.summary.total == 1
    assert resp.summary.unreachable == 1
    assert resp.results[0].status == "unreachable"
    assert resp.results[0].requested_computer == unreachable_host


def test_hklm_single_param_mode_json_structure() -> None:
    script = get_ps_script_path("HKLM")
    proc = subprocess.run(
        [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            "-ComputerName",
            "nonexistent-host-fixitpy-single.local",
            "-SubPath",
            r"SOFTWARE\Policies\Test",
            "-ValueName",
            "ConsentPromptBehaviorUser",
            "-Value",
            "0",
            "-PropertyType",
            "DWord",
            "-RuleId",
            "WN11-SO-000280",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0
    parsed = json.loads(proc.stdout)
    validated = RegistryScriptResponse.model_validate(parsed)
    assert validated.hive == "HKLM"
    assert validated.results[0].rule_id == "WN11-SO-000280"
    assert validated.results[0].sid is None
    assert validated.results[0].status == "unreachable"
