from pathlib import Path

import pytest

from fix_it_py.modules.models import Severity
from fix_it_py.modules.rules_loader import RuleEngine, load_rules


def test_load_rules_resolves_nested_includes(tmp_path: Path) -> None:
    sub_dir = tmp_path / "sub"
    sub_dir.mkdir()

    child_kdl = sub_dir / "child.kdl"
    child_kdl.write_text(
        """
        rules {
            rule id="200" {
                name "Child HKLM Rule"
                severity "high"
                fix {
                    risk "medium"
                    registry {
                        hive "HKLM"
                        path #"SOFTWARE\\Policies\\Test"#
                        value_name "EnableThing"
                        value 1
                        value_type "DWord"
                    }
                }
            }
        }
        """,
        encoding="utf-8",
    )

    root_kdl = tmp_path / "root.kdl"
    root_kdl.write_text(
        """
        include "sub/child.kdl"

        rules {
            rule id="100" {
                name "Root Command Rule"
                severity "low"
                fix {
                    command {
                        cmd "gpupdate /force"
                    }
                }
            }
        }
        """,
        encoding="utf-8",
    )

    rules, errors = load_rules(root_kdl)
    assert errors == []
    assert [r.id for r in rules] == ["200", "100"]
    assert len(rules[0].fix.registry) == 1
    assert rules[0].fix.registry[0].hive == "HKLM"
    assert rules[0].fix.command == []
    assert rules[1].fix.registry == []
    assert len(rules[1].fix.command) == 1
    assert rules[1].fix.command[0].cmd == "gpupdate /force"
    assert rules[1].fix.risk == "medium"


def test_load_rules_supports_multi_value_registry_and_multi_command_and_rejects_empty_fix(
    tmp_path: Path,
) -> None:
    kdl_path = tmp_path / "multi_reg.kdl"
    kdl_path.write_text(
        r"""
        rules {
            rule id="DTOO607" {
                name "Multi-value OneDrive Rule"
                severity "high"
                fix {
                    risk "low"
                    registry {
                        hive "HKLM"
                        path #"SOFTWARE\Policies\Microsoft\OneDrive"#
                        value_name "DisablePersonalSync"
                        value 1
                        value_type "DWord"
                    }
                    registry {
                        hive "HKCU"
                        path #"Software\Policies\Microsoft\OneDrive"#
                        value_name "DisablePersonalSync"
                        value 1
                        value_type "DWord"
                    }
                }
            }
            rule id="WN11-PK-000015" {
                name "Multi-command InstallRoot Rule"
                severity "high"
                fix {
                    risk "low"
                    command {
                        cmd #"& 'C:\Program Files\DoD-PKE\InstallRoot\InstallRoot.exe' --update --silent | Out-Null"#
                    }
                    command {
                        cmd #"& 'C:\Program Files\DoD-PKE\InstallRoot\InstallRoot.exe' --insert --store JAVA --group DoD --storepath "C:\Program Files (x86)\Java\jre-1.8\lib\security\cacerts" --silent | Out-Null"#
                    }
                    command {
                        cmd #"& 'C:\Program Files\DoD-PKE\InstallRoot\InstallRoot.exe' --insert --silent | Out-Null"#
                    }
                }
            }
            rule id="EMPTY-FIX" {
                name "Missing both registry and command"
                severity "low"
                fix {
                    risk "low"
                }
            }
        }
        """,
        encoding="utf-8",
    )

    rules, errors = load_rules(kdl_path)
    assert [r.id for r in rules] == ["DTOO607", "WN11-PK-000015"]
    assert len(rules[0].fix.registry) == 2
    assert [reg.hive for reg in rules[0].fix.registry] == ["HKLM", "HKCU"]
    assert len(rules[1].fix.command) == 3
    assert "--store JAVA" in rules[1].fix.command[1].cmd
    assert len(errors) == 1
    assert errors[0].rule_id == "EMPTY-FIX"


def test_load_rules_detects_circular_includes(tmp_path: Path) -> None:
    file_a = tmp_path / "a.kdl"
    file_b = tmp_path / "b.kdl"

    file_a.write_text('include "b.kdl"\n', encoding="utf-8")
    file_b.write_text('include "a.kdl"\n', encoding="utf-8")

    rules, errors = load_rules(file_a)
    assert rules == []
    assert any("Circular include" in e.message for e in errors)


def test_load_rules_records_validation_errors_without_aborting_valid_rules(
    tmp_path: Path,
) -> None:
    kdl_path = tmp_path / "mixed.kdl"
    kdl_path.write_text(
        r"""
        rules {
            rule id="301" {
                name "Invalid Hive Rule"
                severity "high"
                fix {
                    registry {
                        hive "HKCR"
                        path "Software"
                        value_name "Bad"
                        value 1
                        value_type "DWord"
                    }
                }
            }
            rule id="302" {
                name "Valid Rule"
                severity "medium"
                fix {
                    registry {
                        hive "HKCU"
                        path #"Software\Valid"#
                        value_name "Good"
                        value "ok"
                        value_type "String"
                    }
                }
            }
        }
        """,
        encoding="utf-8",
    )

    rules, errors = load_rules(kdl_path)
    assert [r.id for r in rules] == ["302"]
    assert len(errors) == 1
    assert errors[0].rule_id == "301"


def test_rule_engine_rejects_duplicate_ids_and_filters_severity(
    tmp_path: Path,
) -> None:
    dup_kdl = tmp_path / "dup.kdl"
    dup_kdl.write_text(
        """
        rules {
            rule id="WN11-CC-000252" {
                name "First"
                severity "high"
                fix { command { cmd "a" } }
            }
            rule id="wn11-cc-000252" {
                name "Second (case-insensitive collision)"
                severity "low"
                fix { command { cmd "b" } }
            }
        }
        """,
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Duplicate rule id"):
        RuleEngine(dup_kdl)

    dup_plugin_kdl = tmp_path / "dup_plugin.kdl"
    dup_plugin_kdl.write_text(
        """
        rules {
            rule id="WN11-CC-000001" {
                name "First"
                severity "high"
                fix { command { cmd "a" } }
                references { plugin_id 1040907 }
            }
            rule id="WN11-CC-000002" {
                name "Second"
                severity "low"
                fix { command { cmd "b" } }
                references { plugin_id 1040907 }
            }
        }
        """,
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Duplicate references.plugin_id 1040907"):
        RuleEngine(dup_plugin_kdl)

    valid_kdl = tmp_path / "valid.kdl"
    valid_kdl.write_text(
        """
        rules {
            rule id="WN11-SO-000280" {
                name "High Rule"
                severity "high"
                fix { command { cmd "a" } }
                references { plugin_id 1043853 }
            }
            rule id="WN11-CC-000252" {
                name "Low Rule"
                severity "low"
                fix { command { cmd "b" } }
            }
        }
        """,
        encoding="utf-8",
    )

    engine = RuleEngine(valid_kdl)
    assert len(engine) == 2
    assert engine.get_by_id("wn11-so-000280") is not None
    assert engine.get_by_id("WN11-99-999999") is None
    assert engine.match_finding("WN11-CC-000252", 999999) is not None
    assert engine.match_finding("", 1043853) is not None
    assert [r.id for r in engine.get_high_severity()] == ["WN11-SO-000280"]
    assert [r.id for r in engine.find(Severity.low)] == ["WN11-CC-000252"]
