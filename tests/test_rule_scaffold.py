from ipaddress import IPv4Address
from pathlib import Path

from typer.testing import CliRunner

from fix_it_py.cli import app
from fix_it_py.modules.excel_loader import Finding
from fix_it_py.modules.models import Severity
from fix_it_py.modules.rule_scaffold import (
    append_rules_to_kdl,
    collect_existing_identifiers,
    render_rules_document,
    select_unique_findings,
)

runner = CliRunner()


def _finding(
    stig_id: str,
    plugin_id: int,
    rule_title: str,
    *,
    rule_id: str = "SV-223122r960963_rule",
    stig_name: str = "IE_11_STIG",
    severity: Severity = Severity.high,
    hostname: str = "HOST01",
) -> Finding:
    return Finding(
        plugin_id=plugin_id,
        plugin_name=f"noCCE:{stig_id} - {rule_title}:{rule_id}:{stig_name}:1",
        rule_title=rule_title,
        stig_id=stig_id,
        rule_id=rule_id,
        stig_name=stig_name,
        severity=severity,
        ip=IPv4Address("10.0.0.10"),
        netbios=hostname,
        hostname=hostname,
    )


def test_select_unique_findings_deduplicates_and_renders_ie11_template_style() -> None:
    findings = [
        _finding(
            "DTBI690-IE11",
            1042328,
            "AutoComplete feature for forms must be disallowed.",
            hostname="HOST01",
        ),
        _finding(
            "DTBI690-IE11",
            1042328,
            "AutoComplete feature for forms must be disallowed.",
            hostname="HOST02",
        ),
        _finding(
            "WN11-SO-000100",
            1043900,
            r'Windows 11 must block "untrusted" paths\shares.',
            stig_name="Microsoft_Windows_11_STIG",
            rule_id="SV-253000r1_rule",
        ),
    ]

    unique = select_unique_findings(findings)
    assert [f.stig_id for f in unique] == ["DTBI690-IE11", "WN11-SO-000100"]

    kdl_text = render_rules_document(unique[:1])
    expected = (
        "rules {\n"
        '    rule id="DTBI690-IE11" {\n'
        '        name "AutoComplete feature for forms must be disallowed"\n'
        '        severity "high"\n'
        "\n"
        "        fix {\n"
        '            risk "low"\n'
        "            registry {\n"
        '                hive ""\n'
        '                path #""#\n'
        '                value_name ""\n'
        "                value \n"
        '                value_type ""\n'
        "            }\n"
        "        }\n"
        "\n"
        "        references {\n"
        "            plugin_id 1042328\n"
        '            stig "IE 11"\n'
        '            stig_rule "SV-223122r960963_rule"\n'
        "        }\n"
        "\n"
        '        notes ""\n'
        "    }\n"
        "}\n"
    )
    assert kdl_text == expected

    escaped_doc = render_rules_document(unique[1:])
    assert r'name "Windows 11 must block \"untrusted\" paths\\shares"' in escaped_doc
    assert 'stig "Microsoft Windows 11"' in escaped_doc


def test_collect_existing_identifiers_handles_unfinished_templates_and_includes(
    tmp_path: Path,
) -> None:
    completed_kdl = tmp_path / "m365.kdl"
    completed_kdl.write_text(
        """
        rules {
            rule id="O365-EX-000001" {
                name "Completed Rule"
                severity "high"
                fix {
                    risk "low"
                    registry {
                        hive "HKCU"
                        path #"Software\\Policies\\Excel"#
                        value_name "AllowNetworkLocations"
                        value 0
                        value_type "DWord"
                    }
                }
                references {
                    plugin_id 1040906
                }
            }
        }
        """,
        encoding="utf-8",
    )

    unfinished_kdl = tmp_path / "ie11.kdl"
    unfinished_kdl.write_text(
        """
        rules {
            rule id="DTBI690-IE11" {
                name "Unfinished template"
                severity "high"
                fix {
                    risk "low"
                    registry {
                        hive ""
                        path #""#
                        value_name ""
                        value 
                        value_type ""
                    }
                }
                references {
                    plugin_id 1042328
                }
            }
        }
        """,
        encoding="utf-8",
    )

    root_kdl = tmp_path / "base.kdl"
    root_kdl.write_text(
        'include "m365.kdl"\ninclude "ie11.kdl"\n',
        encoding="utf-8",
    )

    ids, plugins = collect_existing_identifiers(root_kdl)
    assert {"O365-EX-000001", "DTBI690-IE11"} <= ids
    assert {1040906, 1042328} <= plugins


def test_cli_scaffold_writes_appends_and_protects_existing_files(
    tmp_path: Path,
) -> None:
    csv_path = tmp_path / "export.csv"
    csv_path.write_text(
        "Plugin,Plugin Name,Severity,IP Address,NetBIOS Name\n"
        "1040906,noCCE:O365-EX-000001 - Trusted Locations disabled.:SV-223310_rule:MS_Office_365_ProPlus_STIG:1,High,10.0.0.1,DOM\\HOST1\n"
        "1040891,noCCE:O365-AC-000001 - Macros blocked in Access.:SV-223280_rule:MS_Office_365_ProPlus_STIG:1,High,10.0.0.1,DOM\\HOST1\n"
        "1042328,noCCE:DTBI690-IE11 - AutoComplete disallowed.:SV-223122_rule:IE_11_STIG:1,High,10.0.0.2,DOM\\HOST2\n",
        encoding="utf-8",
    )

    existing_rules = tmp_path / "existing.kdl"
    existing_rules.write_text(
        """
        rules {
            rule id="O365-EX-000001" {
                name "Trusted Locations disabled"
                severity "high"
                fix {
                    risk "low"
                    registry {
                        hive "HKCU"
                        path #"Software\\Policies\\Excel"#
                        value_name "AllowNetworkLocations"
                        value 0
                        value_type "DWord"
                    }
                }
                references {
                    plugin_id 1040906
                }
            }
        }
        """,
        encoding="utf-8",
    )

    list_res = runner.invoke(
        app,
        [
            "scaffold",
            str(csv_path),
            "--rules",
            str(existing_rules),
            "--list-stigs",
        ],
    )
    assert list_res.exit_code == 0
    assert "MS_Office_365_ProPlus_STIG" in list_res.stdout

    out_file = tmp_path / "m365_out.kdl"
    write_res = runner.invoke(
        app,
        [
            "scaffold",
            str(csv_path),
            "--rules",
            str(existing_rules),
            "--stig-name",
            "MS_Office_365_ProPlus_STIG",
            "--out",
            str(out_file),
        ],
    )
    assert write_res.exit_code == 0
    written = out_file.read_text(encoding="utf-8")
    assert 'rule id="O365-AC-000001"' in written
    assert 'rule id="O365-EX-000001"' not in written

    # Refuses accidental overwrite without --force
    refuse_res = runner.invoke(
        app,
        [
            "scaffold",
            str(csv_path),
            "--rules",
            str(existing_rules),
            "--out",
            str(out_file),
        ],
    )
    assert refuse_res.exit_code != 0

    # --append inserts remaining IE11 rule cleanly inside existing rules { ... }
    append_res = runner.invoke(
        app,
        [
            "scaffold",
            str(csv_path),
            "--rules",
            str(existing_rules),
            "--stig-name",
            "IE_11_STIG",
            "--out",
            str(out_file),
            "--append",
        ],
    )
    assert append_res.exit_code == 0
    combined = out_file.read_text(encoding="utf-8")
    assert 'rule id="O365-AC-000001"' in combined
    assert 'rule id="DTBI690-IE11"' in combined
    assert combined.rstrip().endswith("}")

    # Direct helper check on empty `rules {\n}\n`
    appended_empty = append_rules_to_kdl("rules {\n}\n", ['    rule id="X" {\n    }'])
    assert 'rule id="X"' in appended_empty
