from collections import Counter
from importlib.resources import files
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated

import typer
from rich import print
from rich.console import Console
from rich.table import Table

from fix_it_py.modules.excel_loader import Finding, VulnEngine
from fix_it_py.modules.join_data import match_findings
from fix_it_py.modules.models import Severity
from fix_it_py.modules.rules_loader import RuleEngine

console = Console()
app = typer.Typer(no_args_is_help=True)

ExportArg = Annotated[
    Path, typer.Argument(exists=True, dir_okay=False, help="ACAS export (.xlsx)")
]
SeverityOpt = Annotated[
    Severity | None,
    typer.Option(case_sensitive=False, help="Only show this severity"),
]
RulesOpt = Annotated[
    Path | None,
    typer.Option(exists=True, dir_okay=False, help="Rules file (default: bundled)"),
]
IpOpt = Annotated[
    IPv4Address | None,
    typer.Option(help="Show findings on a specified IP address"),
]
HostnameOpt = Annotated[
    str | None, 
    typer.Option(help="Show findings on a specific hostname"),
]
RuleTitleOpt = Annotated[
    str | None, 
    typer.Option(help="Filter findings by a FULL rule title (e.g. All Wi-Fi Direct adapters must be disabled on the system.)"),
]
StigIdOpt = Annotated[
    str | None,
    typer.Option(help="Filter findings by a FULL STIG id (e.g. WIN11-SO-000280)"),
]
RuleIdOpt = Annotated[
    str | None,
    typer.Option(help="Filter findings by a FULL rule ID (e.g. SV-253476r1210304_rule)"),
]
StigNameOpt = Annotated[
    str | None,
    typer.Option(help="Filter findings by a FULL STIG name (e.g. Microsoft_Windows_11_STIG)"),
]

def _load_rules(rules: Path | None) -> RuleEngine:
    path = rules or Path(str(files("fix_it_py").joinpath("rules/acas.kdl")))
    engine = RuleEngine(path)
    for err in engine.errors:
        typer.secho(f"Skipped rule {err.rule_id}: {err.message}", fg="yellow", err=True)
    return engine


def _print_finding(f: Finding, t: Table) -> None:
    # name = f.rule_title[:60]
    stig_id = f.stig_id[:60]
    # typer.echo(f"{f.severity:<8} {f.ip!s:<15} {f.hostname or '-':<15} {name} {stig_id}")
    t.add_row(f"{f.severity}", f"{f.ip}", f"{f.hostname}", f"{f.rule_title}", f"{stig_id}", f"{f.rule_id}", f"{f.stig_name}")


def _print_remediations(match) -> None:
    for rem in match.remediations:
        rule, fix = rem.rule, rem.rule.fix
        typer.secho(
            f"\n[{rule.severity}] {rule.id} {rule.name} (risk: {fix.risk})", bold=True
        )
        if fix.registry is not None:
            r = fix.registry
            if r.hive == "HKCU":
                typer.echo(
                    f"    registry: {r.hive}\\ <- SID -> \\{r.path} {r.value_name}={r.value} ({r.value_type})"
                )
            else:
                typer.echo(
                    f"    registry: {r.hive}\\{r.path} {r.value_name}={r.value} ({r.value_type})"
                )
        elif fix.command is not None:
            typer.echo(f"    command: {fix.command.cmd}")
        typer.echo(f"    hosts ({len(rem.hosts)}): {', '.join(rem.hosts)}")


@app.command()
def findings(
    export: ExportArg,
    fixable: Annotated[bool, typer.Option(help="Only show fixable findings")] = False,
    rules: RulesOpt = None,
    severity: SeverityOpt = None,
    ip: IpOpt = None,
    hostname: HostnameOpt = None,
    rule_title: RuleTitleOpt = None,
    stig_id: StigIdOpt = None,
    rule_id: RuleIdOpt = None,
    stig_name: StigNameOpt = None,

) -> None:
    """List findings from an ACAS export"""

    results = VulnEngine(export).get_all(severity=severity, ip=ip, hostname=hostname, rule_title=rule_title, stig_id=stig_id, rule_id=rule_id, stig_name=stig_name)

    if fixable:
        match = match_findings(results, _load_rules(rules))
        results = [f for r in match.remediations for f in r.findings]

    table = Table("Severity", "IP", "Hostname", "Plugin Title", "STIG ID", "Rule ID", "STIG Name")

    for f in results:
        _print_finding(f, table)

    console.print(table)


@app.command()
def summary(export: ExportArg, rules: RulesOpt = None) -> None:
    """Count findings by severity, and how many have a fix."""
    results = VulnEngine(export).get_all()
    counts = Counter(f.severity for f in results)

    for sev in Severity:
        if counts[sev]:
            typer.echo(f"{sev:<8} {counts[sev]}")
    typer.echo(f"{'total':<8} {len(results)}")

    match = match_findings(results, _load_rules(rules))
    fixable = len(results) - len(match.unmatched)
    typer.echo(f"\n{fixable} of {len(results)} fixable ({match.coverage:.0%})")


@app.command()
def plan(
    export: ExportArg,
    severity: SeverityOpt = None,
    rules: RulesOpt = None,
) -> None:
    """Show which fixes would be applied to which hosts. Runs nothing"""
    results = VulnEngine(export).get_all(severity=severity)
    match = match_findings(results, _load_rules(rules))

    _print_remediations(match)


@app.command(help="Check external rule file.")
def checkRules(
    rule_file: RulesOpt = None,
    dump: Annotated[bool, typer.Option(help="Dump rules")] = False,
) -> None:
    if rule_file is None:
        print("\n[bold yellow]No Rules file provided, checking bundled rules.")
        rules = _load_rules(None)
    else:
        rules = _load_rules(rule_file)

    print(f"\n[bold]Successfully loaded {len(rules)} rule(s).")
    print(f"[bold]Encountered {len(rules.errors)} error(s).")

    if dump:
        print("\n[bold]Dumping rules...")
        print(rules.find())

@app.command(help="Fix matched rules after accepting plan.")
def fix(
    export: ExportArg,
    severity: SeverityOpt = None,
    rules: RulesOpt = None,
) -> None:
    print("\n[bold]--- PLAN ---")
    plan(export=export, severity=severity, rules=rules)

    a = typer.confirm("\nApply fixes?")
    if not a:
        raise typer.Abort()
