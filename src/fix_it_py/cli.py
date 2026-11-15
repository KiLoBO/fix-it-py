from collections import Counter
from importlib.resources import files
from pathlib import Path
from typing import Annotated

import typer
from rich import print

from fix_it_py.modules.excel_loader import Finding, VulnEngine
from fix_it_py.modules.join_data import match_findings
from fix_it_py.modules.models import Severity
from fix_it_py.modules.rules_loader import RuleEngine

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


def _load_rules(rules: Path | None) -> RuleEngine:
    path = rules or Path(str(files("fix_it_py").joinpath("rules/acas.kdl")))
    engine = RuleEngine(path)
    for err in engine.errors:
        typer.secho(f"Skipped rule {err.rule_id}: {err.message}", fg="yellow", err=True)
    return engine


def _print_finding(f: Finding) -> None:
    name = f.plugin_name[:60]
    typer.echo(f"{f.severity:<8} {f.ip!s:<15} {f.hostname or '-':<15} {name}")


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
    severity: SeverityOpt = None,
    fixable: Annotated[bool, typer.Option(help="Only show fixable findings")] = False,
    rules: RulesOpt = None,
) -> None:
    """List findings from an ACAS export"""

    results = VulnEngine(export).get_all(severity=severity)

    if fixable:
        match = match_findings(results, _load_rules(rules))
        results = [f for r in match.remediations for f in r.findings]

    for f in results:
        _print_finding(f)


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

    # for rem in match.remediations:
    #     rule, fix = rem.rule, rem.rule.fix
    #     typer.secho(
    #         f"\n[{rule.severity}] {rule.id} {rule.name} (risk: {fix.risk})", bold=True
    #     )
    #     if fix.registry is not None:
    #         r = fix.registry
    #         if r.hive == "HKCU":
    #             typer.echo(
    #                 f"    registry: {r.hive}\\ <- SID -> \\{r.path} {r.value_name}={r.value} ({r.value_type})"
    #             )
    #         else:
    #             typer.echo(
    #                 f"    registry: {r.hive}\\{r.path} {r.value_name}={r.value} ({r.value_type})"
    #             )
    #     elif fix.command is not None:
    #         typer.echo(f"    command: {fix.command.cmd}")
    #     typer.echo(f"    hosts ({len(rem.hosts)}): {', '.join(rem.hosts)}")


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
    fix_all: Annotated[bool , typer.Option(help="Apply fixes after confirmation")] = False,
) -> None:
    print("\n[bold]--- PLAN ---")
    plan(export=export, severity=severity, rules=rules)

    a = typer.confirm("\nApply fixes?")
    if not a:
        raise typer.Abort()
