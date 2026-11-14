from collections import Counter
from importlib.resources import files
from pathlib import Path
from typing import Annotated

import typer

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
