from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from fix_it_py.modules.excel_loader import VulnEngine
from fix_it_py.modules.rules_loader import RuleEngine

app = typer.Typer(no_args_is_help=True)

class Severity(StrEnum):
    high = "High"
    medium = "Medium"
    low = "Low"

@app.command()
def findings(
    export: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="ACAS export (.xlsx)")],
    severity: Annotated[Severity | None, typer.Option(help="Only show this severity")] = None,
) -> None:
    """List findings from an ACAS export"""
    results = VulnEngine(export).get_all()
    if severity:
        results = [f for f in results if f.severity == severity]

    for f in results:
        typer.echo(f"{f.severity:<7} {f.ip!s:<15} {f.hostname or '-':<15} {f.plugin_name[:60]}")

@app.command()
def summary(export: Annotated[Path, typer.Argument(exists=True, dir_okay=False,)]) -> None:
    """Count findings by severity."""
