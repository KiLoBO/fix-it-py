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
from fix_it_py.modules.remediator import RemediationRunResult, run_remediations
from fix_it_py.modules.rule_scaffold import (
    append_rules_to_kdl,
    collect_existing_identifiers,
    render_rule_block,
    render_rules_document,
    select_unique_findings,
    summarize_stigs,
)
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
    typer.Option(help="Show findings on a specified hostname"),
]
RuleTitleOpt = Annotated[
    str | None,
    typer.Option(
        help="Filter findings by a FULL rule title (e.g. All Wi-Fi Direct adapters must be disabled on the system.)"
    ),
]
StigIdOpt = Annotated[
    str | None,
    typer.Option(help="Filter findings by a FULL STIG id (e.g. WIN11-SO-000280)"),
]
RuleIdOpt = Annotated[
    str | None,
    typer.Option(
        help="Filter findings by a FULL rule ID (e.g. SV-253476r1210304_rule)"
    ),
]
StigNameOpt = Annotated[
    str | None,
    typer.Option(
        help="Filter findings by a FULL STIG name (e.g. Microsoft_Windows_11_STIG)"
    ),
]


def _default_rules_path() -> Path:
    return Path(str(files("fix_it_py").joinpath("rules/base.kdl")))


def _load_rules(rules: Path | None) -> RuleEngine:
    path = rules or _default_rules_path()
    engine = RuleEngine(path)
    for err in engine.errors:
        # typer.secho(f"Skipped rule {err.rule_id}: {err.message}", fg="yellow", err=True)
        print(f"[bold red]\nSkipped rule {err.rule_id}: {err.message}")
    return engine


def _print_finding(f: Finding, t: Table) -> None:

    stig_id = f.stig_id[:60]

    t.add_row(
        f"{f.severity}",
        f"{f.ip}",
        f"{f.hostname}",
        f"{f.rule_title}",
        f"{stig_id}",
        f"{f.rule_id}",
        f"{f.stig_name}",
    )


def _print_remediations(match) -> None:
    for rem in match.remediations:
        rule, fix = rem.rule, rem.rule.fix

        print(f"[bold]\n[{rule.severity}] {rule.id} {rule.name} (risk: {fix.risk})")

        for r in fix.registry:
            if r.hive == "HKCU":
                print(
                    f"    registry: {r.hive}\\ <- SID -> \\{r.path} {r.value_name}={r.value} ({r.value_type})"
                )
            else:
                print(
                    f"    registry: {r.hive}\\{r.path} {r.value_name}={r.value} ({r.value_type})"
                )

        for c in fix.command:
            print(f"    command: {c.cmd}")
        print(f"    hosts ({len(rem.hosts)}): {', '.join(rem.hosts)}")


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
    """List findings from an ACAS export."""

    results = VulnEngine(export).get_all(
        severity=severity,
        ip=ip,
        hostname=hostname,
        rule_title=rule_title,
        stig_id=stig_id,
        rule_id=rule_id,
        stig_name=stig_name,
    )

    if fixable:
        match = match_findings(results, _load_rules(rules))
        results = [f for r in match.remediations for f in r.findings]

    table = Table(
        "Severity", "IP", "Hostname", "Plugin Title", "STIG ID", "Rule ID", "STIG Name"
    )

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
            print(f"{sev:<8} {counts[sev]}")
    print(f"{'total':<8} {len(results)}")

    match = match_findings(results, _load_rules(rules))
    fixable = len(results) - len(match.unmatched)
    print(f"\n{fixable} of {len(results)} fixable ({match.coverage:.0%})")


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


@app.command(help="Generate KDL rule templates from an ACAS export.")
def scaffold(
    export: ExportArg,
    stig_name: StigNameOpt = None,
    severity: SeverityOpt = None,
    stig_id: StigIdOpt = None,
    stig_label: Annotated[
        str | None,
        typer.Option(
            help="Override the human-readable `references.stig` value (default: derived from STIG Name)"
        ),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            "-o",
            dir_okay=False,
            help="Output KDL file path (prints to stdout if omitted)",
        ),
    ] = None,
    append: Annotated[
        bool,
        typer.Option(
            "--append",
            help="Append new rule blocks inside an existing `rules { ... }` file",
        ),
    ] = False,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            "-f",
            help="Overwrite existing `--out` file when not using `--append`",
        ),
    ] = False,
    rules: RulesOpt = None,
    include_existing: Annotated[
        bool,
        typer.Option(
            "--include-existing",
            help="Include controls that already exist in the rules files",
        ),
    ] = False,
    list_stigs: Annotated[
        bool,
        typer.Option(
            "--list-stigs",
            help="List STIG names and unwritten rule counts in the export without generating KDL",
        ),
    ] = False,
) -> None:
    vuln_engine = VulnEngine(export)

    existing_ids: set[str] = set()
    existing_plugins: set[int] = set()
    if not include_existing:
        existing_ids, existing_plugins = collect_existing_identifiers(
            rules or _default_rules_path()
        )
        if out is not None and out.is_file():
            out_ids, out_plugins = collect_existing_identifiers(out)
            existing_ids |= out_ids
            existing_plugins |= out_plugins

    if list_stigs:
        summaries = summarize_stigs(
            vuln_engine.get_all(severity=severity),
            existing_ids=existing_ids,
            existing_plugin_ids=existing_plugins,
        )
        table = Table("STIG Name", "Findings", "Unique Controls", "Unwritten")
        for s in summaries:
            table.add_row(
                s.stig_name,
                str(s.total_findings),
                str(s.unique_rules),
                str(s.unwritten_rules),
            )
        console.print(table)
        return

    filtered = vuln_engine.get_all(
        severity=severity,
        stig_id=stig_id,
        stig_name=stig_name,
    )
    selected = select_unique_findings(
        filtered,
        existing_ids=existing_ids,
        existing_plugin_ids=existing_plugins,
    )

    if out is None:
        typer.echo(render_rules_document(selected, stig_label=stig_label), nl=False)
        return

    if append and out.is_file() and out.read_text(encoding="utf-8").strip():
        existing_text = out.read_text(encoding="utf-8")
        blocks = [render_rule_block(f, stig_label=stig_label) for f in selected]
        try:
            updated_text = append_rules_to_kdl(existing_text, blocks)
        except ValueError as exc:
            print(f"[bold red]{exc}")
            raise typer.Exit(code=1) from exc
        out.write_text(updated_text, encoding="utf-8")
        print(f"[bold green]Appended {len(selected)} rule template(s) to {out}.")
        return

    if out.exists() and out.stat().st_size > 0 and not force:
        print(
            f"[bold red]Refusing to overwrite non-empty file {out}. "
            "Pass --force to overwrite or --append to insert into `rules { ... }`."
        )
        raise typer.Exit(code=1)

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        render_rules_document(selected, stig_label=stig_label),
        encoding="utf-8",
    )
    print(f"[bold green]Wrote {len(selected)} rule template(s) to {out}.")


@app.command(help="Fix matched rules after accepting plan.")
def fix(
    export: ExportArg,
    severity: SeverityOpt = None,
    rules: RulesOpt = None,
    ip: IpOpt = None,
    hostname: HostnameOpt = None,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip interactive confirmation prompt"),
    ] = False,
) -> None:
    results = VulnEngine(export).get_all(severity=severity, ip=ip, hostname=hostname)
    match = match_findings(results, _load_rules(rules))

    if not match.remediations:
        print("\n[bold yellow]No fixable findings matched the selected criteria.")
        return

    print("\n[bold]--- PLAN ---")
    _print_remediations(match)

    if not yes:
        confirmed = typer.confirm("\nApply fixes?")
        if not confirmed:
            raise typer.Abort()

    run_result = run_remediations(match.remediations)
    _print_remediation_results(run_result)


def _print_remediation_results(run_result: RemediationRunResult) -> None:
    action_results = run_result.all_results
    cmd_results = run_result.all_command_results

    status_styles = {
        "success": "green",
        "skipped": "yellow",
        "unreachable": "yellow",
        "failed": "red",
        "connection_error": "red",
    }

    if action_results:
        table = Table(
            "Computer",
            "Hive / SID",
            "Rule ID",
            "Value Name",
            "Value",
            "Status",
            "Error",
        )

        for r in action_results:
            hive_sid = f"{r.hive}\\{r.sid}" if r.sid else r.hive
            style = status_styles.get(r.status, "white")
            table.add_row(
                r.computer,
                hive_sid,
                str(r.rule_id or ""),
                r.value_name,
                f"{r.value} ({r.property_type})",
                f"[{style}]{r.status}[/{style}]",
                r.error or "",
            )

        print("\n[bold]--- REGISTRY RESULTS ---")
        console.print(table)

    if cmd_results:
        cmd_table = Table(
            "Computer",
            "Rule ID",
            "Step",
            "Command",
            "Exit Code",
            "Status",
            "Error",
        )

        for c in cmd_results:
            style = status_styles.get(c.status, "white")
            cmd_preview = c.command if len(c.command) <= 70 else f"{c.command[:67]}..."
            cmd_table.add_row(
                c.computer,
                str(c.rule_id or ""),
                str(c.step_index),
                cmd_preview,
                "" if c.exit_code is None else str(c.exit_code),
                f"[{style}]{c.status}[/{style}]",
                c.error or "",
            )

        print("\n[bold]--- COMMAND RESULTS ---")
        console.print(cmd_table)

    if action_results or cmd_results:
        s = run_result.summary
        print(
            f"\n[bold]Summary:[/bold] total={s.total} | "
            f"[green]succeeded={s.succeeded}[/green] | "
            f"[red]failed={s.failed}[/red] | "
            f"[yellow]unreachable={s.unreachable}[/yellow] | "
            f"[yellow]skipped={s.skipped}[/yellow]"
        )
