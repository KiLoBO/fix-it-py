from collections.abc import Iterable
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated

import typer
from rich import print
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from fix_it_py.modules.audit_log import AuditArtifacts
from fix_it_py.modules.excel_loader import Finding
from fix_it_py.modules.join_data import MatchResult
from fix_it_py.modules.models import FixType, RiskLevel, Severity
from fix_it_py.modules.network_config import NetworkConfig, load_network_config
from fix_it_py.modules.remediator import HostProgressEvent, RemediationRunResult
from fix_it_py.modules.rules_loader import RuleError
from fix_it_py.modules.services import (
    FindingFilterCriteria,
    build_remediation_plan,
    compute_export_summary,
    execute_remediation_plan,
    generate_scaffold,
    load_rule_engine,
    query_findings,
)

console = Console()
app = typer.Typer(no_args_is_help=True)

ExportArg = Annotated[
    Path, typer.Argument(exists=True, dir_okay=False, help="ACAS export (.csv/.xlsx)")
]
SeverityOpt = Annotated[
    Severity | None,
    typer.Option(case_sensitive=False, help="Only include this severity"),
]
RiskOpt = Annotated[
    RiskLevel | None,
    typer.Option(case_sensitive=False, help="Only include rules with this fix risk"),
]
FixTypeOpt = Annotated[
    FixType | None,
    typer.Option(
        "--fix-type",
        case_sensitive=False,
        help="Only include registry or command fixes",
    ),
]
RulesOpt = Annotated[
    Path | None,
    typer.Option(exists=True, dir_okay=False, help="Rules file (default: bundled)"),
]
ConfigOpt = Annotated[
    Path | None,
    typer.Option(
        "--config",
        exists=True,
        dir_okay=False,
        help="Network/VPN KDL config file (default: ./fix-it.kdl or bundled config.kdl)",
    ),
]
IpOpt = Annotated[
    IPv4Address | None,
    typer.Option(help="Filter findings on a specified IP address"),
]
SubnetOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--subnet",
        help="Filter findings within one or more IPv4 CIDR subnets (repeatable, e.g. --subnet 10.10.20.0/24)",
    ),
]
VpnSubnetOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--vpn-subnet",
        help="Add/override VPN IPv4 CIDR subnet(s) for this run (repeatable)",
    ),
]
VpnOnlyOpt = Annotated[
    bool,
    typer.Option("--vpn-only", help="Only include findings on configured VPN subnets"),
]
ExcludeVpnOpt = Annotated[
    bool,
    typer.Option("--exclude-vpn", help="Exclude findings on configured VPN subnets"),
]
HostnameOpt = Annotated[
    str | None,
    typer.Option(help="Filter findings on a specified hostname"),
]
PluginIdOpt = Annotated[
    int | None,
    typer.Option("--plugin-id", help="Filter findings by ACAS Plugin ID"),
]
RuleTitleOpt = Annotated[
    str | None,
    typer.Option(
        help="Filter findings by full rule title (e.g. All Wi-Fi Direct adapters must be disabled on the system.)"
    ),
]
StigIdOpt = Annotated[
    str | None,
    typer.Option(help="Filter findings by STIG ID (e.g. WN11-SO-000280)"),
]
RuleIdOpt = Annotated[
    str | None,
    typer.Option(help="Filter findings by STIG Rule ID (e.g. SV-253476r1210304_rule)"),
]
StigNameOpt = Annotated[
    str | None,
    typer.Option(help="Filter findings by STIG Name (e.g. Microsoft_Windows_11_STIG)"),
]


def _print_rule_errors(errors: Iterable[RuleError]) -> None:
    for err in errors:
        print(f"[bold red]\nSkipped rule {err.rule_id}: {err.message}")


def _load_net_cfg(config: Path | None, vpn_subnet: list[str] | None) -> NetworkConfig:
    try:
        return load_network_config(config, extra_vpn_subnets=vpn_subnet or ())
    except (TypeError, ValueError) as exc:
        print(f"[bold red]{exc}")
        raise typer.Exit(code=1) from exc


def _print_finding(f: Finding, t: Table, net_cfg: NetworkConfig) -> None:
    stig_id = f.stig_id[:60]
    ip_display = f"{f.ip} [cyan][VPN][/cyan]" if net_cfg.is_vpn_ip(f.ip) else f"{f.ip}"

    t.add_row(
        f"{f.severity}",
        ip_display,
        f"{f.hostname}",
        f"{f.rule_title}",
        f"{stig_id}",
        f"{f.rule_id}",
        f"{f.stig_name}",
    )


def _print_remediations(
    match: MatchResult, net_cfg: NetworkConfig | None = None
) -> None:
    cfg = net_cfg or NetworkConfig()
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

        vpn_hosts = {
            (f.hostname or str(f.ip)) for f in rem.findings if cfg.is_vpn_ip(f.ip)
        }
        formatted_hosts = [
            f"{h} [cyan][VPN][/cyan]" if h in vpn_hosts else h for h in rem.hosts
        ]
        print(f"    hosts ({len(rem.hosts)}): {', '.join(formatted_hosts)}")


@app.command()
def findings(
    export: ExportArg,
    fixable: Annotated[bool, typer.Option(help="Only show fixable findings")] = False,
    rules: RulesOpt = None,
    config: ConfigOpt = None,
    severity: SeverityOpt = None,
    ip: IpOpt = None,
    subnet: SubnetOpt = None,
    vpn_subnet: VpnSubnetOpt = None,
    vpn_only: VpnOnlyOpt = False,
    exclude_vpn: ExcludeVpnOpt = False,
    hostname: HostnameOpt = None,
    plugin_id: PluginIdOpt = None,
    rule_title: RuleTitleOpt = None,
    stig_id: StigIdOpt = None,
    rule_id: RuleIdOpt = None,
    stig_name: StigNameOpt = None,
) -> None:
    """List findings from an ACAS export."""
    net_cfg = _load_net_cfg(config, vpn_subnet)
    criteria = FindingFilterCriteria(
        severity=severity,
        ip=ip,
        subnet=subnet,
        vpn_only=vpn_only,
        exclude_vpn=exclude_vpn,
        hostname=hostname,
        plugin_id=plugin_id,
        rule_title=rule_title,
        stig_id=stig_id,
        rule_id=rule_id,
        stig_name=stig_name,
    )

    try:
        if fixable:
            plan_bundle = build_remediation_plan(
                export, criteria, rules_path=rules, net_cfg=net_cfg
            )
            _print_rule_errors(plan_bundle.rule_errors)
            results = [f for r in plan_bundle.match.remediations for f in r.findings]
        else:
            results = query_findings(export, criteria, net_cfg=net_cfg)
    except ValueError as exc:
        print(f"[bold red]{exc}")
        raise typer.Exit(code=1) from exc

    table = Table(
        "Severity", "IP", "Hostname", "Plugin Title", "STIG ID", "Rule ID", "STIG Name"
    )

    for f in results:
        _print_finding(f, table, net_cfg)

    console.print(table)


@app.command()
def summary(
    export: ExportArg,
    rules: RulesOpt = None,
    config: ConfigOpt = None,
    vpn_subnet: VpnSubnetOpt = None,
) -> None:
    """Count findings by severity, and how many have a fix."""
    net_cfg = _load_net_cfg(config, vpn_subnet)
    stats = compute_export_summary(export, rules_path=rules, net_cfg=net_cfg)
    _print_rule_errors(stats.rule_errors)

    for sev in Severity:
        if stats.severity_counts[sev]:
            print(f"{sev:<8} {stats.severity_counts[sev]}")
    print(f"{'total':<8} {stats.total_findings}")

    print(
        f"\n{stats.fixable_findings} of {stats.total_findings} fixable ({stats.coverage:.0%})"
    )

    if stats.has_vpn_config:
        print(
            f"[cyan]VPN:[/cyan] {stats.vpn_findings_count} finding(s) across {stats.vpn_hosts_count} host(s)"
        )


@app.command()
def plan(
    export: ExportArg,
    severity: SeverityOpt = None,
    risk: RiskOpt = None,
    fix_type: FixTypeOpt = None,
    rules: RulesOpt = None,
    config: ConfigOpt = None,
    ip: IpOpt = None,
    subnet: SubnetOpt = None,
    vpn_subnet: VpnSubnetOpt = None,
    vpn_only: VpnOnlyOpt = False,
    exclude_vpn: ExcludeVpnOpt = False,
    hostname: HostnameOpt = None,
    plugin_id: PluginIdOpt = None,
    rule_title: RuleTitleOpt = None,
    stig_id: StigIdOpt = None,
    rule_id: RuleIdOpt = None,
    stig_name: StigNameOpt = None,
) -> None:
    """Show which fixes would be applied to which hosts. Runs nothing."""
    net_cfg = _load_net_cfg(config, vpn_subnet)
    criteria = FindingFilterCriteria(
        severity=severity,
        risk=risk,
        fix_type=fix_type,
        ip=ip,
        subnet=subnet,
        vpn_only=vpn_only,
        exclude_vpn=exclude_vpn,
        hostname=hostname,
        plugin_id=plugin_id,
        rule_title=rule_title,
        stig_id=stig_id,
        rule_id=rule_id,
        stig_name=stig_name,
    )
    try:
        bundle = build_remediation_plan(
            export, criteria, rules_path=rules, net_cfg=net_cfg
        )
    except ValueError as exc:
        print(f"[bold red]{exc}")
        raise typer.Exit(code=1) from exc

    _print_rule_errors(bundle.rule_errors)

    if not bundle.match.remediations:
        print("\n[bold yellow]No fixable findings matched the selected criteria.")
        return

    _print_remediations(bundle.match, net_cfg)


@app.command(help="Check external rule file.")
def checkRules(
    rule_file: RulesOpt = None,
    dump: Annotated[bool, typer.Option(help="Dump rules")] = False,
) -> None:
    if rule_file is None:
        print("\n[bold yellow]No Rules file provided, checking bundled rules.")
    rules = load_rule_engine(rule_file)
    _print_rule_errors(rules.errors)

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
    try:
        result = generate_scaffold(
            export,
            stig_name=stig_name,
            severity=severity,
            stig_id=stig_id,
            stig_label=stig_label,
            out=out,
            append=append,
            force=force,
            rules_path=rules,
            include_existing=include_existing,
            list_stigs=list_stigs,
        )
    except (FileExistsError, ValueError) as exc:
        print(f"[bold red]{exc}")
        raise typer.Exit(code=1) from exc

    if result.mode == "list_stigs":
        table = Table("STIG Name", "Findings", "Unique Controls", "Unwritten")
        for s in result.stig_summaries:
            table.add_row(
                s.stig_name,
                str(s.total_findings),
                str(s.unique_rules),
                str(s.unwritten_rules),
            )
        console.print(table)
    elif result.mode == "stdout" and result.rendered_kdl is not None:
        typer.echo(result.rendered_kdl, nl=False)
    elif result.mode == "appended":
        print(
            f"[bold green]Appended {result.selected_count} rule template(s) to {result.output_path}."
        )
    elif result.mode == "written":
        print(
            f"[bold green]Wrote {result.selected_count} rule template(s) to {result.output_path}."
        )


@app.command(help="Fix matched rules after accepting plan.")
def fix(
    export: ExportArg,
    severity: SeverityOpt = None,
    risk: RiskOpt = None,
    fix_type: FixTypeOpt = None,
    rules: RulesOpt = None,
    config: ConfigOpt = None,
    ip: IpOpt = None,
    subnet: SubnetOpt = None,
    vpn_subnet: VpnSubnetOpt = None,
    vpn_only: VpnOnlyOpt = False,
    exclude_vpn: ExcludeVpnOpt = False,
    hostname: HostnameOpt = None,
    plugin_id: PluginIdOpt = None,
    rule_title: RuleTitleOpt = None,
    stig_id: StigIdOpt = None,
    rule_id: RuleIdOpt = None,
    stig_name: StigNameOpt = None,
    workers: Annotated[
        int | None,
        typer.Option(
            "--workers",
            "-w",
            min=1,
            help="Max hosts to remediate in parallel (default: from config.kdl, 10)",
        ),
    ] = None,
    timeout: Annotated[
        int | None,
        typer.Option(
            "--timeout",
            min=1,
            help="Per-host script timeout in seconds (default: from config.kdl, 300)",
        ),
    ] = None,
    log_dir: Annotated[
        Path,
        typer.Option(
            "--log-dir",
            file_okay=False,
            help="Directory for timestamped audit logs and retry CSV exports",
        ),
    ] = Path("logs"),
    no_log: Annotated[
        bool,
        typer.Option(
            "--no-log",
            help="Disable writing audit logs and retry CSV files",
        ),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip interactive confirmation prompt"),
    ] = False,
) -> None:
    net_cfg = _load_net_cfg(config, vpn_subnet)
    criteria = FindingFilterCriteria(
        severity=severity,
        risk=risk,
        fix_type=fix_type,
        ip=ip,
        subnet=subnet,
        vpn_only=vpn_only,
        exclude_vpn=exclude_vpn,
        hostname=hostname,
        plugin_id=plugin_id,
        rule_title=rule_title,
        stig_id=stig_id,
        rule_id=rule_id,
        stig_name=stig_name,
    )

    try:
        bundle = build_remediation_plan(
            export, criteria, rules_path=rules, net_cfg=net_cfg
        )
    except ValueError as exc:
        print(f"[bold red]{exc}")
        raise typer.Exit(code=1) from exc

    _print_rule_errors(bundle.rule_errors)

    if not bundle.match.remediations:
        print("\n[bold yellow]No fixable findings matched the selected criteria.")
        return

    print("\n[bold]--- PLAN ---")
    _print_remediations(bundle.match, net_cfg)

    total_hosts = len(bundle.target_hosts)
    effective_workers = min(workers or net_cfg.max_workers, max(total_hosts, 1))
    print(
        f"\n[dim]Target hosts: {total_hosts} | Parallel workers: {effective_workers}[/dim]"
    )

    if not yes:
        confirmed = typer.confirm("\nApply fixes?")
        if not confirmed:
            raise typer.Abort()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task("Remediating hosts...", total=total_hosts)

        def _on_host_done(event: HostProgressEvent) -> None:
            progress.update(
                task_id,
                completed=event.completed_hosts,
                description=f"Remediating hosts (last: {event.computer})",
            )

        exec_bundle = execute_remediation_plan(
            export,
            bundle.match,
            net_cfg=net_cfg,
            criteria=criteria,
            max_workers=workers,
            timeout=timeout,
            log_dir=log_dir,
            write_logs=not no_log,
            on_host_complete=_on_host_done,
        )

    _print_remediation_results(exec_bundle.run_result)

    if exec_bundle.artifacts is not None:
        _print_audit_artifacts(exec_bundle.artifacts)


def _print_audit_artifacts(artifacts: AuditArtifacts) -> None:
    print(f"\n[bold]Audit JSON:[/bold] {artifacts.json_log}")
    print(f"[bold]Audit CSV:[/bold]  {artifacts.csv_log}")
    if artifacts.retry_csv is not None:
        print(
            f"[bold yellow]Retry CSV:[/bold yellow]  {artifacts.retry_csv} "
            f"({artifacts.unfixed_count} unfixed finding(s) across "
            f"{len(artifacts.unfixed_hosts)} host(s))"
        )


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
