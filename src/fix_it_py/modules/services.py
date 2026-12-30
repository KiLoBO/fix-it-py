from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from importlib.resources import files
from ipaddress import IPv4Address
from pathlib import Path
from threading import Event
from typing import Any, Literal

from fix_it_py.modules.audit_log import AuditArtifacts, write_audit_artifacts
from fix_it_py.modules.excel_loader import Finding, VulnEngine
from fix_it_py.modules.join_data import MatchResult, filter_match_result, match_findings
from fix_it_py.modules.models import FixType, RiskLevel, Severity
from fix_it_py.modules.network_config import NetworkConfig
from fix_it_py.modules.remediator import (
    HostProgressEvent,
    RemediationRunResult,
    run_remediations,
)
from fix_it_py.modules.rule_scaffold import (
    StigSummary,
    append_rules_to_kdl,
    collect_existing_identifiers,
    render_rule_block,
    render_rules_document,
    select_unique_findings,
    summarize_stigs,
)
from fix_it_py.modules.rules_loader import RuleEngine, RuleError


def default_rules_path() -> Path:
    """Return the path to the bundled base KDL rules file."""
    return Path(str(files("fix_it_py").joinpath("rules/base.kdl")))


def load_rule_engine(rules_path: str | Path | None = None) -> RuleEngine:
    """Load KDL rules from `rules_path` (or bundled `rules/base.kdl` when omitted)."""
    resolved = Path(rules_path) if rules_path is not None else default_rules_path()
    return RuleEngine(resolved)


@dataclass(frozen=True)
class FindingFilterCriteria:
    """UI-agnostic filter criteria shared by CLI and GUI workflows."""

    severity: Severity | None = None
    risk: RiskLevel | None = None
    fix_type: FixType | None = None
    ip: IPv4Address | None = None
    subnet: Sequence[str] | None = None
    vpn_only: bool = False
    exclude_vpn: bool = False
    hostname: str | None = None
    plugin_id: int | None = None
    rule_title: str | None = None
    stig_id: str | None = None
    rule_id: str | None = None
    stig_name: str | None = None

    def resolve_vpn_mode(self) -> Literal["all", "only", "exclude"]:
        if self.vpn_only and self.exclude_vpn:
            raise ValueError("Cannot combine --vpn-only and --exclude-vpn.")
        if self.vpn_only:
            return "only"
        if self.exclude_vpn:
            return "exclude"
        return "all"

    def to_audit_dict(self) -> dict[str, Any]:
        raw = {
            "severity": str(self.severity) if self.severity else None,
            "risk": str(self.risk) if self.risk else None,
            "fix_type": str(self.fix_type) if self.fix_type else None,
            "ip": str(self.ip) if self.ip else None,
            "subnet": list(self.subnet) if self.subnet else None,
            "vpn_only": True if self.vpn_only else None,
            "exclude_vpn": True if self.exclude_vpn else None,
            "hostname": self.hostname,
            "plugin_id": self.plugin_id,
            "rule_title": self.rule_title,
            "stig_id": self.stig_id,
            "rule_id": self.rule_id,
            "stig_name": self.stig_name,
        }
        return {k: v for k, v in raw.items() if v is not None}


@dataclass(frozen=True)
class ExportSummary:
    """Aggregated severity, fixability, and VPN statistics for an ACAS export."""

    severity_counts: dict[Severity, int]
    total_findings: int
    fixable_findings: int
    unmatched_findings: int
    coverage: float
    has_vpn_config: bool
    vpn_findings_count: int
    vpn_hosts_count: int
    rule_errors: tuple[RuleError, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class RemediationPlanBundle:
    """Resolved findings and matched remediations ready for preview or execution."""

    findings: list[Finding]
    match: MatchResult
    rule_errors: tuple[RuleError, ...] = field(default_factory=tuple)

    @property
    def target_hosts(self) -> list[str]:
        return sorted({host for rem in self.match.remediations for host in rem.hosts})


@dataclass(frozen=True)
class RemediationExecutionBundle:
    """Completed remediation run result along with optional written audit artifacts."""

    run_result: RemediationRunResult
    artifacts: AuditArtifacts | None = None


@dataclass(frozen=True)
class ScaffoldResult:
    """Result of scaffolding KDL rule templates or summarizing unwritten STIG controls."""

    mode: Literal["list_stigs", "stdout", "written", "appended"]
    selected_count: int = 0
    rendered_kdl: str | None = None
    output_path: Path | None = None
    stig_summaries: list[StigSummary] = field(default_factory=list)


def query_findings(
    export: str | Path,
    criteria: FindingFilterCriteria | None = None,
    *,
    net_cfg: NetworkConfig | None = None,
) -> list[Finding]:
    """Query findings from an ACAS export using structured filter criteria."""
    crit = criteria or FindingFilterCriteria()
    cfg = net_cfg or NetworkConfig()
    vpn_mode = crit.resolve_vpn_mode()

    return VulnEngine(export).get_all(
        severity=crit.severity,
        ip=crit.ip,
        hostname=crit.hostname,
        rule_title=crit.rule_title,
        stig_id=crit.stig_id,
        rule_id=crit.rule_id,
        stig_name=crit.stig_name,
        plugin_id=crit.plugin_id,
        subnets=crit.subnet,
        vpn_subnets=cfg.networks,
        vpn_mode=vpn_mode,
    )


def compute_export_summary(
    export: str | Path,
    *,
    rules_path: str | Path | None = None,
    net_cfg: NetworkConfig | None = None,
) -> ExportSummary:
    """Compute severity counts, rule coverage, and VPN host/finding counts."""
    cfg = net_cfg or NetworkConfig()
    results = VulnEngine(export).get_all()
    counts = Counter(f.severity for f in results)
    severity_counts = {sev: counts[sev] for sev in Severity}

    rule_engine = load_rule_engine(rules_path)
    match = match_findings(results, rule_engine)
    fixable = len(results) - len(match.unmatched)

    vpn_findings = (
        [f for f in results if cfg.is_vpn_ip(f.ip)] if cfg.vpn_subnets else []
    )
    vpn_hosts = {f.hostname or str(f.ip) for f in vpn_findings}

    return ExportSummary(
        severity_counts=severity_counts,
        total_findings=len(results),
        fixable_findings=fixable,
        unmatched_findings=len(match.unmatched),
        coverage=match.coverage,
        has_vpn_config=bool(cfg.vpn_subnets),
        vpn_findings_count=len(vpn_findings),
        vpn_hosts_count=len(vpn_hosts),
        rule_errors=tuple(rule_engine.errors),
    )


def build_remediation_plan(
    export: str | Path,
    criteria: FindingFilterCriteria | None = None,
    *,
    rules_path: str | Path | None = None,
    net_cfg: NetworkConfig | None = None,
) -> RemediationPlanBundle:
    """Load findings, match against rules, and apply risk / fix-type filters."""
    crit = criteria or FindingFilterCriteria()
    cfg = net_cfg or NetworkConfig()
    findings = query_findings(export, crit, net_cfg=cfg)
    rule_engine = load_rule_engine(rules_path)
    match = filter_match_result(
        match_findings(findings, rule_engine),
        risk=crit.risk,
        fix_type=crit.fix_type,
    )
    return RemediationPlanBundle(
        findings=findings,
        match=match,
        rule_errors=tuple(rule_engine.errors),
    )


def execute_remediation_plan(
    export: str | Path,
    match: MatchResult,
    *,
    net_cfg: NetworkConfig | None = None,
    criteria: FindingFilterCriteria | None = None,
    max_workers: int | None = None,
    timeout: int | None = None,
    powershell_exe: str | None = None,
    log_dir: Path | None = Path("logs"),
    write_logs: bool = True,
    on_host_complete: Callable[[HostProgressEvent], None] | None = None,
    cancel_event: Event | None = None,
) -> RemediationExecutionBundle:
    """Execute matched remediations in parallel and optionally write audit/retry artifacts."""
    cfg = net_cfg or NetworkConfig()
    resolved_workers = max_workers if max_workers is not None else cfg.max_workers
    resolved_timeout = timeout if timeout is not None else cfg.host_timeout

    run_result = run_remediations(
        match.remediations,
        powershell_exe=powershell_exe,
        timeout=resolved_timeout,
        max_workers=resolved_workers,
        on_host_complete=on_host_complete,
        cancel_event=cancel_event,
    )

    artifacts: AuditArtifacts | None = None
    if write_logs and log_dir is not None:
        artifacts = write_audit_artifacts(
            export_path=Path(export),
            remediations=match.remediations,
            run_result=run_result,
            log_dir=Path(log_dir),
            network_config=cfg,
            applied_filters=criteria.to_audit_dict() if criteria else {},
        )

    return RemediationExecutionBundle(run_result=run_result, artifacts=artifacts)


def generate_scaffold(
    export: str | Path,
    *,
    stig_name: str | None = None,
    severity: Severity | None = None,
    stig_id: str | None = None,
    stig_label: str | None = None,
    out: Path | None = None,
    append: bool = False,
    force: bool = False,
    rules_path: str | Path | None = None,
    include_existing: bool = False,
    list_stigs: bool = False,
) -> ScaffoldResult:
    """Generate or append KDL rule templates from an ACAS export, or list STIG counts."""
    vuln_engine = VulnEngine(export)

    existing_ids: set[str] = set()
    existing_plugins: set[int] = set()
    if not include_existing:
        existing_ids, existing_plugins = collect_existing_identifiers(
            rules_path or default_rules_path()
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
        return ScaffoldResult(mode="list_stigs", stig_summaries=summaries)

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
        return ScaffoldResult(
            mode="stdout",
            selected_count=len(selected),
            rendered_kdl=render_rules_document(selected, stig_label=stig_label),
        )

    if append and out.is_file() and out.read_text(encoding="utf-8").strip():
        existing_text = out.read_text(encoding="utf-8")
        blocks = [render_rule_block(f, stig_label=stig_label) for f in selected]
        updated_text = append_rules_to_kdl(existing_text, blocks)
        out.write_text(updated_text, encoding="utf-8")
        return ScaffoldResult(
            mode="appended",
            selected_count=len(selected),
            output_path=out,
        )

    if out.exists() and out.stat().st_size > 0 and not force:
        raise FileExistsError(
            f"Refusing to overwrite non-empty file {out}. "
            "Pass --force to overwrite or --append to insert into `rules { ... }`."
        )

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        render_rules_document(selected, stig_label=stig_label),
        encoding="utf-8",
    )
    return ScaffoldResult(
        mode="written",
        selected_count=len(selected),
        output_path=out,
    )
