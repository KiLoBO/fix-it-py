from collections import defaultdict
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict

from fix_it_py.modules.excel_loader import Finding
from fix_it_py.modules.models import FixType, RiskLevel
from fix_it_py.modules.rules_loader import Rule, RuleEngine


class Remediation(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule: Rule
    findings: tuple[Finding, ...]

    @property
    def hosts(self) -> list[str]:
        return sorted({f.hostname or str(f.ip) for f in self.findings})


class MatchResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    remediations: tuple[Remediation, ...]
    unmatched: tuple[Finding, ...]

    @property
    def coverage(self) -> float:
        fixable = sum(len(r.findings) for r in self.remediations)
        total = fixable + len(self.unmatched)
        return fixable / total if total else 0.0


def match_findings(findings: Iterable[Finding], engine: RuleEngine) -> MatchResult:
    grouped: dict[str, list[Finding]] = defaultdict(list)
    matched_rules: dict[str, Rule] = {}
    unmatched: list[Finding] = []

    for finding in findings:
        rule = engine.match_finding(finding.stig_id, finding.plugin_id)
        if rule is None:
            unmatched.append(finding)
            continue
        matched_rules[rule.id] = rule
        grouped[rule.id].append(finding)

    return MatchResult(
        remediations=tuple(
            Remediation(rule=matched_rules[rid], findings=tuple(fs))
            for rid, fs in grouped.items()
        ),
        unmatched=tuple(unmatched),
    )


def filter_match_result(
    match: MatchResult,
    *,
    risk: RiskLevel | None = None,
    fix_type: FixType | None = None,
) -> MatchResult:
    """Filter matched remediations by fix risk level and/or fix action type."""
    if risk is None and fix_type is None:
        return match

    kept: list[Remediation] = []
    excluded_findings: list[Finding] = list(match.unmatched)

    for rem in match.remediations:
        fix = rem.rule.fix
        if risk is not None and fix.risk != risk.value:
            excluded_findings.extend(rem.findings)
            continue
        if fix_type == FixType.registry and not fix.registry:
            excluded_findings.extend(rem.findings)
            continue
        if fix_type == FixType.command and not fix.command:
            excluded_findings.extend(rem.findings)
            continue
        kept.append(rem)

    return MatchResult(
        remediations=tuple(kept),
        unmatched=tuple(excluded_findings),
    )
