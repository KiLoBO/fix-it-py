import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import rkdl

from fix_it_py.modules.excel_loader import Finding
from fix_it_py.modules.rules_loader import iter_includes, load_rules, resolve_include

_RULE_ID_RE = re.compile(r'\brule\s+id\s*=\s*"([^"]*)"')
_PLUGIN_ID_RE = re.compile(r"\bplugin_id\s+(\d+)\b")


@dataclass(frozen=True)
class StigSummary:
    stig_name: str
    total_findings: int
    unique_rules: int
    unwritten_rules: int


def format_stig_label(stig_name: str) -> str:
    """Convert an ACAS STIG identifier like 'MS_Office_365_ProPlus_STIG' to 'MS Office 365 ProPlus'."""
    cleaned = stig_name.strip()
    if cleaned.upper().endswith("_STIG"):
        cleaned = cleaned[:-5]
    return cleaned.replace("_", " ").strip()


def escape_kdl_string(value: str) -> str:
    """Escape characters required inside a standard KDL v1/v2 double-quoted string."""
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def _collect_rule_files(root_path: Path, seen: set[Path] | None = None) -> set[Path]:
    resolved = root_path.resolve()
    if seen is None:
        seen = set()
    if resolved in seen or not resolved.is_file():
        return seen
    seen.add(resolved)

    try:
        doc = rkdl.load(resolved)
    except Exception:  # noqa: BLE001
        return seen

    for inc_node in iter_includes(doc):
        inc_path = resolve_include(resolved, inc_node)
        if inc_path is not None:
            _collect_rule_files(inc_path, seen)

    return seen


def collect_existing_identifiers(
    rules_path: str | Path | None,
) -> tuple[set[str], set[int]]:
    """Return normalized STIG IDs and plugin_ids already present in rules or in-progress templates."""
    if rules_path is None:
        return set(), set()

    root = Path(rules_path)
    if not root.is_file():
        return set(), set()

    existing_ids: set[str] = set()
    existing_plugins: set[int] = set()

    rules, _ = load_rules(root)
    for rule in rules:
        existing_ids.add(rule.id.strip().upper())
        if rule.references and rule.references.plugin_id is not None:
            existing_plugins.add(rule.references.plugin_id)

    for kdl_file in _collect_rule_files(root):
        try:
            text = kdl_file.read_text(encoding="utf-8")
        except OSError:
            continue
        for match in _RULE_ID_RE.finditer(text):
            raw_id = match.group(1).strip()
            if raw_id:
                existing_ids.add(raw_id.upper())
        for match in _PLUGIN_ID_RE.finditer(text):
            existing_plugins.add(int(match.group(1)))

    return existing_ids, existing_plugins


def select_unique_findings(
    findings: Iterable[Finding],
    *,
    existing_ids: set[str] | None = None,
    existing_plugin_ids: set[int] | None = None,
) -> list[Finding]:
    """Deduplicate findings to one per unique STIG ID / plugin_id and filter out existing rules."""
    skip_ids = {s.upper() for s in (existing_ids or set())}
    skip_plugins = set(existing_plugin_ids or set())

    seen_keys: set[tuple[str, int]] = set()
    seen_stig_ids: set[str] = set()
    selected: list[Finding] = []

    for f in findings:
        norm_stig = f.stig_id.strip().upper()
        if norm_stig and norm_stig in skip_ids:
            continue
        if f.plugin_id in skip_plugins:
            continue

        if norm_stig:
            if norm_stig in seen_stig_ids:
                continue
            seen_stig_ids.add(norm_stig)
        else:
            key = ("", f.plugin_id)
            if key in seen_keys:
                continue
            seen_keys.add(key)

        selected.append(f)

    selected.sort(key=lambda item: (item.stig_id.upper(), item.plugin_id))
    return selected


def summarize_stigs(
    findings: Iterable[Finding],
    *,
    existing_ids: set[str] | None = None,
    existing_plugin_ids: set[int] | None = None,
) -> list[StigSummary]:
    """Summarize total findings, unique controls, and unwritten controls per STIG in an export."""
    by_stig: dict[str, list[Finding]] = {}
    for f in findings:
        by_stig.setdefault(f.stig_name, []).append(f)

    summaries: list[StigSummary] = []
    for stig_name, group in sorted(by_stig.items()):
        all_unique = select_unique_findings(group)
        unwritten = select_unique_findings(
            group,
            existing_ids=existing_ids,
            existing_plugin_ids=existing_plugin_ids,
        )
        summaries.append(
            StigSummary(
                stig_name=stig_name,
                total_findings=len(group),
                unique_rules=len(all_unique),
                unwritten_rules=len(unwritten),
            )
        )
    return summaries


def render_rule_block(
    finding: Finding,
    *,
    stig_label: str | None = None,
    indent: str = "    ",
) -> str:
    """Render a single KDL rule template block matching the project's rule layout."""
    rule_id = finding.stig_id.strip() or f"PLUGIN-{finding.plugin_id}"
    title = finding.rule_title.strip().rstrip(".")
    resolved_stig = (
        stig_label if stig_label is not None else format_stig_label(finding.stig_name)
    )

    lines = [
        f'{indent}rule id="{escape_kdl_string(rule_id)}" {{',
        f'{indent}    name "{escape_kdl_string(title)}"',
        f'{indent}    severity "{finding.severity.value}"',
        "",
        f"{indent}    fix {{",
        f'{indent}        risk "low"',
        f"{indent}        registry {{",
        f'{indent}            hive ""',
        f'{indent}            path #""#',
        f'{indent}            value_name ""',
        f"{indent}            value ",
        f'{indent}            value_type ""',
        f"{indent}        }}",
        f"{indent}    }}",
        "",
        f"{indent}    references {{",
        f"{indent}        plugin_id {finding.plugin_id}",
        f'{indent}        stig "{escape_kdl_string(resolved_stig)}"',
        f'{indent}        stig_rule "{escape_kdl_string(finding.rule_id.strip())}"',
        f"{indent}    }}",
        "",
        f'{indent}    notes ""',
        f"{indent}}}",
    ]
    return "\n".join(lines)


def render_rules_document(
    findings: Iterable[Finding],
    *,
    stig_label: str | None = None,
) -> str:
    """Render a complete KDL `rules { ... }` document for the given findings."""
    blocks = [render_rule_block(f, stig_label=stig_label) for f in findings]
    if not blocks:
        return "rules {\n}\n"
    inner = "\n\n".join(blocks)
    return f"rules {{\n{inner}\n}}\n"


def append_rules_to_kdl(existing_text: str, new_blocks: list[str]) -> str:
    """Insert rendered rule blocks right before the closing `}` of an existing `rules { ... }` file."""
    if not new_blocks:
        return existing_text

    stripped = existing_text.rstrip()
    if not stripped.endswith("}"):
        raise ValueError(
            "Target KDL file does not end with a closing '}' for `rules { ... }`."
        )

    prefix = stripped[:-1].rstrip()
    addition = "\n\n".join(new_blocks)
    if prefix.endswith("{"):
        return f"{prefix}\n{addition}\n}}\n"
    return f"{prefix}\n\n{addition}\n}}\n"
