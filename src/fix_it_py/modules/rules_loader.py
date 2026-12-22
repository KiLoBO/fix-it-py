from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

import rkdl
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from fix_it_py.modules.models import Severity


class RegistryFix(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hive: Literal["HKCU", "HKLM"]
    path: str
    value_name: str
    value: Any
    value_type: Literal[
        "DWord", "QWord", "String", "ExpandString", "MultiString", "Binary"
    ]


class CommandFix(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cmd: str


class Fix(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk: Literal["low", "medium", "high"] = "medium"
    registry: list[RegistryFix] = Field(default_factory=list)
    command: list[CommandFix] = Field(default_factory=list)

    @field_validator("registry", mode="before")
    @classmethod
    def _coerce_registry_list(cls, v: Any) -> Any:
        if v is None:
            return []
        if isinstance(v, (RegistryFix, dict)):
            return [v]
        return v

    @field_validator("command", mode="before")
    @classmethod
    def _coerce_command_list(cls, v: Any) -> Any:
        if v is None:
            return []
        if isinstance(v, (CommandFix, dict)):
            return [v]
        return v

    @model_validator(mode="after")
    def _require_fix_action(self) -> "Fix":
        if not self.registry and not self.command:
            raise ValueError(
                "fix must define at least one 'registry' block or a 'command' block"
            )
        return self


class References(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plugin_id: int | None = None
    stig: str | None = None
    stig_rule: str | None = None


class Rule(BaseModel):
    """1 entire rule from the KDL file. Includes all attributes."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    name: str
    severity: Severity
    category: str | None = None
    description: str | None = None
    notes: str | None = None

    fix: Fix
    references: References | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _normalize_id(cls, v: Any) -> Any:
        if v is None:
            return v
        return str(v).strip()


class RuleError(BaseModel):
    rule_id: str
    message: str


def iter_includes(doc: rkdl.Document) -> Iterator[rkdl.Node]:
    """Yield all `include` nodes, both at top level and inside `rules{}`."""
    yield from doc.iter("include")

    rules_container = doc.get("rules")
    if rules_container is not None and rules_container.children is not None:
        for child in rules_container.children:
            if child.name == "include":
                yield child


def resolve_include(current_file: Path, include_node: rkdl.Node) -> Path | None:
    """Resolve include path relative to the currrent file."""
    path_str: str | None = None

    if include_node.args:
        path_str = str(include_node.args[0])
    else:
        path_str = prop(include_node, "path") or prop(include_node, "file")

    if not isinstance(path_str, str) or not path_str.strip():
        return None

    include_path = Path(path_str.strip())
    if not include_path.is_absolute():
        include_path = (current_file.parent / include_path).resolve()
    else:
        include_path = include_path.resolve()

    return include_path


# def load_rules(path: str | Path) -> tuple[list[Rule], list[RuleError]]:
#     doc: rkdl.Document = rkdl.load(path)
#     rules: list[Rule] = []
#     errors: list[RuleError] = []

#     for rule_node in iter_rules(doc):
#         try:
#             rules.append(Rule.model_validate(node_to_dict(rule_node)))
#         except ValidationError as e:
#             errors.append(
#                 RuleError(
#                     rule_id=str(prop(rule_node, "id") or "unknown"), message=str(e)
#                 )
#             )

#     return rules, errors


def load_rules(
    path: str | Path, *, _seen: set[Path] | None = None
) -> tuple[list[Rule], list[RuleError]]:
    """Load rules from a KDL file, supporting recursive includes."""
    path = Path(path).resolve()
    if _seen is None:
        _seen = set()
    if path in _seen:
        return [], [
            RuleError(
                rule_id="include",
                message=f"Circular include detected for: {path}",
            )
        ]
    _seen.add(path)

    try:
        doc: rkdl.Document = rkdl.load(path)
    except Exception as e:  # noqa: BLE001
        return [], [RuleError(rule_id="file", message=f"Failed to load {path}: {e}")]

    rules: list[Rule] = []
    errors: list[RuleError] = []

    # Process includes (both top-level and inside rules {})
    for include_node in iter_includes(doc):
        include_path = resolve_include(path, include_node)
        if include_path is None:
            errors.append(
                RuleError(
                    rule_id="include",
                    message=f"Invalid include path in {path}",
                )
            )
            continue

        sub_rules, sub_errors = load_rules(include_path, _seen=_seen)
        rules.extend(sub_rules)
        errors.extend(sub_errors)

    # Then load rules defined in this file
    for rule_node in iter_rules(doc):
        try:
            rules.append(Rule.model_validate(node_to_dict(rule_node)))
        except ValidationError as e:
            errors.append(
                RuleError(
                    rule_id=str(prop(rule_node, "id") or "unknown"),
                    message=str(e),
                )
            )

    return rules, errors


def iter_rules(doc: rkdl.Document) -> Iterator[rkdl.Node]:
    rules_container = doc.get("rules")
    if rules_container is not None and rules_container.children is not None:
        for child in rules_container.children:
            if child.name == "rule":
                yield child
        return
    yield from doc.iter("rule")


def prop(node: rkdl.Node, key: str, default: Any = None) -> Any:
    return node.props.get(key, default)


def child_value(node: rkdl.Node | None, name: str, default: Any = None) -> Any:
    if not node:
        return default
    child = node.get(name)
    if child is None or not child.args:
        return default
    return child.args[0]


def node_to_dict(node: rkdl.Node) -> dict:
    """Convert rkdl Node to dict for the new nested fix structure."""
    fix_node = node.get("fix")
    refs_node = node.get("references")

    fix_data: dict = {"risk": child_value(fix_node, "risk", "medium")}

    # Handle nested fix types (multiple registry and/or command blocks)
    if fix_node:
        registry_nodes = [
            child for child in (fix_node.children or []) if child.name == "registry"
        ]
        command_nodes = [
            child for child in (fix_node.children or []) if child.name == "command"
        ]

        if registry_nodes:
            fix_data["registry"] = [
                {
                    "hive": child_value(reg_node, "hive"),
                    "path": child_value(reg_node, "path"),
                    "value_name": child_value(reg_node, "value_name"),
                    "value": child_value(reg_node, "value"),
                    "value_type": child_value(reg_node, "value_type"),
                }
                for reg_node in registry_nodes
            ]
        if command_nodes:
            fix_data["command"] = [
                {
                    "cmd": child_value(cmd_node, "cmd"),
                }
                for cmd_node in command_nodes
            ]

    return {
        "id": prop(node, "id"),
        "name": child_value(node, "name"),
        "severity": child_value(node, "severity", "medium"),
        "category": child_value(node, "category"),
        "description": child_value(node, "description"),
        "notes": child_value(node, "notes"),
        "fix": fix_data,
        "references": {
            "plugin_id": child_value(refs_node, "plugin_id"),
            "stig": child_value(refs_node, "stig"),
            "stig_rule": child_value(refs_node, "stig_rule"),
        }
        if refs_node
        else None,
    }


class RuleEngine:
    def __init__(self, rules_file: str | Path):
        self.rules_file = Path(rules_file)
        self.rules, self.errors = load_rules(self.rules_file)
        self.by_id: dict[str, Rule] = {}
        self.by_plugin_id: dict[int, Rule] = {}
        for rule in self.rules:
            norm_id = rule.id.upper()
            if norm_id in self.by_id:
                raise ValueError(f"Duplicate rule id {rule.id} in {self.rules_file}")
            self.by_id[norm_id] = rule

            if rule.references and rule.references.plugin_id is not None:
                pid = rule.references.plugin_id
                if pid in self.by_plugin_id:
                    raise ValueError(
                        f"Duplicate references.plugin_id {pid} in {self.rules_file}"
                    )
                self.by_plugin_id[pid] = rule

    def get_by_id(self, rule_id: str) -> Rule | None:
        return self.by_id.get(rule_id.strip().upper())

    def get_by_plugin_id(self, plugin_id: int) -> Rule | None:
        return self.by_plugin_id.get(plugin_id)

    def match_finding(self, stig_id: str, plugin_id: int) -> Rule | None:
        if stig_id:
            rule = self.get_by_id(stig_id)
            if rule is not None:
                return rule
        return self.get_by_plugin_id(plugin_id)

    def find(self, severity: Severity | None = None) -> list[Rule]:
        if severity is None:
            return list(self.rules)
        return [r for r in self.rules if r.severity == severity]

    def get_high_severity(self) -> list[Rule]:
        return self.find(Severity.high)

    def __len__(self):
        return len(self.rules)
