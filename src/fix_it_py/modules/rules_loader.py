from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

import rkdl
from pydantic import BaseModel, ConfigDict, ValidationError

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
    registry: RegistryFix | None = None
    command: CommandFix | None = None


class References(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plugin_id: int | None = None
    stig: str | None = None
    stig_rule: str | None = None


class Rule(BaseModel):
    """1 entire rule from the KDL file. Includes all attributes."""

    model_config = ConfigDict(extra="forbid")

    id: int
    name: str
    severity: Severity
    category: str | None = None
    description: str | None = None
    notes: str | None = None

    fix: Fix
    references: References | None = None


class RuleError(BaseModel):
    rule_id: str
    message: str


def load_rules(path: str | Path) -> tuple[list[Rule], list[RuleError]]:
    doc: rkdl.Document = rkdl.load(path)
    rules: list[Rule] = []
    errors: list[RuleError] = []

    for rule_node in iter_rules(doc):
        try:
            rules.append(Rule.model_validate(node_to_dict(rule_node)))
        except ValidationError as e:
            errors.append(
                RuleError(
                    rule_id=str(prop(rule_node, "id") or "unknown"), message=str(e)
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

    # Handle nested fix types
    if fix_node:
        registry_node = fix_node.get("registry")
        command_node = fix_node.get("command")

        if registry_node:
            fix_data["registry"] = {
                "hive": child_value(registry_node, "hive"),
                "path": child_value(registry_node, "path"),
                "value_name": child_value(registry_node, "value_name"),
                "value": child_value(registry_node, "value"),
                "value_type": child_value(registry_node, "value_type"),
            }
        elif command_node:
            fix_data["command"] = {
                "cmd": child_value(command_node, "cmd"),
            }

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
        self.by_id: dict[int, Rule] = {}
        for rule in self.rules:
            if rule.id in self.by_id:
                raise ValueError(f"Duplicate rule id {rule.id} in {self.rules_file}")
            self.by_id[rule.id] = rule

    def get_by_id(self, rule_id: int) -> Rule | None:
        return self.by_id.get(rule_id)

    def find(self, severity: Severity | None = None) -> list[Rule]:
        if severity is None:
            return list(self.rules)
        return [r for r in self.rules if r.severity == severity]

    def get_high_severity(self) -> list[Rule]:
        return self.find(Severity.high)

    def __len__(self):
        return len(self.rules)
