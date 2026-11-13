from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

import rkdl
from pydantic import BaseModel, ConfigDict, Field


class RegistryFix(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hive: str
    path: str
    value_name: str
    value: Any
    value_type: Literal["DWord", "QWord", "String", "ExpandString", "MultiString", "Binary"]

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

    plugin_id: str | None = None
    stig: str | None = None
    stig_rule: str | None = None

class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    id: str = Field(alias="id")
    name: str
    severity: Literal["low", "medium", "high"]
    category: str | None = None
    description: str | None = None
    notes: str | None = None

    fix: Fix
    references: References | None = None


def load_rules(path: str | Path) -> list[Rule]:
    """Load rules from a KDL file."""
    doc: rkdl.Document = rkdl.load(path)
    rules: list[Rule] = []

    for rule_node in iter_rules(doc):
        try:
            rule_dict = node_to_dict(rule_node)
            rule = Rule.model_validate(rule_dict)
            rules.append(rule)
        except Exception as e:  # noqa: BLE001
            rule_id = prop(rule_node, "id") or "unknown"
            print(f"⚠️  Failed to parse rule {rule_id}: {e}")

    print(f"✅ Loaded {len(rules)} rules from {path}")
    return rules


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


# ========================== RuleEngine ==========================


class RuleEngine:
    def __init__(self, rules_file: str | Path):
        self.rules_file = Path(rules_file)
        self.rules: list[Rule] = load_rules(self.rules_file)
        self.by_id: dict[str, Rule] = {rule.id: rule for rule in self.rules}

    def get_by_id(self, rule_id: str | int) -> Rule | None:
        return self.by_id.get(str(rule_id))

    def find(self, severity: str | None = None) -> list[Rule]:
        if not severity:
            return self.rules
        return [r for r in self.rules if r.severity == severity]

    def get_high_severity(self) -> list[Rule]:
        return self.find("high")

    def __len__(self):
        return len(self.rules)


# ========================== Test / Demo ==========================

if __name__ == "__main__":
    engine = RuleEngine("rules/acas.kdl")

    rule = engine.get_by_id("1040907")
    if rule:
        print(f"Rule: {rule.name}")
        print(f"Severity: {rule.severity}")
        print(f"Risk: {rule.fix.risk}")
        if rule.fix.registry:
            print("Fix Type: Registry")
            print(f"   Path: {rule.fix.registry.path}")
            print(f"   Value: {rule.fix.registry.value}")
        print("✅ New nested fix format is working!")


# def load_rules(path: str | Path) -> list[Rule]:
#     doc: rkdl.Document = rkdl.load(path)

#     rules: list[Rule] = []

#     for rule_node in iter_rules(doc):
#         try:
#             rule_dict = node_to_dict(rule_node)
#             rule = Rule.model_validate(rule_dict)
#             rules.append(rule)
#         except Exception as e:
#             rule_id = prop(rule_node, "id") or "unknown"
#             print(f"Failed to parse rule {rule_id}: {e}")

#     print(f"Loaded {len(rules)} rules from {path}")
#     return rules

# def iter_rules(doc: rkdl.Document) -> Iterator[rkdl.Node]:
#     rules_container = doc.get("rules")
#     if rules_container is not None and rules_container.children is not None:
#         for child in rules_container.children:
#             if child.name == "rule":
#                 yield child
        
#         return
    
#     yield from doc.iter("rule")

# def prop(node: rkdl.Node, key: str, default: Any = None) -> Any:
#     return node.props.get(key, default)

# def child_value(node: rkdl.Node | None, name: str, default: Any = None) -> Any:
#     """
#     Get the first argument of a direct child node.
#     """

#     if not node:
#         return default
#     child = node.get(name)
#     if child is None or not child.args:
#         return default
#     return child.args[0]

# def node_to_dict(node: rkdl.Node) -> dict:
#     fix_node = node.get("fix")
#     refs_node = node.get("references")

#     return {
#         "id": prop(node, "id"),
#         "name": child_value(node, "name"),
#         "severity": child_value(node, "severity", "medium"),
#         "category": child_value(node, "category"),
#         "description": child_value(node, "description"),
#         "notes": child_value(node, "notes"),
#         "fix": {
#             "type": child_value(fix_node, "type"),
#             "hive": child_value(fix_node, "hive"),
#             "path": child_value(fix_node, "path"),
#             "value_name": child_value(fix_node, "value_name"),
#             "value": child_value(fix_node, "value"),
#             "value_type": child_value(fix_node, "value_type"),
#             "cmd": child_value(fix_node, "cmd"),
#             "risk": child_value(fix_node, "risk", "medium"),
#         },
#         "references": {
#             "plugin_id": child_value(refs_node, "plugin_id"),
#             "stig": child_value(refs_node, "stig"),
#             "stig_rule": child_value(refs_node, "stig_rule"),
#         } if refs_node else None,
#     }


# def find_rules(
#     rules: list[Rule],
#     *,
#     rule_id: str | int | None = None,
#     severity: str | None = None,
#     category: str | None = None,
# ) -> list[Rule]:

#     results = rules

#     if rule_id is not None:
#         rid = str(rule_id)
#         results = [r for r in results if r.id == rid]
#     if severity is not None:
#         results = [r for r in results if r.severity == severity]
#     if category is not None:
#         results = [r for r in results if r.category == category]

#     return results


# if __name__ == "__main__":
#     rules = load_rules("rules/acas.kdl")

#     # print("\n=== High Severity Rules ===")

#     # for i in find_rules(rules, severity="high"):
#     #     print(f"{i.id} | {i.name}")
#     #     print(f"    Fix: {i.fix.type} | Risk: {i.fix.risk}")
#     #     if i.references and i.references.stig:
#     #         print(f"    STIG: {i.references.stig}")
#     #     print("-" * 80)

#     print("\n=== Rule by id ===")
#     matches = find_rules(rules, rule_id=1040907)
#     if matches:
#         print(matches[0])



####### BIG CHANGES
# Created separate models: RegistryFix, CommandFix, and a container Fix.
# Updated node_to_dict() to look for nested nodes (registry {} or command {}) instead of a type field.
# Simplified Fix model — it now contains the actual fix data directly under the correct key.
# Updated RuleEngine slightly for cleanliness.