from importlib.resources import files

from fix_it_py.modules.rules_loader import RuleEngine

RULES = files("fix_it_py") / "rules"
def main() -> None:
    engine = RuleEngine(str(RULES / "acas.kdl"))
    # rule = engine.find("high") # read with rule[0]
    rule = engine.get_by_id("1234")
    if rule:
        print(f"Rule: {rule.name}")
        print(f"Severity: {rule.severity}")
        print(f"Risk: {rule.fix.risk}")
        if rule.fix.registry:
            print("Fix Type: Registry")
            print(f"   Path: {rule.fix.registry.path}")
            print(f"   Value: {rule.fix.registry.value}")
        if rule.fix.command:
            print("Fix Type: Command")
            print(f"    Path: {rule.fix.command.cmd}")
        print("✅ New nested fix format is working!")

if __name__ == "__main__":
    main()
