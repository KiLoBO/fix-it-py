from importlib.resources import files

from fix_it_py.modules.excel_loader import VulnEngine
from fix_it_py.modules.rules_loader import RuleEngine

RULES = files("fix_it_py") / "rules"
def main() -> None:
    engine = RuleEngine(str(RULES / "acas.kdl"))
    # rule = engine.find("high") # read with rule[0]
    # rule = engine.get_by_id("1234")
    rules = engine.find()

    for i in rules:
        print(f"Rule: {i.name}")
        print(f"Severity: {i.severity}")
        print(f"Risk: {i.fix.risk}")
        if i.fix.registry:
            print("Fix Type: Registry")
            print(f"   Hive: {i.fix.registry.hive}")
            print(f"   Path: {i.fix.registry.path}")
            print(f"   Value: {i.fix.registry.value}")
        if i.fix.command:
            print("Fix Type: Command")
            print(f"    Path: {i.fix.command.cmd}")

    ve = VulnEngine("acas_dummy.xlsx")
    vulns = ve.get_all()
    for v in vulns:
        print(f"Plugin ID: {v.plugin_id}")

if __name__ == "__main__":
    main()
