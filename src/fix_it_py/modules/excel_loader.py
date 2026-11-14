from ipaddress import IPv4Address
from pathlib import Path

import pandas as pd
from pydantic import BaseModel, ConfigDict, TypeAdapter

from fix_it_py.modules.models import Severity


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plugin_id: int
    plugin_name: str
    severity: Severity
    ip: IPv4Address
    netbios: str
    hostname: str


_FINDINGS = TypeAdapter(list[Finding])

COLUMN_MAP = {
    "Plugin": "plugin_id",
    "Plugin Name": "plugin_name",
    "Severity": "severity",
    "IP Address": "ip",
    "NetBIOS Name": "netbios",
}


def load_findings(acas_export: str | Path) -> list[Finding]:
    """Load findings from ACAS export"""
    df = pd.read_excel(acas_export).rename(columns=COLUMN_MAP)
    df["severity"] = df["severity"].str.lower()
    df["netbios"] = df["netbios"].fillna("")
    df["hostname"] = df["netbios"].str.split("\\").str[-1]

    records = df[list(Finding.model_fields)].to_dict("records")
    return _FINDINGS.validate_python(records)


class VulnEngine:
    def __init__(self, acas_export: str | Path):
        self.acas_export = Path(acas_export)
        self.findings: list[Finding] = load_findings(self.acas_export)

    def get_all(self, severity: Severity | None = None) -> list[Finding]:
        if severity is None:
            return list(self.findings)
        return [f for f in self.findings if f.severity == severity]
