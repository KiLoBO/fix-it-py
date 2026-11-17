from ipaddress import IPv4Address
from pathlib import Path

import pandas as pd
from pydantic import BaseModel, ConfigDict, TypeAdapter

from fix_it_py.modules.models import Severity


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plugin_id: int
    plugin_name: str
    rule_title: str
    stig_id: str
    rule_id: str
    stig_name: str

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

DERIVED_FIELDS = {
    "hostname",
    "rule_title",
    "stig_id",
    "rule_id",
    "stig_name",
}


def _read_export(path: Path) -> pd.DataFrame:
    match path.suffix.lower():
        case ".csv":
            return pd.read_csv(path, encoding="utf-8-sig")
        case ".xlsx":
            return pd.read_excel(path)
        case _:
            raise ValueError(f"Unsupported export format: {path.suffix}")


def load_findings(acas_export: str | Path) -> list[Finding]:
    """Load findings from ACAS export (csv or excel)"""
    df = _read_export(Path(acas_export)).rename(columns=COLUMN_MAP)
    plugin_full = df["plugin_name"]

    missing = set(Finding.model_fields) - DERIVED_FIELDS - set(df.columns)
    if missing:
        raise ValueError(
            f"Export is missing expected columns: {sorted(missing)}. "
            f"Found: {sorted(df.columns)}"
        )
    df["severity"] = df["severity"].str.lower()
    df["netbios"] = df["netbios"].fillna("")
    df["hostname"] = df["netbios"].str.split("\\").str[-1]

    parts = plugin_full.str.split(" - ", n=1)
    left_side = parts.str[0]

    df["stig_id"] = left_side.str.split(":", n=1).str[1].fillna("")
    df["rule_title"] = parts.str[1].str.split(":", n=1).str[0].fillna("")

    rest = parts.str[1].str.split(":", n=1).str[1]

    df["rule_id"] = rest.str.split(":").str[0]
    df["stig_name"] = rest.str.split(":").str[1]

    records = df[list(Finding.model_fields)].to_dict("records")
    return _FINDINGS.validate_python(records)


class VulnEngine:
    def __init__(self, acas_export: str | Path):
        self.acas_export = Path(acas_export)
        self.findings: list[Finding] = load_findings(self.acas_export)

    def get_all(
        self, 
        severity: Severity | None = None,
        ip: IPv4Address | None = None,
        hostname: str | None = None,
        rule_title: str | None = None,
        stig_id: str | None = None,
        rule_id: str | None = None,
        stig_name: str | None = None,
    ) -> list[Finding]:

        if hostname:
            hostname = hostname.split('.', 1)[0].upper()
            
        filters = {
            k: v
            for k, v in {
                "severity": severity,
                "ip": ip,
                "hostname": hostname,
                "rule_title": rule_title,
                "stig_id": stig_id,
                "rule_id": rule_id,
                "stig_name": stig_name,
            }.items()
            if v is not None
        }

        if not filters:
            return list(self.findings)
        
        return [
            f for f in self.findings
            if all(getattr(f, attr) == value for attr, value in filters.items())
        ]

        # if severity is None:
        #     return list(self.findings)
        # return [f for f in self.findings if f.severity == severity]
