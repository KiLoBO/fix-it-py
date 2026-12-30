from collections.abc import Sequence
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Literal

import pandas as pd
from pydantic import BaseModel, ConfigDict, TypeAdapter

from fix_it_py.modules.models import Severity
from fix_it_py.modules.network_config import in_any_subnet, parse_ipv4_network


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
        plugin_id: int | None = None,
        subnets: Sequence[str | IPv4Network] | None = None,
        vpn_subnets: Sequence[str | IPv4Network] | None = None,
        vpn_mode: Literal["all", "only", "exclude"] = "all",
    ) -> list[Finding]:
        norm_hostname = hostname.split(".", 1)[0].upper() if hostname else None
        norm_stig_id = stig_id.strip().upper() if stig_id else None
        norm_rule_id = rule_id.strip().lower() if rule_id else None
        norm_stig_name = stig_name.strip().lower() if stig_name else None
        norm_rule_title = rule_title.strip().lower() if rule_title else None

        parsed_subnets = [parse_ipv4_network(s) for s in subnets] if subnets else None
        parsed_vpn = [parse_ipv4_network(s) for s in vpn_subnets] if vpn_subnets else []

        if vpn_mode in ("only", "exclude") and not parsed_vpn:
            raise ValueError(
                f"VPN filter mode '{vpn_mode}' requires at least one configured VPN subnet "
                "(set `vpn_subnets` in config.kdl / fix-it.kdl or pass --vpn-subnet)."
            )

        out: list[Finding] = []
        for f in self.findings:
            if severity is not None and f.severity != severity:
                continue
            if ip is not None and f.ip != ip:
                continue
            if plugin_id is not None and f.plugin_id != plugin_id:
                continue
            if norm_hostname is not None and f.hostname.upper() != norm_hostname:
                continue
            if norm_stig_id is not None and f.stig_id.strip().upper() != norm_stig_id:
                continue
            if norm_rule_id is not None and f.rule_id.strip().lower() != norm_rule_id:
                continue
            if (
                norm_stig_name is not None
                and f.stig_name.strip().lower() != norm_stig_name
            ):
                continue
            if (
                norm_rule_title is not None
                and f.rule_title.strip().lower() != norm_rule_title
            ):
                continue
            if parsed_subnets is not None and not in_any_subnet(f.ip, parsed_subnets):
                continue
            if vpn_mode == "only" and not in_any_subnet(f.ip, parsed_vpn):
                continue
            if vpn_mode == "exclude" and in_any_subnet(f.ip, parsed_vpn):
                continue
            out.append(f)

        return out
