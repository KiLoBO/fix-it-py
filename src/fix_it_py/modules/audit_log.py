import csv
import json
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import pandas as pd
from pydantic import BaseModel, ConfigDict

from fix_it_py.modules.excel_loader import Finding, _read_export
from fix_it_py.modules.join_data import Remediation
from fix_it_py.modules.network_config import NetworkConfig
from fix_it_py.modules.remediator import RemediationRunResult


class UnfixedFindingEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    plugin_id: int
    stig_id: str
    host: str
    ip: str
    is_vpn: bool
    reason: str


class AuditArtifacts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    json_log: Path
    csv_log: Path
    retry_csv: Path | None = None
    unfixed_count: int = 0
    unfixed_hosts: list[str] = []


def _target_host_for_finding(f: Finding) -> str:
    return f.hostname or str(f.ip)


def _extract_row_host_and_stig(row: pd.Series) -> tuple[int, str, str, str]:
    """Return `(plugin_id, stig_id_upper, host_upper, ip_str)` from a raw ACAS DataFrame row."""
    plugin_id = int(row["Plugin"])
    plugin_full = str(row["Plugin Name"] or "")
    ip_str = str(row["IP Address"] or "").strip()

    raw_nb = row.get("NetBIOS Name", "")
    netbios = "" if pd.isna(raw_nb) else str(raw_nb)
    hostname = netbios.split("\\")[-1].strip()
    target_host = (hostname or ip_str).upper()

    parts = plugin_full.split(" - ", 1)
    left_side = parts[0] if parts else ""
    stig_parts = left_side.split(":", 1)
    stig_id = stig_parts[1].strip().upper() if len(stig_parts) > 1 else ""

    return plugin_id, stig_id, target_host, ip_str


def resolve_unfixed_findings(
    remediations: Iterable[Remediation],
    run_result: RemediationRunResult,
    network_config: NetworkConfig | None = None,
) -> list[UnfixedFindingEntry]:
    """Identify matched findings whose `(rule_id, host)` actions did not all succeed."""
    net_cfg = network_config or NetworkConfig()

    outcomes: dict[tuple[str, str], list[tuple[str, str | None]]] = defaultdict(list)

    for reg_res in run_result.all_results:
        rid = (reg_res.rule_id or "").strip().upper()
        req = reg_res.requested_computer.strip().upper()
        detail = reg_res.error
        if reg_res.status == "skipped" and reg_res.sid == "NoneLoaded":
            detail = detail or "No loaded user hives in HKEY_USERS"
        outcomes[(rid, req)].append((reg_res.status, detail))

    for cmd_res in run_result.all_command_results:
        rid = (cmd_res.rule_id or "").strip().upper()
        req = cmd_res.requested_computer.strip().upper()
        outcomes[(rid, req)].append((cmd_res.status, cmd_res.error))

    unfixed: list[UnfixedFindingEntry] = []
    seen_entries: set[tuple[str, int, str, str]] = set()

    for rem in remediations:
        rid_upper = rem.rule.id.strip().upper()
        for f in rem.findings:
            host = _target_host_for_finding(f)
            host_upper = host.strip().upper()
            records = outcomes.get((rid_upper, host_upper), [])

            if records and all(status == "success" for status, _ in records):
                continue

            if not records:
                reason = "no_result_recorded"
            else:
                bad = [
                    f"{st}: {err}" if err else st
                    for st, err in records
                    if st != "success"
                ]
                reason = "; ".join(dict.fromkeys(bad))

            dedup = (rid_upper, f.plugin_id, host_upper, str(f.ip))
            if dedup in seen_entries:
                continue
            seen_entries.add(dedup)

            unfixed.append(
                UnfixedFindingEntry(
                    rule_id=rem.rule.id,
                    plugin_id=f.plugin_id,
                    stig_id=f.stig_id,
                    host=host,
                    ip=str(f.ip),
                    is_vpn=net_cfg.is_vpn_ip(f.ip),
                    reason=reason,
                )
            )

    return unfixed


def write_audit_artifacts(
    *,
    export_path: Path,
    remediations: Iterable[Remediation],
    run_result: RemediationRunResult,
    log_dir: Path,
    network_config: NetworkConfig | None = None,
    applied_filters: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> AuditArtifacts:
    """Write JSON + CSV remediation audit logs and a filtered ACAS retry CSV when needed."""
    net_cfg = network_config or NetworkConfig()
    rem_list = list(remediations)
    ts = now or datetime.now().astimezone()
    stamp = ts.strftime("%Y%m%d_%H%M%S")
    iso_ts = ts.isoformat(timespec="seconds")

    log_dir.mkdir(parents=True, exist_ok=True)
    json_path = log_dir / f"remediation_{stamp}.json"
    csv_path = log_dir / f"remediation_{stamp}.csv"

    host_ip_lookup: dict[str, IPv4Address] = {}
    for rem in rem_list:
        for f in rem.findings:
            host_ip_lookup[_target_host_for_finding(f).upper()] = f.ip

    unfixed = resolve_unfixed_findings(rem_list, run_result, net_cfg)
    unfixed_hosts = sorted({u.host for u in unfixed})

    # 1. Write flat CSV action audit log
    fieldnames = [
        "timestamp",
        "requested_computer",
        "computer",
        "ip",
        "is_vpn",
        "rule_id",
        "action_type",
        "target",
        "detail",
        "status",
        "exit_code",
        "error",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()

        for r in run_result.all_results:
            ip_obj = host_ip_lookup.get(r.requested_computer.strip().upper())
            hive_target = f"{r.hive}\\{r.sid}" if r.sid else r.hive
            writer.writerow(
                {
                    "timestamp": iso_ts,
                    "requested_computer": r.requested_computer,
                    "computer": r.computer,
                    "ip": str(ip_obj) if ip_obj else "",
                    "is_vpn": net_cfg.is_vpn_ip(ip_obj) if ip_obj else False,
                    "rule_id": r.rule_id or "",
                    "action_type": "registry",
                    "target": f"{hive_target}\\{r.sub_path}",
                    "detail": f"{r.value_name}={r.value} ({r.property_type})",
                    "status": r.status,
                    "exit_code": "",
                    "error": r.error or "",
                }
            )

        for c in run_result.all_command_results:
            ip_obj = host_ip_lookup.get(c.requested_computer.strip().upper())
            writer.writerow(
                {
                    "timestamp": iso_ts,
                    "requested_computer": c.requested_computer,
                    "computer": c.computer,
                    "ip": str(ip_obj) if ip_obj else "",
                    "is_vpn": net_cfg.is_vpn_ip(ip_obj) if ip_obj else False,
                    "rule_id": c.rule_id or "",
                    "action_type": "command",
                    "target": f"step {c.step_index}",
                    "detail": c.command,
                    "status": c.status,
                    "exit_code": "" if c.exit_code is None else c.exit_code,
                    "error": c.error or "",
                }
            )

    # 2. Write filtered ACAS retry CSV when any finding was not remediated
    retry_path: Path | None = None
    if unfixed:
        retry_path = log_dir / f"retry_{stamp}.csv"
        raw_df = _read_export(export_path)

        unfixed_keys: set[tuple[int, str, str, str]] = {
            (u.plugin_id, u.stig_id.strip().upper(), u.host.strip().upper(), u.ip)
            for u in unfixed
        }

        keep_mask = [
            _extract_row_host_and_stig(row) in unfixed_keys
            for _, row in raw_df.iterrows()
        ]
        retry_df = raw_df.loc[keep_mask]
        retry_df.to_csv(retry_path, index=False, encoding="utf-8-sig")

    # 3. Write structured JSON audit manifest
    audit_payload = {
        "timestamp": iso_ts,
        "source_export": str(export_path),
        "filters": applied_filters or {},
        "vpn_subnets": [str(s.network) for s in net_cfg.vpn_subnets],
        "summary": run_result.summary.model_dump(),
        "unfixed_count": len(unfixed),
        "unfixed_hosts": unfixed_hosts,
        "retry_csv": str(retry_path) if retry_path else None,
        "unfixed_findings": [u.model_dump() for u in unfixed],
        "registry_results": [r.model_dump() for r in run_result.all_results],
        "command_results": [c.model_dump() for c in run_result.all_command_results],
    }
    json_path.write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")

    return AuditArtifacts(
        json_log=json_path,
        csv_log=csv_path,
        retry_csv=retry_path,
        unfixed_count=len(unfixed),
        unfixed_hosts=unfixed_hosts,
    )
