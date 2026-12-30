from collections.abc import Iterable, Sequence
from importlib.resources import files
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import rkdl
from pydantic import BaseModel, ConfigDict, Field

DEFAULT_MAX_WORKERS = 10
DEFAULT_HOST_TIMEOUT = 300


class VpnSubnet(BaseModel):
    model_config = ConfigDict(frozen=True)

    network: IPv4Network
    label: str | None = None


class NetworkConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    vpn_subnets: tuple[VpnSubnet, ...] = Field(default_factory=tuple)
    max_workers: int = Field(default=DEFAULT_MAX_WORKERS, ge=1)
    host_timeout: int = Field(default=DEFAULT_HOST_TIMEOUT, ge=1)

    @property
    def networks(self) -> tuple[IPv4Network, ...]:
        return tuple(s.network for s in self.vpn_subnets)

    def is_vpn_ip(self, ip: IPv4Address) -> bool:
        return any(ip in s.network for s in self.vpn_subnets)

    def vpn_label(self, ip: IPv4Address) -> str | None:
        for s in self.vpn_subnets:
            if ip in s.network:
                return s.label or str(s.network)
        return None


def parse_ipv4_network(cidr: str | IPv4Network) -> IPv4Network:
    """Parse an IPv4 CIDR string (allowing host bits via strict=False)."""
    if isinstance(cidr, IPv4Network):
        return cidr
    return IPv4Network(cidr.strip(), strict=False)


def in_any_subnet(ip: IPv4Address, subnets: Sequence[IPv4Network]) -> bool:
    return any(ip in net for net in subnets)


def default_config_path() -> Path:
    local_cfg = Path.cwd() / "fix-it.kdl"
    if local_cfg.is_file():
        return local_cfg
    return Path(str(files("fix_it_py").joinpath("config.kdl")))


def _prop_str(node: rkdl.Node, key: str) -> str | None:
    val = node.props.get(key)
    return str(val) if val is not None else None


def _node_int(node: rkdl.Node, key: str) -> int:
    raw = node.args[0] if node.args else node.props.get("value")
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise TypeError(f"`{key}` in execution config must be an integer, got {raw!r}")
    if raw < 1:
        raise ValueError(f"`{key}` in execution config must be >= 1, got {raw}")
    return raw


def load_network_config(
    config_path: str | Path | None = None,
    *,
    extra_vpn_subnets: Iterable[str | IPv4Network] = (),
) -> NetworkConfig:
    """Load VPN subnets and execution defaults from KDL config plus CLI overrides."""
    resolved = Path(config_path) if config_path is not None else default_config_path()
    collected: list[VpnSubnet] = []
    seen: set[IPv4Network] = set()
    max_workers = DEFAULT_MAX_WORKERS
    host_timeout = DEFAULT_HOST_TIMEOUT

    if resolved.is_file():
        doc: rkdl.Document = rkdl.load(resolved)

        subnet_nodes: list[rkdl.Node] = list(doc.iter("vpn_subnet"))
        container = doc.get("vpn_subnets")
        if container is not None and container.children is not None:
            subnet_nodes.extend(
                child
                for child in container.children
                if child.name in ("subnet", "vpn_subnet")
            )

        for node in subnet_nodes:
            raw_cidr = (
                str(node.args[0])
                if node.args
                else (_prop_str(node, "cidr") or _prop_str(node, "subnet"))
            )
            if not raw_cidr:
                raise ValueError(
                    f"Missing CIDR value on `{node.name}` node in {resolved}"
                )
            net = parse_ipv4_network(raw_cidr)
            if net not in seen:
                seen.add(net)
                collected.append(VpnSubnet(network=net, label=_prop_str(node, "label")))

        exec_nodes: list[rkdl.Node] = []
        for top_name in ("max_workers", "host_timeout"):
            top_node = doc.get(top_name)
            if top_node is not None:
                exec_nodes.append(top_node)
        exec_container = doc.get("execution")
        if exec_container is not None and exec_container.children is not None:
            exec_nodes.extend(exec_container.children)

        for enode in exec_nodes:
            if enode.name == "max_workers":
                max_workers = _node_int(enode, "max_workers")
            elif enode.name == "host_timeout":
                host_timeout = _node_int(enode, "host_timeout")

    for raw in extra_vpn_subnets:
        net = parse_ipv4_network(raw)
        if net not in seen:
            seen.add(net)
            collected.append(VpnSubnet(network=net, label=None))

    return NetworkConfig(
        vpn_subnets=tuple(collected),
        max_workers=max_workers,
        host_timeout=host_timeout,
    )
