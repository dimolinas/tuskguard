"""Internet exposure as address arithmetic. Pure: no I/O, only the ipaddress module.

"Open to the internet" means every public address can reach the port. Rules can say that without
ever writing 0.0.0.0/0: 0.0.0.0/1 + 128.0.0.0/1, or pieces spread over two security groups. So the
checks here work on the addresses the CIDRs cover, never on how a CIDR is written. Public IPv4 is
everything outside the IANA special-purpose ranges below; public IPv6 is global unicast (2000::/3).

Network ACLs are evaluated the way AWS does: rules in number order, the first rule that matches a
packet decides, and the final "*" rule denies. Since the question is "can some public address get
through", the evaluation tracks which public addresses are still undecided as it walks the rules.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from ipaddress import IPv4Network, IPv6Network

from dbaudit.domain.models import NetworkAclEntry, Route

Network = IPv4Network | IPv6Network

NON_PUBLIC_V4 = tuple(IPv4Network(c) for c in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
))
GLOBAL_UNICAST_V6 = IPv6Network("2000::/3")
EPHEMERAL_PORTS = (1024, 65535)  # where replies to a client go: the outbound side of a stateless ACL


def parse(cidr: str) -> Network | None:
    """The network of a CIDR, or None if it is not one (e.g. a prefix list id)."""
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None


def subtract(space: Sequence[Network], cidrs: Iterable[Network]) -> list[Network]:
    """`space` (disjoint networks) without the addresses of `cidrs`, as disjoint networks."""
    remaining = list(space)
    for cidr in cidrs:
        kept: list[Network] = []
        for net in remaining:
            if net.version != cidr.version or not net.overlaps(cidr):
                kept.append(net)
            elif _within(cidr, net) and cidr != net:  # a hole inside net
                kept.extend(_exclude(net, cidr))
            # else net lies inside cidr: drop it
        remaining = kept
    return remaining


def public_space(version: int) -> list[Network]:
    """Every public address of one IP version, as disjoint networks."""
    if version == 6:
        return [GLOBAL_UNICAST_V6]
    return subtract([IPv4Network("0.0.0.0/0")], NON_PUBLIC_V4)


def is_public(cidr: str) -> bool:
    """Whether the CIDR contains at least one public address."""
    net = parse(cidr)
    return net is not None and any(net.overlaps(p) for p in public_space(net.version))


def internet_versions(cidrs: Iterable[str]) -> tuple[int, ...]:
    """The IP versions (4, 6) whose whole public space the CIDRs cover between them."""
    nets = [n for c in cidrs if (n := parse(c)) is not None]
    return tuple(v for v in (4, 6) if not subtract(public_space(v), [n for n in nets if n.version == v]))


def internet_route(routes: Iterable[Route], version: int) -> Route | None:
    """A route that sends public addresses of `version` to an internet gateway (what lets replies
    reach the internet, and the internet reach a public IP in the subnet), if there is one."""
    space = public_space(version)
    for route in routes:
        net = parse(route.destination)
        if route.to_internet_gateway and net is not None and any(net.overlaps(p) for p in space):
            return route
    return None


def acl_admits(entries: Iterable[NetworkAclEntry], *, egress: bool, ports: tuple[int, int], version: int) -> bool:
    """Whether some public address of `version` gets through the ACL in one direction on some TCP
    port of `ports`. A deny takes addresses out of play only if it covers the whole port range."""
    undecided = public_space(version)
    low, high = ports
    for entry in sorted((e for e in entries if e.egress == egress), key=lambda e: e.rule_number):
        net = parse(entry.cidr)
        if net is None or net.version != version or not undecided:
            continue
        if entry.allow and _ports_overlap(entry, low, high) and any(net.overlaps(n) for n in undecided):
            return True
        if not entry.allow and _ports_cover(entry, low, high):
            undecided = subtract(undecided, [net])
    return False  # the final "*" rule denies whatever is left


def _within(inner: Network, outer: Network) -> bool:
    if isinstance(inner, IPv4Network) and isinstance(outer, IPv4Network):
        return inner.subnet_of(outer)
    if isinstance(inner, IPv6Network) and isinstance(outer, IPv6Network):
        return inner.subnet_of(outer)
    return False  # different versions share no address


def _exclude(net: Network, hole: Network) -> list[Network]:
    if isinstance(net, IPv4Network) and isinstance(hole, IPv4Network):
        return list(net.address_exclude(hole))
    if isinstance(net, IPv6Network) and isinstance(hole, IPv6Network):
        return list(net.address_exclude(hole))
    return [net]


def _ports_overlap(entry: NetworkAclEntry, low: int, high: int) -> bool:
    if entry.protocol == "-1":
        return True
    if entry.protocol not in ("tcp", "6") or entry.from_port is None or entry.to_port is None:
        return False
    return entry.from_port <= high and low <= entry.to_port


def _ports_cover(entry: NetworkAclEntry, low: int, high: int) -> bool:
    if entry.protocol == "-1":
        return True
    if entry.protocol not in ("tcp", "6") or entry.from_port is None or entry.to_port is None:
        return False
    return entry.from_port <= low and high <= entry.to_port
