"""Named lists of IP networks, used in rules and to check agents' published ranges.

A list comes from CIDRs written in the policy file, from a file, or both. A
file may hold one CIDR per line (``#`` starts a comment) or be a JSON range
document in the format Google and OpenAI publish for their crawlers and agents::

    {"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}]}

Lookups use binary search over merged ranges, so lists with many thousands of
networks stay fast.
"""

from __future__ import annotations

import bisect
import ipaddress
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Optional, Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

MAX_NETWORK_FILE_BYTES = 16 * 1024 * 1024


def parse_networks(values: Iterable[str], source: str = "policy") -> list[IPNetwork]:
    networks: list[IPNetwork] = []
    for raw in values:
        value = raw.strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ValueError(f"{source}: {value!r} is not an IP address or CIDR network") from None
    return networks


def read_network_file(path: Union[str, Path]) -> list[IPNetwork]:
    """Read CIDRs from a text file (one per line) or a Google/OpenAI-style JSON range file."""
    file = Path(path)
    data = file.read_bytes()
    if len(data) > MAX_NETWORK_FILE_BYTES:
        raise ValueError(f"{file}: network file larger than {MAX_NETWORK_FILE_BYTES} bytes")
    text = data.decode("utf-8")
    if text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"{file}: invalid JSON ({exc})") from None
        prefixes = doc.get("prefixes") if isinstance(doc, dict) else None
        if not isinstance(prefixes, list):
            raise ValueError(f"{file}: JSON range file must have a 'prefixes' list")
        values: list[str] = []
        for entry in prefixes:
            if not isinstance(entry, dict):
                continue
            for field in ("ipv4Prefix", "ipv6Prefix"):
                if isinstance(entry.get(field), str):
                    values.append(entry[field])
        return parse_networks(values, str(file))
    lines = (line.split("#", 1)[0] for line in text.splitlines())
    return parse_networks(lines, str(file))


class NetworkSet:
    """A set of IP networks with fast membership tests."""

    def __init__(self, networks: Iterable[IPNetwork]) -> None:
        ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for net in networks:
            ranges[net.version].append((int(net.network_address), int(net.broadcast_address)))
        self._starts: dict[int, list[int]] = {}
        self._ends: dict[int, list[int]] = {}
        self.size = 0
        for version, spans in ranges.items():
            merged: list[tuple[int, int]] = []
            for start, end in sorted(spans):
                if merged and start <= merged[-1][1] + 1:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], end))
                else:
                    merged.append((start, end))
            self._starts[version] = [s for s, _ in merged]
            self._ends[version] = [e for _, e in merged]
            self.size += len(merged)

    def __contains__(self, ip: object) -> bool:
        addr = _address(ip)
        if addr is None:
            return False
        starts = self._starts[addr.version]
        value = int(addr)
        i = bisect.bisect_right(starts, value) - 1
        return i >= 0 and value <= self._ends[addr.version][i]


def _address(ip: object) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        addr = ip
    elif isinstance(ip, str):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
    else:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


class NetworkRegistry:
    """All named network lists of a policy."""

    def __init__(self, lists: dict[str, NetworkSet]) -> None:
        self._lists = lists

    @classmethod
    def from_config(
        cls, cidrs: dict[str, list[str]], files: dict[str, str], base_dir: Optional[Path] = None
    ) -> NetworkRegistry:
        lists: dict[str, list[IPNetwork]] = {}
        for name, values in cidrs.items():
            lists.setdefault(name, []).extend(parse_networks(values, f"networks.{name}"))
        for name, path in files.items():
            file = Path(path)
            if not file.is_absolute() and base_dir is not None:
                file = base_dir / file
            lists.setdefault(name, []).extend(read_network_file(file))
        return cls({name: NetworkSet(nets) for name, nets in lists.items()})

    def names(self) -> set[str]:
        return set(self._lists)

    def contains(self, name: str, ip: str) -> bool:
        net = self._lists.get(name)
        return net is not None and ip in net

    def matches(self, selectors: list[str], ip: str) -> bool:
        """Rule ``networks`` semantics: ``*`` or any listed name matches, and no ``!name`` matches.

        A list made only of exclusions (``["!archive"]``) means "anywhere except these".
        """
        positives = [s for s in selectors if not s.startswith("!")]
        negatives = [s[1:] for s in selectors if s.startswith("!")]
        if any(self.contains(name, ip) for name in negatives):
            return False
        if not positives:
            return True
        return any(s == "*" or self.contains(s, ip) for s in positives)
