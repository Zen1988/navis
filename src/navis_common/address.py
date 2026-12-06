"""Address sets used for packet matching, independent of interface subnets."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network, summarize_address_range

IPAddress = IPv4Address | IPv6Address


@dataclass(frozen=True)
class AddressRange:
    start: IPAddress
    end: IPAddress

    def __post_init__(self) -> None:
        if self.start.version != self.end.version or int(self.start) > int(self.end):
            raise ValueError("address range must be ordered and use one IP version")

    @property
    def is_single(self) -> bool:
        return self.start == self.end

    def contains(self, address: str | IPAddress) -> bool:
        candidate = ip_address(address)
        return candidate.version == self.start.version and int(self.start) <= int(candidate) <= int(self.end)

    def contains_range(self, other: "AddressRange") -> bool:
        return (
            other.start.version == self.start.version
            and int(self.start) <= int(other.start)
            and int(other.end) <= int(self.end)
        )

    def overlaps(self, other: "AddressRange") -> bool:
        return (
            other.start.version == self.start.version
            and int(self.start) <= int(other.end)
            and int(other.start) <= int(self.end)
        )

    def match_range(self, target: "AddressRange") -> bool | None:
        """Return True if target is fully inside self, False if disjoint, or None if partially overlapping."""
        if target.start.version != self.start.version:
            return False
        if self.contains_range(target):
            return True
        if not self.overlaps(target):
            return False
        return None

    def to_cidrs(self):
        return list(summarize_address_range(self.start, self.end))

    def canonical(self) -> str:
        if self.is_single:
            return str(self.start)
        cidrs = self.to_cidrs()
        if len(cidrs) == 1:
            return str(cidrs[0])
        return f"{self.start}-{self.end}"


def parse_address_selector(value: str) -> AddressRange:
    """Parse a host, CIDR, or inclusive range. CIDRs normalize host bits.

    Adapters must establish native semantics before using this generic parser;
    some platforms reject noncanonical prefixes or interpret them differently.
    """
    text = value.strip()
    if not text:
        raise ValueError("address selector must be nonempty")
    if "-" in text:
        start, end = text.split("-", 1)
        return AddressRange(ip_address(start.strip()), ip_address(end.strip()))
    network = ip_network(text, strict=False)
    return AddressRange(network.network_address, network.broadcast_address)
