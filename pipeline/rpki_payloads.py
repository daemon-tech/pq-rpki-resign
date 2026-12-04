#!/usr/bin/env python3
"""ROA (RFC 6482) and ASPA (RFC 9582) eContent parsers, plus RFC 3779 resource helpers."""
from asn1crypto import core


class ROAIPAddress(core.Sequence):
    _fields = [("address", core.BitString), ("max_length", core.Integer, {"optional": True})]


class ROAIPAddressFamily(core.Sequence):
    _fields = [("address_family", core.OctetString), ("addresses", core.SequenceOf, {"spec": ROAIPAddress})]


class ROAIPAddrBlocks(core.SequenceOf):
    _child_spec = ROAIPAddressFamily


class RouteOriginAttestation(core.Sequence):
    _fields = [
        ("version", core.Integer, {"explicit": 0, "optional": True, "default": 0}),
        ("as_id", core.Integer),
        ("ip_addr_blocks", ROAIPAddrBlocks),
    ]


class ASIdentifier(core.Choice):
    _alternatives = [("asnum", core.Integer), ("rdi", core.Null)]


class ProviderASSet(core.SequenceOf):
    _child_spec = ASIdentifier


class ASProviderAttestation(core.Sequence):
    _fields = [
        ("version", core.Integer, {"explicit": 0, "optional": True, "default": 0}),
        ("customer_asid", core.Integer),
        ("providers", ProviderASSet),
    ]


def _bits(bitstring):
    bits = bitstring.native  # tuple of 0/1
    return "".join(str(b) for b in bits)


def prefix_from_bits(afi, bitstring):
    b = _bits(bitstring)
    length = len(b)
    if afi == 1:
        full = (b + "0" * 32)[:32]
        octets = [int(full[i:i + 8], 2) for i in range(0, 32, 8)]
        return ".".join(str(o) for o in octets) + "/" + str(length)
    full = (b + "0" * 128)[:128]
    groups = [int(full[i:i + 16], 2) for i in range(0, 128, 16)]
    import ipaddress
    addr = ":".join(format(g, "x") for g in groups)
    return ipaddress.IPv6Address(addr).compressed + "/" + str(length)


def parse_roa(econtent: bytes):
    """Return set of (asn, prefix, max_length) VRPs."""
    roa = RouteOriginAttestation.load(econtent)
    asn = roa["as_id"].native
    out = set()
    for fam in roa["ip_addr_blocks"]:
        afb = fam["address_family"].native
        afi = int.from_bytes(afb[:2], "big")
        for a in fam["addresses"]:
            prefix = prefix_from_bits(afi, a["address"])
            plen = int(prefix.rsplit("/", 1)[1])
            ml = a["max_length"].native if a["max_length"].native is not None else plen
            out.add((asn, prefix, ml))
    return out


def parse_aspa(econtent: bytes):
    """Return (customer_asn, sorted tuple of provider ASNs)."""
    obj = ASProviderAttestation.load(econtent)
    customer = obj["customer_asid"].native
    providers = []
    for p in obj["providers"]:
        providers.append(p.chosen.native if p.name == "asnum" else 0)
    return customer, tuple(sorted(providers))