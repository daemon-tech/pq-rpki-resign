#!/usr/bin/env python3
"""RFC 3779 IP and AS resource extensions: parse to integer ranges and test containment."""
from asn1crypto import core


class AddressRange(core.Sequence):
    _fields = [("min", core.BitString), ("max", core.BitString)]


class IPAddressOrRange(core.Choice):
    _alternatives = [("prefix", core.BitString), ("range", AddressRange)]


class IPAddressOrRanges(core.SequenceOf):
    _child_spec = IPAddressOrRange


class IPAddressChoice(core.Choice):
    _alternatives = [("inherit", core.Null), ("addresses_or_ranges", IPAddressOrRanges)]


class IPAddressFamily(core.Sequence):
    _fields = [("address_family", core.OctetString), ("ip_address_choice", IPAddressChoice)]


class IPAddrBlocks(core.SequenceOf):
    _child_spec = IPAddressFamily


class ASRange(core.Sequence):
    _fields = [("min", core.Integer), ("max", core.Integer)]


class ASIdOrRange(core.Choice):
    _alternatives = [("id", core.Integer), ("range", ASRange)]


class ASIdsOrRanges(core.SequenceOf):
    _child_spec = ASIdOrRange


class ASIdentifierChoice(core.Choice):
    _alternatives = [("inherit", core.Null), ("as_ids_or_ranges", ASIdsOrRanges)]


class ASIdentifiers(core.Sequence):
    _fields = [("asnum", ASIdentifierChoice, {"explicit": 0, "optional": True}),
               ("rdi", ASIdentifierChoice, {"explicit": 1, "optional": True})]


INHERIT = "inherit"


def _bitstr(bs):
    return "".join(str(b) for b in bs.native)


def _prefix_range(bits, width):
    n = len(bits)
    base = int(bits, 2) << (width - n) if n else 0
    size = 1 << (width - n)
    return base, base + size - 1


def _min_max(bits, width, is_max):
    n = len(bits)
    v = int(bits, 2) << (width - n) if n else 0
    if is_max:
        v |= (1 << (width - n)) - 1
    return v


def ip_resources(der_ext_value: bytes):
    """Return dict afi -> list of (lo, hi) inclusive integer ranges, or INHERIT."""
    blocks = IPAddrBlocks.load(der_ext_value)
    out = {}
    for fam in blocks:
        afb = fam["address_family"].native
        afi = int.from_bytes(afb[:2], "big")
        width = 32 if afi == 1 else 128
        choice = fam["ip_address_choice"]
        if choice.name == "inherit":
            out[afi] = INHERIT
            continue
        ranges = []
        for aor in choice.chosen:
            if aor.name == "prefix":
                ranges.append(_prefix_range(_bitstr(aor.chosen), width))
            else:
                r = aor.chosen
                ranges.append((_min_max(_bitstr(r["min"]), width, False), _min_max(_bitstr(r["max"]), width, True)))
        out[afi] = ranges
    return out


def as_resources(der_ext_value: bytes):
    obj = ASIdentifiers.load(der_ext_value)
    if obj["asnum"].native is None and obj["asnum"].name is None:
        return []
    choice = obj["asnum"]
    if choice.name == "inherit":
        return INHERIT
    ranges = []
    for aor in choice.chosen:
        if aor.name == "id":
            v = aor.chosen.native
            ranges.append((v, v))
        else:
            ranges.append((aor.chosen["min"].native, aor.chosen["max"].native))
    return ranges


def _merge(ranges):
    rs = sorted(ranges)
    out = []
    for lo, hi in rs:
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def ranges_contained(child, parent):
    """Every child range is inside some parent range. INHERIT child is contained in anything."""
    if child == INHERIT:
        return True
    if parent == INHERIT:
        return False
    p = _merge(parent)
    for lo, hi in child:
        if not any(plo <= lo and hi <= phi for plo, phi in p):
            return False
    return True


def resources_contained(child, parent):
    """child/parent: dicts of resource type -> ranges. Missing type in child = no resources claimed."""
    for kind, cr in child.items():
        pr = parent.get(kind, [])
        if not ranges_contained(cr, pr):
            return False
    return True