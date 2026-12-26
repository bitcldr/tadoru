#!/usr/bin/env python3
"""Write a signed.zone file of this server as a zone file with one generic line (RFC 3597) for each
record, the SOA record first, for programs that read no signed.zone.

    signed-zone.py FILE                   the zone as it is
    signed-zone.py --fault NAME FILE      the zone with one fault, for the control
    signed-zone.py --faults FILE          the names of the faults that fit the zone, and what is wrong

This is a second reader of the format, written from its description. It does not prove the checksum of
the header or the digests, which need BLAKE3. Exit 2: the file is no whole signed.zone.
"""

import argparse
import struct
import sys

A, SOA, RRSIG, NSEC, DNSKEY, NSEC3, NSEC3PARAM = 1, 6, 46, 47, 48, 50, 51


def die(why):
    print(f"signed-zone.py: {why}", file=sys.stderr)
    sys.exit(2)


def name_end(octets, at):
    """The offset after the name at `at`, which holds no pointer."""
    while octets[at]:
        if octets[at] > 63:
            die(f"a name at octet {at} is compressed")
        at += octets[at] + 1
    return at + 1


def text_of(name):
    """The name with each octet but a letter, a digit, - and _ as \\DDD."""
    out, at = "", 0
    while name[at]:
        label = name[at + 1 : at + 1 + name[at]]
        out += "".join(chr(o) if chr(o).isascii() and (chr(o).isalnum() or o in b"-_") else f"\\{o:03}" for o in label) + "."
        at += name[at] + 1
    return out or "."


def read(octets):
    """The records of the file as (owner, type, class, TTL, data), the SOA record first."""
    if octets[:8] != b"TDRSIGN\0":
        die("the file does not start with the magic of a signed.zone")
    form, length = struct.unpack_from(">HH", octets, 8)
    if form != 1:
        die(f"the file has the form {form}, and this reads form 1")
    apex = octets[12 : name_end(octets, 12)]
    serial = struct.unpack_from(">I", octets, 12 + len(apex) + 2 + 32 + 32)[0]
    # The last three fields of the header: the count, the octets of the body and the checksum.
    count, size = struct.unpack_from(">IQ", octets, length - 44)
    if len(octets) != length + size:
        die(f"the file has {len(octets)} octets, and its header names {length + size}")
    records, at, before = [], length, b""
    while at < len(octets):
        end = name_end(octets, at)
        rtype, rclass, ttl, data = struct.unpack_from(">HHIH", octets, end)
        start, end = at, end + 10 + data
        if end > len(octets) or octets[start:end] <= before:
            die(f"the record at octet {start} is cut or out of order")
        before = octets[start:end]
        records.append((octets[start : end - 10 - data], rtype, rclass, ttl, octets[end - data : end]))
        at = end
    if len(records) != count:
        die(f"the file has {len(records)} records, and its header names {count}")
    soa = [r for r in records if r[1] == SOA]
    if len(soa) != 1 or soa[0][0].lower() != apex or struct.unpack(">I", soa[0][4][-20:-16])[0] != serial:
        die("the file holds no single SOA record at its apex with the serial of its header")
    return soa + [r for r in records if r[1] != SOA]


def covers(record, rtype):
    return record[1] == RRSIG and record[4][:2] == struct.pack(">H", rtype)


def faults(records):
    """Each fault that fits the zone: its name, whether ldns-verify-zone must refuse it too, and the
    records with it."""
    chain = NSEC3 if any(r[1] == NSEC3 for r in records) else NSEC
    www = lambda r: r[0].startswith(b"\x03www")
    signature = next(r for r in records if www(r) and covers(r, A))
    address = next(r for r in records if www(r) and r[1] == A)
    link = next(r for r in records if r[1] == chain and (chain == NSEC3 or www(r)))
    without = lambda drop: [r for r in records if not drop(r)]
    change = lambda old, new: [new if r is old else r for r in records]
    last = lambda r: (*r[:4], r[4][:-1] + bytes([r[4][-1] ^ 1]))
    yield "no-signature", True, without(lambda r: r is signature)
    yield "other-signature", True, change(signature, last(signature))
    yield "other-address", True, change(address, last(address))
    yield "no-chain-record", True, without(lambda r: r is link or (r[0] == link[0] and covers(r, chain)))
    yield "no-keys", True, without(lambda r: r[1] == DNSKEY or covers(r, DNSKEY))
    # The whole set has the other TTL, so the set is one and the original TTL of its signature is not it.
    more = lambda r: (*r[:3], r[3] + 60, r[4]) if www(r) and (r[1] == A or covers(r, A)) else r
    yield "other-ttl", False, [more(r) for r in records]
    if chain == NSEC3:
        yield "no-nsec3param", False, without(lambda r: r[1] == NSEC3PARAM or covers(r, NSEC3PARAM))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fault")
    parser.add_argument("--faults", action="store_true")
    parser.add_argument("file")
    args = parser.parse_args()
    with open(args.file, "rb") as file:
        octets = file.read()
    try:
        records = read(octets)
    except (IndexError, struct.error):
        die("the file ends before its end")
    if args.faults:
        for name, both, _ in faults(records):
            print(name, "both" if both else "one")
        return
    if args.fault:
        records = next((made for name, _, made in faults(records) if name == args.fault), None)
        if records is None:
            die(f"no fault {args.fault} fits this zone")
    for owner, rtype, rclass, ttl, data in records:
        print(f"{text_of(owner)} {ttl} CLASS{rclass} TYPE{rtype} \\# {len(data)} {data.hex()}".rstrip())


main()
