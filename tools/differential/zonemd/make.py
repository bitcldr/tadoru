#!/usr/bin/env python3
"""Write the two zones of `run.sh --bind-zonemd`, with a ZONEMD digest that dnspython makes.

Usage: make.py DIRECTORY

DIRECTORY gets right.zone, whose ZONEMD digest is right, and wrong.zone, which is the same kind of
zone with one digit of its digest changed. dnspython checks both files again after it writes them,
so the run never takes its word for a digest that it would not accept itself.
"""

import sys

import dns.version
import dns.zone
import dns.zonetypes

# The names of the two zones, by the file of each.
ZONES = {"right": "right.zonemd.test.", "wrong": "wrong.zonemd.test."}

# A few kinds of record: names in mixed case inside record data, a wildcard, and a delegation with
# glue, which the digest takes in too.
BODY = """$TTL 300
@ IN SOA ns1 Hostmaster 2026122301 3600 600 604800 300
@ IN NS ns1
@ IN MX 10 Mail
ns1 IN A 192.0.2.1
Mail IN A 192.0.2.25
Mail IN AAAA 2001:db8::25
txt IN TXT "one" "two"
* IN A 192.0.2.42
cut IN NS ns.cut
ns.cut IN A 192.0.2.53
"""


def with_digest(origin):
    """The text of the zone of `origin`, its ZONEMD record of SIMPLE and SHA-384 last."""
    zone = dns.zone.from_text(BODY, origin=origin, relativize=False)
    record = zone.compute_digest(dns.zonetypes.DigestHashAlgorithm.SHA384)
    return record.serial, record.scheme, record.hash_algorithm, record.digest.hex()


def accepts(path, origin):
    """Whether dnspython takes the ZONEMD of the file."""
    zone = dns.zone.from_file(path, origin=origin, relativize=False)
    try:
        zone.verify_digest()
    except dns.zone.DigestVerificationFailure:
        return False
    return True


def main():
    directory = sys.argv[1]
    for label, origin in ZONES.items():
        serial, scheme, algorithm, digest = with_digest(origin)
        if label == "wrong":
            digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        path = f"{directory}/{label}.zone"
        with open(path, "w", encoding="ascii") as out:
            out.write(f"{BODY}@ IN ZONEMD {serial} {int(scheme)} {int(algorithm)} {digest}\n")
        if accepts(path, origin) != (label == "right"):
            sys.exit(f"dnspython does not read the digest of {path} as {label}")
        print(f"dnspython {dns.version.version}: {origin} has a {label} SHA-384 digest at serial {serial}")


if __name__ == "__main__":
    main()
