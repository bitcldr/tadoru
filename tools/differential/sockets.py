#!/usr/bin/env python3
"""Say where one process listens, and fail where it listens beyond loopback.

`run.sh --secondary` runs BIND in the network of the host, so a listener of BIND is a listener of
the machine. This script holds both servers of that run to loopback. It reads a snapshot of one
process on standard input, which `run.sh` writes in this form:

    fd socket:[1234]          one line per open file of the process, from /proc/PID/fd
    == tcp                    then each table of /proc/net, under its name
    <the text of /proc/net/tcp>

A listener is a TCP socket in the state LISTEN, or any UDP or raw socket of the process, which can
take a datagram from any address it is bound to. Each must be bound to 127.0.0.0/8 or ::1. A TCP
socket in another state is a connection this process opened or took, so it is not a listener.

`--expect PORT` also asks for a listener of TCP and one of UDP on 127.0.0.1:PORT, so a snapshot of
the wrong process, or of none, fails rather than pass with nothing in it. With `--udp-only`, it asks
for the one of UDP alone, for the relay of `run.sh --tsig`, which takes datagrams alone. `--expect-tcp PORT`, which can be
repeated, asks for a listener of TCP alone on 127.0.0.1:PORT, for the TLS port of `run.sh --xot`.

The exit status is 0 where every listener is on loopback, and 1 where one is not or where an
expected one is missing.
"""

import argparse
import ipaddress
import re
import sys

TABLES = ("tcp", "tcp6", "udp", "udp6", "raw", "raw6")
LISTEN = "0A"


def address(text):
    """The address and port of a /proc/net table, such as `0100007F:14B5`."""
    hexadecimal, port = text.split(":")
    raw = bytes.fromhex(hexadecimal)
    # The kernel prints each 32-bit word of the address in the order of the host, which is little
    # endian on every machine that runs this test.
    ordered = b"".join(raw[at:at + 4][::-1] for at in range(0, len(raw), 4))
    ip = ipaddress.ip_address(ordered)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip, int(port, 16)


def snapshot(text):
    """The socket inodes of the process, and the rows of each table, as (table, row fields)."""
    inodes = set()
    rows = []
    table = None
    for line in text.splitlines():
        found = re.match(r"fd socket:\[(\d+)\]$", line.strip())
        if found:
            inodes.add(found.group(1))
            continue
        heading = re.match(r"== (\w+)$", line.strip())
        if heading:
            table = heading.group(1) if heading.group(1) in TABLES else None
            continue
        fields = line.split()
        if table and fields and fields[0].endswith(":") and fields[0][:-1].isdigit():
            rows.append((table, fields))
    return inodes, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--who", required=True, help="the name of the process, for the report")
    parser.add_argument("--expect", type=int, help="a port it must listen on, on 127.0.0.1")
    parser.add_argument("--udp-only", action="store_true",
                        help="with --expect, ask for the listener of UDP alone")
    parser.add_argument("--expect-tcp", type=int, action="append", default=[],
                        help="a port it must listen on over TCP alone, on 127.0.0.1")
    arguments = parser.parse_args()

    inodes, rows = snapshot(sys.stdin.read())
    listeners = []
    for table, fields in rows:
        # sl, local_address, rem_address, st, tx:rx, tr:when, retrnsmt, uid, timeout, inode.
        if len(fields) < 10 or fields[9] not in inodes:
            continue
        if table.startswith("tcp") and fields[3] != LISTEN:
            continue
        ip, port = address(fields[1])
        listeners.append((table.rstrip("6"), ip, port))

    # A server with a socket per thread on one address, as BIND has, is reported once per address.
    wrong = 0
    for kind, ip, port in sorted(set(listeners), key=lambda item: (item[0], str(item[1]), item[2])):
        shown = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
        count = listeners.count((kind, ip, port))
        sockets = f", {count} sockets" if count > 1 else ""
        if ip.is_loopback:
            print(f"{arguments.who} listens on {shown} over {kind.upper()}{sockets}")
        else:
            wrong += 1
            print(f"{arguments.who} listens on {shown} over {kind.upper()}{sockets}, "
                  "beyond loopback")
    missing = []
    if arguments.expect is not None:
        here = ipaddress.ip_address("127.0.0.1")
        for kind in ("udp",) if arguments.udp_only else ("tcp", "udp"):
            if (kind, here, arguments.expect) not in listeners:
                missing.append(kind)
                print(f"{arguments.who} does not listen on "
                      f"127.0.0.1:{arguments.expect} over {kind.upper()}")
    for port in arguments.expect_tcp:
        if ("tcp", ipaddress.ip_address("127.0.0.1"), port) not in listeners:
            missing.append("tcp")
            print(f"{arguments.who} does not listen on 127.0.0.1:{port} over TCP")
    return 1 if wrong or missing else 0


if __name__ == "__main__":
    sys.exit(main())
