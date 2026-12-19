#!/usr/bin/env python3
"""The TSIG tool of `run.sh --tsig`, run in the container of BIND with dnspython.

Each subcommand prints one line per answer and ends with status 0, or ends with status 1 and a
reason on standard error. A key comes on standard input, one line `NAME ALGORITHM BASE64`, so no
secret is on the command line of the tool. A target is `ADDRESS:PORT`.

    relay PORT TARGET OPCODE  Listen on 127.0.0.1:PORT over UDP, and print `ready pid=N`. Pass each
                              datagram to TARGET and its answer back. At the first message of
                              OPCODE (`query` or `update`) that got an answer, print `captured HEX`
                              and end. No such message within 20 seconds is a failure.
    again HEX TARGET [new-id] Send the octets of a capture again, with another header ID for
                              `new-id`, and describe the answer. Takes the key of the capture.
    axfr ZONE TARGET SOURCE   Ask for the zone over TCP from the address SOURCE, unsigned, or signed
                              by the key where one comes on standard input with `signed`, and
                              describe the first message of the answer.
    probe ZONE TARGET         Ask for the SOA of the zone over UDP, signed by the key with the name
                              of its algorithm as dnspython writes it, and describe the answer.
    trunc ZONE TARGET OCTETS  Ask for the SOA of the zone over UDP, signed by the key with its MAC
                              cut to OCTETS, as a truncated key of BIND signs, and describe the
                              answer. dig takes no BADTRUNC, so this checks the one of this server.

An answer is described as `rcode=NOERROR tsig=none` with no TSIG record, or as `rcode=NOTAUTH
tsig=BADTIME alg=hmac-sha256. mac=32 checked`. `checked` says that the MAC is the HMAC of the
key over what RFC 8945 section 4.3 covers, computed here and compared. `unsigned` says that the
record carries no MAC. A MAC that does not check is a failure. `again` puts `id=N`, the header ID
that it sent, first. The check is done here rather than by dnspython, because dnspython checks a
MAC only where the algorithm name of the record is that of its key, and a truncated key of BIND
and of this server signs as the name of the hash with the short MAC.
"""

import base64
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

import dns.message
import dns.name
import dns.rdatatype
import dns.tsig

TIMEOUT = 5
RELAY_WINDOW = 20
OPCODES = {"query": 0, "update": 5}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
          9: "NOTAUTH"}
ERRORS = {0: "NOERROR", 16: "BADSIG", 17: "BADKEY", 18: "BADTIME", 22: "BADTRUNC"}
HASHES = {"hmac-sha1": hashlib.sha1, "hmac-sha224": hashlib.sha224, "hmac-sha256": hashlib.sha256,
          "hmac-sha384": hashlib.sha384, "hmac-sha512": hashlib.sha512}


def fail(reason):
    sys.stderr.write(f"tool.py: {reason}\n")
    sys.exit(1)


def target_of(text):
    address, port = text.rsplit(":", 1)
    return address, int(port)


def read_key():
    line = sys.stdin.readline().split()
    if len(line) != 3:
        fail("no key `NAME ALGORITHM BASE64` on standard input")
    name, algorithm, secret = line
    return dns.name.from_text(name), algorithm.lower(), secret


def hash_of(algorithm):
    """The hash of an algorithm name: `hmac-sha256-128` and `hmac-sha256` both give SHA-256."""
    for prefix in sorted(HASHES, key=len, reverse=True):
        if algorithm == prefix or algorithm.startswith(prefix + "-"):
            return HASHES[prefix]
    fail(f"no hash for the algorithm {algorithm}")


def name_end(wire, at):
    """The offset past the name at `at`, which can end in a pointer."""
    while True:
        if at >= len(wire):
            fail("a name runs past the end of the message")
        length = wire[at]
        if length == 0:
            return at + 1
        if length & 0xC0 == 0xC0:
            return at + 2
        at += 1 + length


def last_record(wire):
    """The offset of the last record of the message, and its type, or None for no record."""
    if len(wire) < 12:
        fail("a message shorter than its header")
    qdcount, ancount, nscount, arcount = struct.unpack("!HHHH", wire[4:12])
    at = 12
    for _ in range(qdcount):
        at = name_end(wire, at) + 4
    last = None
    for _ in range(ancount + nscount + arcount):
        start = at
        at = name_end(wire, at)
        rtype, _, _, rdlength = struct.unpack("!HHIH", wire[at:at + 10])
        at += 10 + rdlength
        last = (start, rtype, at - rdlength)
    if at != len(wire):
        fail("octets after the last record")
    return last


def tsig_of(wire):
    """The TSIG record of a message as a dict, with its offset, or None."""
    last = last_record(wire)
    if last is None or last[1] != dns.rdatatype.TSIG:
        return None
    start, _, rdata = last
    end = name_end(wire, rdata)
    algorithm = dns.name.from_wire(wire, rdata)[0]
    if end - rdata != len(algorithm.to_wire()):
        fail("the algorithm name of the TSIG record is compressed")
    at = end
    high, low, fudge, size = struct.unpack("!HIHH", wire[at:at + 10])
    at += 10
    mac = wire[at:at + size]
    at += size
    original, error, other_len = struct.unpack("!HHH", wire[at:at + 6])
    other = wire[at + 6:at + 6 + other_len]
    return {"start": start, "algorithm": algorithm, "time": (high << 32) | low, "fudge": fudge,
            "mac": mac, "original": original, "error": error, "other": other,
            "owner": dns.name.from_wire(wire, start)[0]}


def mac_checks(wire, record, key, request_mac):
    """Whether the MAC of the record is the HMAC of the key over the message, by RFC 8945 section
    4.3: the request MAC with its size, the message without the record, with the Original ID in
    its header and one record fewer, then the variables of the record, each name canonical."""
    name, algorithm, secret = key
    body = bytearray(wire[:record["start"]])
    body[0:2] = struct.pack("!H", record["original"])
    arcount = struct.unpack("!H", body[10:12])[0]
    body[10:12] = struct.pack("!H", arcount - 1)
    signed = b""
    if request_mac is not None:
        signed += struct.pack("!H", len(request_mac)) + request_mac
    signed += bytes(body)
    signed += name.canonicalize().to_wire() + struct.pack("!HI", 255, 0)
    signed += record["algorithm"].canonicalize().to_wire()
    signed += struct.pack("!HIH", record["time"] >> 32, record["time"] & 0xFFFFFFFF, record["fudge"])
    signed += struct.pack("!HH", record["error"], len(record["other"])) + record["other"]
    full = hmac.new(base64.b64decode(secret), signed, hash_of(algorithm)).digest()
    size = len(record["mac"])
    return 0 < size <= len(full) and hmac.compare_digest(full[:size], record["mac"])


def describe(wire, key, request_mac):
    """The line of an answer, or a failure where its MAC does not check."""
    rcode = RCODES.get(wire[3] & 0x0F, str(wire[3] & 0x0F))
    record = tsig_of(wire)
    if record is None:
        return f"rcode={rcode} tsig=none"
    error = ERRORS.get(record["error"], str(record["error"]))
    line = f"rcode={rcode} tsig={error} alg={record['algorithm']} mac={len(record['mac'])}"
    if not record["mac"]:
        return line + " unsigned"
    if key is None:
        fail("a signed answer to an unsigned request")
    if record["owner"] != key[0]:
        fail(f"the answer is signed by {record['owner']}, not {key[0]}")
    if not mac_checks(wire, record, key, request_mac):
        fail(f"the MAC of the answer does not check: {line}")
    return line + " checked"


def exchange_udp(wire, target):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(TIMEOUT)
        sock.sendto(wire, target)
        try:
            return sock.recv(65535)
        except socket.timeout:
            fail(f"no answer within {TIMEOUT} seconds")


def read_exact(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            fail("the connection closed inside a message")
        data += part
    return data


def relay(port, target, opcode):
    want = OPCODES[opcode]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", port))
        print(f"ready pid={os.getpid()}", flush=True)
        end = time.monotonic() + RELAY_WINDOW
        while time.monotonic() < end:
            listener.settimeout(max(0.1, end - time.monotonic()))
            try:
                wire, client = listener.recvfrom(65535)
            except socket.timeout:
                break
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                upstream.bind(("127.0.0.1", 0))
                upstream.settimeout(TIMEOUT)
                upstream.sendto(wire, target)
                try:
                    answer = upstream.recv(65535)
                except socket.timeout:
                    continue
            listener.sendto(answer, client)
            if len(wire) >= 12 and (wire[2] >> 3) & 0x0F == want:
                print(f"captured {wire.hex()}", flush=True)
                return
    fail(f"no {opcode} passed within {RELAY_WINDOW} seconds")


def again(captured, target, new_id):
    key = read_key()
    wire = bytearray(bytes.fromhex(captured))
    record = tsig_of(bytes(wire))
    if record is None or not record["mac"]:
        fail("the capture holds no signed request")
    if new_id:
        wire[0:2] = struct.pack("!H", (struct.unpack("!H", wire[0:2])[0] + 0x1234) & 0xFFFF)
    sent = struct.unpack("!H", wire[0:2])[0]
    answer = exchange_udp(bytes(wire), target)
    print(f"id={sent} {describe(answer, key, record['mac'])}")


def signed_query(zone, rdtype, key):
    query = dns.message.make_query(zone, rdtype)
    if key is not None:
        name, algorithm, secret = key
        query.use_tsig(dns.tsig.Key(name, secret, algorithm=algorithm), keyname=name,
                       algorithm=algorithm)
    wire = query.to_wire()
    return wire, (query.mac if key is not None else None)


def cut_query(zone, key, octets):
    """A SOA query signed by the key, under the name of its algorithm, with the first `octets` of
    the MAC, by RFC 8945 section 4.3: the message, then the variables of the record."""
    name, algorithm, secret = key
    wire = bytearray(dns.message.make_query(zone, "SOA").to_wire())
    wire[2] &= 0xFE
    owner = name.canonicalize().to_wire()
    named = dns.name.from_text(algorithm).canonicalize().to_wire()
    now = int(time.time())
    signed_at = struct.pack("!HIH", now >> 32, now & 0xFFFFFFFF, 300)
    covered = bytes(wire) + owner + struct.pack("!HI", 255, 0) + named + signed_at + struct.pack("!HH", 0, 0)
    mac = hmac.new(base64.b64decode(secret), covered, hash_of(algorithm)).digest()[:octets]
    rdata = named + signed_at + struct.pack("!H", len(mac)) + mac
    rdata += struct.pack("!HHH", struct.unpack("!H", wire[0:2])[0], 0, 0)
    wire[10:12] = struct.pack("!H", struct.unpack("!H", wire[10:12])[0] + 1)
    record = owner + struct.pack("!HHIH", dns.rdatatype.TSIG, 255, 0, len(rdata)) + rdata
    return bytes(wire) + record, mac


def trunc(zone, target, octets):
    key = read_key()
    wire, mac = cut_query(zone, key, octets)
    print(describe(exchange_udp(wire, target), key, mac))


def axfr(zone, target, source, signed):
    key = read_key() if signed else None
    wire, mac = signed_query(zone, "AXFR", key)
    with socket.create_connection(target, timeout=TIMEOUT, source_address=(source, 0)) as sock:
        sock.sendall(struct.pack("!H", len(wire)) + wire)
        try:
            length = struct.unpack("!H", read_exact(sock, 2))[0]
            answer = read_exact(sock, length)
        except socket.timeout:
            fail(f"no answer within {TIMEOUT} seconds")
    print(describe(answer, key, mac))


def probe(zone, target):
    key = read_key()
    wire, mac = signed_query(zone, "SOA", key)
    print(describe(exchange_udp(wire, target), key, mac))


def main():
    arguments = sys.argv[1:]
    if arguments[:1] == ["relay"] and len(arguments) == 4 and arguments[3] in OPCODES:
        relay(int(arguments[1]), target_of(arguments[2]), arguments[3])
    elif arguments[:1] == ["again"] and len(arguments) in (3, 4):
        again(arguments[1], target_of(arguments[2]), arguments[3:] == ["new-id"])
    elif arguments[:1] == ["axfr"] and len(arguments) in (4, 5):
        axfr(arguments[1], target_of(arguments[2]), arguments[3], arguments[4:] == ["signed"])
    elif arguments[:1] == ["probe"] and len(arguments) == 3:
        probe(arguments[1], target_of(arguments[2]))
    elif arguments[:1] == ["trunc"] and len(arguments) == 4:
        trunc(arguments[1], target_of(arguments[2]), int(arguments[3]))
    else:
        fail("usage: tool.py relay PORT TARGET OPCODE | again HEX TARGET [new-id] | "
             "axfr ZONE TARGET SOURCE [signed] | probe ZONE TARGET | trunc ZONE TARGET OCTETS")


if __name__ == "__main__":
    main()
