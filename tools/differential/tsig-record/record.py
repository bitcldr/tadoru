#!/usr/bin/env python3
"""Record signed exchanges of BIND, dig, nsupdate and dnspython, as TSIG fixtures of tadoru-core.

`tsig-record.sh` runs this script in a container with no network, where BIND, dig and nsupdate of
one release are installed, with faketime and dnspython. The script writes a primary zone and its
keys, starts named on 127.0.0.1:5301, and relays 127.0.0.1:5300 to it. Every tool asks the relay,
and the relay keeps each message that passes, in each direction, as its octets. So a fixture holds
the messages as the tools wrote them, and no code of this server touched them.

Each algorithm has a key and a fixture. Its cases, each one exchange:

    query     dig asks for the SOA over UDP, and BIND signs the answer
    axfr      dig asks for the zone over TCP, and BIND signs each of several messages
    update    nsupdate adds a record, and BIND signs the answer
    badtime   dig under faketime signs an hour in the past, and BIND answers BADTIME, signed
    badsig    dig signs with another secret under the same name, and BIND answers BADSIG
    badkey    dig signs with a name that BIND has no key for, and BIND answers BADKEY

dig and nsupdate write the key name of a request in full, and so does BIND in an answer. dnspython
writes it as a pointer where it ends in the name of the question. So one more fixture, `pointer`,
has the key `xfr.example.test.` and one query from dnspython, whose key name is a pointer into the
question, and the answer of BIND.

The argument names the directory of the fixtures, one JSON file per key. The exit status is 0 where
every case got the answer it should, and 1 where one did not.
"""

import base64
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.tsigkeyring
import dns.version

RELAY = ("127.0.0.1", 5300)
BIND = ("127.0.0.1", 5301)
ZONE = "example.test."
# The fudge of dig, nsupdate and dnspython, and the one that RFC 8945 section 10 recommends.
FUDGE = 300
# The clock of dig for BADTIME: an hour back, far out of the fudge.
SKEW = -3600
# A small message size, so that the AXFR of a zone of about 40 records takes several messages.
TRANSFER_MESSAGE_SIZE = 512
TXT_RECORDS = 40
POINTER_KEY = "xfr." + ZONE

# Each algorithm of this server, as BIND spells it in named.conf and in `-y`, and the octets of the
# output of its hash, which is the length of its secret (RFC 8945 section 8). BIND names a truncated
# form by its hash and the bits of its MAC, as this server does.
ALGORITHMS = (
    ("hmac-sha1", 20),
    ("hmac-sha1-96", 20),
    ("hmac-sha224", 28),
    ("hmac-sha256", 32),
    ("hmac-sha256-128", 32),
    ("hmac-sha384", 48),
    ("hmac-sha384-192", 48),
    ("hmac-sha512", 64),
    ("hmac-sha512-256", 64),
)

NOERROR = 0
NOTAUTH = 9
OPCODE_UPDATE = 5
TYPE_TSIG = 250


class Failure(Exception):
    """A case that did not get the answer it should. The message says which."""


class Relay:
    """Relays UDP and TCP from RELAY to BIND, and keeps each message that passes."""

    def __init__(self):
        self.lock = threading.Lock()
        self.messages = []
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(RELAY)
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(RELAY)
        self.tcp.listen(8)
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    def keep(self, transport, sender, wire):
        with self.lock:
            self.messages.append({"transport": transport, "from": sender, "wire": wire})

    def take(self):
        """The messages kept since the last take, in the order they passed."""
        with self.lock:
            taken, self.messages = self.messages, []
        return taken

    def serve_udp(self):
        while True:
            wire, client = self.udp.recvfrom(65535)
            threading.Thread(target=self.relay_udp, args=(wire, client), daemon=True).start()

    def relay_udp(self, wire, client):
        # Kept before it goes on, so that a request always comes before its answer.
        self.keep("udp", "client", wire)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
            upstream.settimeout(5)
            upstream.connect(BIND)
            upstream.send(wire)
            try:
                answer = upstream.recv(65535)
            except socket.timeout:
                return
        self.keep("udp", "server", answer)
        self.udp.sendto(answer, client)

    def serve_tcp(self):
        while True:
            client, _ = self.tcp.accept()
            threading.Thread(target=self.relay_tcp, args=(client,), daemon=True).start()

    def relay_tcp(self, client):
        with client, socket.create_connection(BIND, timeout=30) as upstream:
            asks = threading.Thread(target=self.pipe, args=(client, upstream, "client"))
            asks.start()
            self.pipe(upstream, client, "server")
            asks.join()

    def pipe(self, source, sink, sender):
        """Each message of a TCP stream, behind its two octets of length (RFC 1035 4.2.2)."""
        try:
            while True:
                length = read_exact(source, 2)
                if length is None:
                    break
                wire = read_exact(source, struct.unpack("!H", length)[0])
                if wire is None:
                    break
                self.keep("tcp", sender, wire)
                sink.sendall(length + wire)
        except OSError:
            pass
        finally:
            try:
                sink.shutdown(socket.SHUT_WR)
            except OSError:
                pass


def read_exact(stream, count):
    """`count` octets of `stream`, or None where it ends before them."""
    octets = b""
    while len(octets) < count:
        chunk = stream.recv(count - len(octets))
        if not chunk:
            return None
        octets += chunk
    return octets


def rcode(wire):
    return wire[3] & 0x0F


def opcode(wire):
    return (wire[2] >> 3) & 0x0F


def skip_name(wire, at):
    """The offset after the name at `at`, which ends in a root label or in a pointer."""
    while wire[at] != 0:
        if wire[at] >= 0xC0:
            return at + 2
        at += 1 + wire[at]
    return at + 1


def tsig_owner_has_pointer(wire):
    """Whether the owner of the TSIG record, the last record of `wire`, holds a pointer."""
    counts = struct.unpack("!HHHH", wire[4:12])
    at = 12
    for _ in range(counts[0]):
        at = skip_name(wire, at) + 4
    owner = rtype = None
    for _ in range(sum(counts[1:])):
        owner = at
        at = skip_name(wire, at)
        rtype, _, _, rdlength = struct.unpack("!HHIH", wire[at:at + 10])
        at += 10 + rdlength
    if owner is None or rtype != TYPE_TSIG:
        return False
    while wire[owner] != 0:
        if wire[owner] >= 0xC0:
            return True
        owner += 1 + wire[owner]
    return False


def soa_query():
    """An unsigned query for the SOA of the zone: a header, then the question."""
    name = b"".join(bytes([len(label)]) + label.encode() for label in ZONE.rstrip(".").split("."))
    return struct.pack("!HHHHHH", 0x1234, 0, 1, 0, 0, 0) + name + b"\x00" + struct.pack("!HH", 6, 1)


def wait_for_bind(log):
    """Until BIND answers the SOA of the zone, or 30 seconds pass."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(0.5)
            try:
                probe.sendto(soa_query(), BIND)
                answer = probe.recv(65535)
                if answer[2] & 0x80 and rcode(answer) == NOERROR:
                    return
            except OSError:
                pass
        time.sleep(0.2)
    raise Failure("BIND did not answer the SOA of the zone within 30 seconds:\n" + log.read_text())


def zone_file():
    lines = [
        "$TTL 300",
        "@     IN SOA ns1 admin ( 1 3600 600 604800 300 )",
        "@     IN NS  ns1",
        "ns1   IN A   192.0.2.1",
    ]
    for index in range(1, TXT_RECORDS + 1):
        lines.append(f't{index:02} IN TXT "record {index:02} of the zone, in the transfer"')
    return "\n".join(lines) + "\n"


def named_conf(keys):
    """The configuration of BIND: loopback alone, no recursion, the keys, and the zone."""
    lines = [
        "options {",
        '    directory "/var/cache/bind";',
        f"    listen-on port {BIND[1]} {{ 127.0.0.1; }};",
        "    listen-on-v6 { none; };",
        "    recursion no;",
        "    dnssec-validation no;",
        "    notify no;",
        f"    transfer-message-size {TRANSFER_MESSAGE_SIZE};",
        "};",
        "controls { };",
    ]
    for key in keys:
        lines.append(
            f'key "{key["name"]}" {{ algorithm {key["algorithm"]}; secret "{key["base64"]}"; }};'
        )
    allowed = " ".join(f'key "{key["name"]}";' for key in keys)
    lines.append(
        f'zone "{ZONE}" {{ type primary; file "example.test.db"; '
        f"allow-transfer {{ {allowed} }}; allow-update {{ {allowed} }}; }};"
    )
    return "\n".join(lines) + "\n"


def new_key(name, algorithm, octets):
    """A key with a fresh random secret of `octets` octets."""
    secret = secrets.token_bytes(octets)
    return {
        "name": name,
        "algorithm": algorithm,
        "secret": secret,
        "base64": base64.b64encode(secret).decode(),
    }


def fixture_key(key):
    """A key as a fixture holds it: the secret in hex, which a test reads with no decoder."""
    return {"name": key["name"], "algorithm": key["algorithm"], "secret_hex": key["secret"].hex()}


def flag(key):
    """The argument of `-y` of dig and nsupdate."""
    return f'{key["algorithm"]}:{key["name"]}:{key["base64"]}'


def dig(key, *question):
    return ["dig", "-y", flag(key), "@" + RELAY[0], "-p", str(RELAY[1]), ZONE, *question]


def exchange(relay, case, tool, ask):
    """One case: `ask` runs to its end, and the messages that passed the relay are its exchange."""
    relay.take()
    started = int(time.time())
    said = ask()
    messages = relay.take()
    transports = {message["transport"] for message in messages}
    if len(transports) != 1:
        raise Failure(f"{case}: {len(messages)} messages over {sorted(transports)}\n{said}")
    return {
        "case": case,
        "tool": tool,
        "transport": transports.pop(),
        "time": started,
        "messages": [
            {"from": message["from"], "wire": message["wire"].hex()} for message in messages
        ],
    }, said


def run_tool(argv, stdin=None, environment=None, must_pass=False):
    """A function that runs `argv` and gives its output, for `exchange`."""

    def ask():
        done = subprocess.run(
            argv,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=60,
            env=dict(os.environ, **(environment or {})),
            check=False,
        )
        said = done.stdout + done.stderr
        if must_pass and done.returncode != 0:
            raise Failure(f"{argv[0]} failed with the status {done.returncode}\n{said}")
        return said

    return ask


def wires(record, sender):
    messages = record["messages"]
    return [bytes.fromhex(message["wire"]) for message in messages if message["from"] == sender]


def expect(record, said, code, answers=1, op=0):
    """The exchange is one request of the opcode `op`, then its answers, each with the code `code`:
    `answers` of them, or at least 3 where `answers` is None."""
    case = record["case"]
    senders = [message["from"] for message in record["messages"]]
    got = wires(record, "server")
    if senders[:1] != ["client"] or senders[1:] != ["server"] * len(got):
        raise Failure(f"{case}: the messages came from {senders}, not one request\n{said}")
    if (answers is None and len(got) < 3) or (answers is not None and len(got) != answers):
        raise Failure(f"{case}: {len(got)} answers\n{said}")
    request = wires(record, "client")[0]
    if opcode(request) != op:
        raise Failure(f"{case}: the request has the opcode {opcode(request)}, not {op}\n{said}")
    for wire in got:
        if rcode(wire) != code:
            raise Failure(f"{case}: an answer has the code {rcode(wire)}, not {code}\n{said}")


def record_tools(relay, key, unknown):
    """Every case of dig and nsupdate under `key`, in order."""
    exchanges = []

    asked = run_tool(dig(key, "SOA", "+norec"), must_pass=True)
    query, said = exchange(relay, "query", "dig", asked)
    expect(query, said, NOERROR)
    exchanges.append(query)

    axfr, said = exchange(relay, "axfr", "dig", run_tool(dig(key, "AXFR"), must_pass=True))
    expect(axfr, said, NOERROR, answers=None)
    exchanges.append(axfr)

    added = f"{key['algorithm']}.update.{ZONE}"
    script = (
        f"server {RELAY[0]} {RELAY[1]}\n"
        f"zone {ZONE}\n"
        f'update add {added} 300 IN TXT "added by nsupdate"\n'
        "send\n"
    )
    nsupdate = run_tool(["nsupdate", "-y", flag(key)], stdin=script, must_pass=True)
    update, said = exchange(relay, "update", "nsupdate", nsupdate)
    expect(update, said, NOERROR, op=OPCODE_UPDATE)
    exchanges.append(update)

    # faketime moves the clock of the real time alone. The monotonic clock stays as it is, so the
    # timeouts of dig still hold.
    skewed = ["faketime", "-f", f"{SKEW:+d}", *dig(key, "SOA", "+norec")]
    late = run_tool(skewed, environment={"FAKETIME_DONT_FAKE_MONOTONIC": "1"})
    badtime, said = exchange(relay, "badtime", "dig", late)
    expect(badtime, said, NOTAUTH)
    badtime["skew"] = SKEW
    exchanges.append(badtime)

    wrong = new_key(key["name"], key["algorithm"], len(key["secret"]))
    badsig, said = exchange(relay, "badsig", "dig", run_tool(dig(wrong, "SOA", "+norec")))
    expect(badsig, said, NOTAUTH)
    badsig["client_key"] = fixture_key(wrong)
    exchanges.append(badsig)

    badkey, said = exchange(relay, "badkey", "dig", run_tool(dig(unknown, "SOA", "+norec")))
    expect(badkey, said, NOTAUTH)
    badkey["client_key"] = fixture_key(unknown)
    exchanges.append(badkey)
    return exchanges


def record_pointer(relay, key):
    """A query of dnspython whose key name is a pointer into the question, and its answer."""

    def ask():
        keyring = dns.tsigkeyring.from_text({key["name"]: (key["algorithm"], key["base64"])})
        query = dns.message.make_query(ZONE, "SOA")
        query.flags &= ~dns.flags.RD
        query.use_tsig(keyring, keyname=key["name"], fudge=FUDGE, algorithm=key["algorithm"])
        # dnspython checks the signature of the answer, and raises where it does not hold.
        answer = dns.query.udp(query, RELAY[0], port=RELAY[1], timeout=5)
        return f"dnspython: the answer is {dns.rcode.to_text(answer.rcode())}"

    query, said = exchange(relay, "query", "dnspython", ask)
    expect(query, said, NOERROR)
    if not tsig_owner_has_pointer(wires(query, "client")[0]):
        raise Failure(f"pointer: dnspython wrote the key name in full, with no pointer\n{said}")
    return [query]


def version(argv):
    done = subprocess.run(argv, capture_output=True, text=True, check=True)
    return (done.stdout + done.stderr).strip().splitlines()[0]


def write(out, file, tools, key, exchanges):
    fixture = {
        "recorded_by": "tools/differential/tsig-record.sh",
        "tools": tools,
        "fudge": FUDGE,
        "key": fixture_key(key),
        "exchanges": exchanges,
    }
    (out / f"{file}.json").write_text(json.dumps(fixture, indent=2) + "\n")
    print(f"recorded {file}.json: {', '.join(item['case'] for item in exchanges)}")


def main():
    if len(sys.argv) != 2:
        print("usage: record.py OUT", file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)

    keys = [new_key(f"{algorithm}.fixture.", algorithm, octets) for algorithm, octets in ALGORITHMS]
    pointer = new_key(POINTER_KEY, "hmac-sha256", 32)

    work = Path("/var/cache/bind")
    (work / "example.test.db").write_text(zone_file())
    conf = Path("/etc/bind/named.conf")
    conf.write_text(named_conf([*keys, pointer]))
    conf.chmod(0o644)
    subprocess.run(["chown", "-R", "bind:bind", str(work)], check=True)
    subprocess.run(["named-checkconf", str(conf)], check=True)

    log = Path("/tmp/named.log")
    with log.open("w") as sink:
        named = subprocess.Popen(
            ["named", "-g", "-4", "-u", "bind", "-c", str(conf)], stdout=sink, stderr=sink
        )
    try:
        wait_for_bind(log)
        relay = Relay()
        server = version(["named", "-v"])
        tools = {
            "server": server,
            "dig": version(["dig", "-v"]),
            "nsupdate": version(["nsupdate", "-V"]),
        }
        for key in keys:
            unknown = new_key("unknown." + key["name"], key["algorithm"], len(key["secret"]))
            write(out, key["algorithm"], tools, key, record_tools(relay, key, unknown))
        pointer_tools = {"server": server, "dnspython": f"dnspython {dns.version.version}"}
        write(out, "pointer", pointer_tools, pointer, record_pointer(relay, pointer))
    except Failure as failure:
        print(f"record.py: {failure}", file=sys.stderr)
        tail = log.read_text().splitlines()[-20:]
        print("The last lines of named:", *tail, sep="\n", file=sys.stderr)
        return 1
    finally:
        named.terminate()
        named.wait(timeout=30)
    return 0


if __name__ == "__main__":
    sys.exit(main())
