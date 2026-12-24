#!/usr/bin/env python3
"""Turn DNSKEY lines into the trust anchor file of a state root, and print their key tags.

Unbound reads the same lines as its `trust-anchor-file`, so both servers trust one set of keys. Each
line is `OWNER [TTL] [IN] DNSKEY FLAGS PROTOCOL ALGORITHM KEY`, and `;` starts a comment.

A start of this server adds each key that is built into it and that the file does not name. So a root
of the run needs `--removed` with the built-in keys: they are in the file as removed, and stay out.
"""

import argparse
import base64
import sys
import time


def keys(path):
    """The data of each DNSKEY line, as (flags, protocol, algorithm, key in base64)."""
    found = []
    with open(path, encoding="ascii") as handle:
        for number, line in enumerate(handle, 1):
            words = line.split(";", 1)[0].split()
            if not words:
                continue
            if words[0] != "." or "DNSKEY" not in words:
                sys.exit(f"{path}:{number}: not a DNSKEY record of the root")
            data = words[words.index("DNSKEY") + 1:]
            if len(data) < 4:
                sys.exit(f"{path}:{number}: a DNSKEY needs flags, a protocol, an algorithm and a key")
            found.append((int(data[0]), int(data[1]), int(data[2]), "".join(data[3:])))
    if not found:
        sys.exit(f"{path} holds no key")
    return found


def tag(key):
    """The key tag (RFC 4034 appendix B)."""
    flags, protocol, algorithm, text = key
    wire = flags.to_bytes(2, "big") + bytes([protocol, algorithm]) + base64.b64decode(text)
    total = sum(octet << 8 if at % 2 == 0 else octet for at, octet in enumerate(wire))
    return (total + (total >> 16 & 0xFFFF)) & 0xFFFF


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--keys", required=True, help="the file of DNSKEY lines")
    parser.add_argument("--removed", help="a file of DNSKEY lines that the server must not trust")
    parser.add_argument("--out", required=True, help="the trust-anchors.toml to write")
    arguments = parser.parse_args()
    found = keys(arguments.keys)
    states = [(key, "valid") for key in found]
    if arguments.removed:
        states += [(key, "removed") for key in keys(arguments.removed)]

    def stamp(seconds):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))

    now = int(time.time())
    with open(arguments.out, "w", encoding="ascii") as out:
        out.write(f"original_ttl = 172800\nlast_attempt = {stamp(now)}\n")
        out.write(f"next_attempt = {stamp(now + 86400)}\n")
        for key, state in states:
            dnskey = " ".join(str(part) for part in key)
            out.write(f'\n[[key]]\ntag = {tag(key)}\ndnskey = "{dnskey}"\nstate = "{state}"\n')
    print(" ".join(str(number) for number in sorted(tag(key) for key in found)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
