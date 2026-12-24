#!/usr/bin/env python3
"""Writes the RSA test keys of `keys.txt` with openssl. Run it from any directory:

    python3 -I crates/signer/tests/fixtures/make.py

The keys are test keys: they sign nothing outside this crate. Each line holds one key: its name, its
PKCS #8 file, then the DNSKEY data with the flags 257, the key tag, the SHA-256 DS digest for `example.net.` and the
signature over the text MESSAGE. The signature comes from openssl. The other three are computed here
from the integers of the key, by RFC 3110 section 2, RFC 4034 appendix B and RFC 4509 section 2.2,
and not by the crate. A key that the crate refuses has `-` in place of those four. A second run writes
other keys.
"""

import hashlib
import math
import secrets
import subprocess
import tempfile
from pathlib import Path

MESSAGE = b"the octets of one signed set"
OWNER = b"\x07example\x03net\x00"
RSA_OID = bytes.fromhex("300d06092a864886f70d0101010500")


def run(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, check=True, capture_output=True).stdout


def tlv(tag, body):
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(octets)]) + octets + body


def integer(value):
    return tlv(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def unwrap(data):
    """The body of the first element of `data`, and what follows it."""
    size, at = data[1], 2
    if size & 0x80:
        count = size & 0x7F
        size, at = int.from_bytes(data[2 : 2 + count], "big"), 2 + count
    return data[at : at + size], data[at + size :]


def numbers(pkcs8):
    """The nine integers of the RSAPrivateKey of a PKCS #8 file: 0, n, e, d, p, q, dP, dQ, qInv."""
    body, _ = unwrap(pkcs8)
    _, rest = unwrap(body)
    _, rest = unwrap(rest)
    key, _ = unwrap(rest)
    rest, _ = unwrap(key)
    found = []
    while rest:
        value, rest = unwrap(rest)
        found.append(int.from_bytes(value, "big"))
    return found


def pkcs8(values):
    key = tlv(0x30, b"".join(integer(value) for value in values))
    return tlv(0x30, integer(0) + RSA_OID + tlv(4, key))


def made(bits, exponent=65537):
    key = run(
        "genpkey", "-algorithm", "RSA",
        "-pkeyopt", f"rsa_keygen_bits:{bits}", "-pkeyopt", f"rsa_keygen_pubexp:{exponent}",
    )
    # `genpkey` with DER can write the older RSAPrivateKey alone.
    return run("pkcs8", "-topk8", "-nocrypt", "-outform", "DER", data=key)


def prime(bits, exponent):
    """A prime of `bits` bits under 1.25 * 2^(bits-1), so two of them have a short product."""
    while True:
        value = (1 << (bits - 1)) + secrets.randbelow(1 << (bits - 3)) | 1
        if math.gcd(value - 1, exponent) == 1 and b"is prime" in run("prime", str(value)):
            return value


def one_bit_short(bits):
    e = 65537
    p, q = sorted((prime(bits // 2, e), prime(bits // 2, e)), reverse=True)
    n = p * q
    assert n.bit_length() == bits - 1
    d = pow(e, -1, math.lcm(p - 1, q - 1))
    return pkcs8([0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)])


def described(name, key):
    _, n, e, *_ = numbers(key)
    exponent = e.to_bytes((e.bit_length() + 7) // 8, "big")
    modulus = n.to_bytes((n.bit_length() + 7) // 8, "big")
    dnskey = bytes([1, 1, 3, 8, len(exponent)]) + exponent + modulus
    total = sum(octet << 8 if at % 2 == 0 else octet for at, octet in enumerate(dnskey))
    tag = (total + (total >> 16 & 0xFFFF)) & 0xFFFF
    digest = hashlib.sha256(OWNER + dnskey).hexdigest()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory, "key.der")
        path.write_bytes(key)
        signature = run("dgst", "-sha256", "-sign", str(path), "-keyform", "DER", data=MESSAGE)
    return f"{name} {key.hex()} {dnskey.hex()} {tag} {digest} {signature.hex()}"


def refused(name, key):
    return f"{name} {key.hex()} - - - -"


def main():
    good = made(2048)
    values = numbers(good)
    lines = [
        "# RSA keys for the tests alone, written by make.py. They protect nothing.",
        described("rsa-2048", good),
        described("rsa-3072", made(3072)),
        described("rsa-4096", made(4096)),
        described("rsa-2048-e33", made(2048, 2**33 - 1)),
        refused("rsa-1024", made(1024)),
        refused("rsa-2047", one_bit_short(2048)),
        refused("rsa-2560", made(2560)),
        refused("rsa-3071", one_bit_short(3072)),
        refused("rsa-4095", one_bit_short(4096)),
        refused("rsa-8192", made(8192)),
        refused("rsa-2048-e3", made(2048, 3)),
        # dP is off by two: it stays odd and under p, so only a signature shows the fault.
        refused("rsa-2048-crt", pkcs8(values[:6] + [values[6] - 2] + values[7:])),
        refused("rsa-2048-product", pkcs8([values[0], values[1] - 2] + values[2:])),
    ]
    Path(__file__).with_name("keys.txt").write_text("\n".join(lines) + "\n")


main()
