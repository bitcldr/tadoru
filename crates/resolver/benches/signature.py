#!/usr/bin/env python3
"""Write the fixture of the `signature` benchmark: one signed zone per case.

ring signs with an RSA key of 2048 bits at the least and with the exponent 65537 alone. The
benchmark needs 1024 bits and an exponent of 2^33 - 1 as well. So openssl makes each key and signs, and this file writes the signed data of RFC 4034 section
3.1.8.1 itself. Each key is thrown away after the run, and the fixture holds the public key and
the two signatures only. The benchmark checks both signatures before it times anything, so a
mistake here stops the run rather than timing a failure.

    python3 crates/resolver/benches/signature.py > crates/resolver/benches/signature.txt

Each line is a case: the name, the algorithm number, the DNSKEY public key, the signature over
the DNSKEY set, and the signature over the address set, the last three in hex. The values below
are the ones `benches/signature.rs` builds its sets from.
"""

import subprocess
import tempfile
from pathlib import Path

ZONE = "example."
OWNER = "www.example."
ADDRESS = bytes([192, 0, 2, 1])
TTL = 3600
INCEPTION = 1_700_000_000
EXPIRATION = 2_000_000_000
FLAGS = 257
TYPE_A = 1
TYPE_DNSKEY = 48
CLASS_IN = 1

# The name, the algorithm number, the openssl key options, and the digest.
CASES = [
    ("rsasha1-2048", 5, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "sha1"),
    ("rsasha256-1024", 8, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"], "sha256"),
    ("rsasha256-2048", 8, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "sha256"),
    ("rsasha256-4096", 8, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"], "sha256"),
    # The largest exponent the check accepts, 2^33 - 1. The zone chooses its exponent, and the cost
    # of a check grows with the length of the exponent.
    (
        "rsasha256-4096-e33",
        8,
        [
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:4096",
            "-pkeyopt",
            "rsa_keygen_pubexp:8589934591",
        ],
        "sha256",
    ),
    ("rsasha512-2048", 10, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "sha512"),
    ("ecdsap256sha256", 13, ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "sha256"),
    ("ecdsap384sha384", 14, ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "sha384"),
    ("ed25519", 15, ["-algorithm", "ED25519"], None),
]


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def wire(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.lower().encode()
    return out + b"\x00"


def labels(name):
    return len(name.rstrip(".").split("."))


def key_tag(rdata):
    """RFC 4034 appendix B."""
    total = 0
    for at, byte in enumerate(rdata):
        total += byte << 8 if at % 2 == 0 else byte
    total += (total >> 16) & 0xFFFF
    return total & 0xFFFF


def public_key(algorithm, pem):
    """The public key as a DNSKEY record holds it."""
    if algorithm in (5, 8, 10):
        modulus = openssl("rsa", "-in", pem, "-noout", "-modulus").decode().strip()
        modulus = bytes.fromhex(modulus.split("=", 1)[1])
        text = openssl("rsa", "-in", pem, "-noout", "-text").decode()
        line = next(line for line in text.splitlines() if line.startswith("publicExponent:"))
        value = int(line.split()[1])
        exponent = value.to_bytes((value.bit_length() + 7) // 8, "big")
        # RFC 3110 section 2: the exponent length, the exponent, then the modulus.
        return bytes([len(exponent)]) + exponent + modulus
    spki = openssl("pkey", "-in", pem, "-pubout", "-outform", "DER")
    size = {13: 64, 14: 96, 15: 32}[algorithm]
    # The key is the end of the DER. An ECDSA point in DNSSEC leaves out its 0x04 byte.
    return spki[-size:]


def der_to_fixed(der, size):
    """An ECDSA signature from DER to r and s of `size` bytes each (RFC 6605 section 4)."""
    assert der[0] == 0x30
    at = 2 if der[1] < 0x80 else 3
    parts = []
    for _ in range(2):
        assert der[at] == 0x02
        length = der[at + 1]
        value = der[at + 2 : at + 2 + length].lstrip(b"\x00")
        parts.append(value.rjust(size, b"\x00"))
        at += 2 + length
    return b"".join(parts)


def sign(algorithm, digest, pem, data, folder):
    path = Path(folder) / "data"
    path.write_bytes(data)
    if algorithm == 15:
        return openssl("pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", str(path))
    signature = openssl("dgst", f"-{digest}", "-sign", pem, str(path))
    if algorithm in (13, 14):
        return der_to_fixed(signature, {13: 32, 14: 48}[algorithm])
    return signature


def signed_data(rtype, algorithm, owner, tag, payload):
    """RFC 4034 section 3.1.8.1, for a set of one record."""
    fields = (
        rtype.to_bytes(2, "big")
        + bytes([algorithm, labels(owner)])
        + TTL.to_bytes(4, "big")
        + EXPIRATION.to_bytes(4, "big")
        + INCEPTION.to_bytes(4, "big")
        + tag.to_bytes(2, "big")
        + wire(ZONE)
    )
    record = (
        wire(owner)
        + rtype.to_bytes(2, "big")
        + CLASS_IN.to_bytes(2, "big")
        + TTL.to_bytes(4, "big")
        + len(payload).to_bytes(2, "big")
        + payload
    )
    return fields + record


def main():
    with tempfile.TemporaryDirectory() as folder:
        pem = str(Path(folder) / "key.pem")
        for name, algorithm, options, digest in CASES:
            openssl("genpkey", *options, "-out", pem)
            key = public_key(algorithm, pem)
            dnskey = FLAGS.to_bytes(2, "big") + bytes([3, algorithm]) + key
            tag = key_tag(dnskey)
            over_keys = sign(
                algorithm, digest, pem, signed_data(TYPE_DNSKEY, algorithm, ZONE, tag, dnskey), folder
            )
            over_address = sign(
                algorithm, digest, pem, signed_data(TYPE_A, algorithm, OWNER, tag, ADDRESS), folder
            )
            print(name, algorithm, key.hex(), over_keys.hex(), over_address.hex())


if __name__ == "__main__":
    main()
