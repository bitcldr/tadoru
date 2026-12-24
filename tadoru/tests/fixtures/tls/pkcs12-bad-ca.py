"""Print a PKCS #12 file whose CA certificate is not one: pkcs12-bad-ca.py FILE CA KEY NEW_KEY

FILE is in the clear with the password `secret`, CA is its CA certificate, and KEY is its key, all
in DER. The first date of the CA certificate becomes an OCTET STRING, so its names still read and
the certificate does not. NEW_KEY takes the place of KEY. No length changes, and the MAC is made
again.
"""

import hashlib
import hmac
import sys


def fields(value):
    """The tag and the value of each field of the DER `value`."""
    at = 0
    while at < len(value):
        tag, length = value[at], value[at + 1]
        at += 2
        if length > 0x80:
            octets = length - 0x80
            length = int.from_bytes(value[at : at + octets], "big")
            at += octets
        yield tag, value[at : at + length]
        at += length


def mac_of(pfx):
    """The MAC of the file, by appendix B of RFC 7292 with SHA-256, and the digest in the file."""
    _, content_info, mac_data = [value for _, value in fields(list(fields(pfx))[0][1])]
    wrapped = list(fields(content_info))[1][1]
    content = list(fields(wrapped))[0][1]
    (_, digest_info), (_, salt), (_, count) = fields(mac_data)
    text = "secret\0".encode("utf-16-be")
    fill = lambda octets: (octets * 64)[: 64 * -(-len(octets) // 64)]
    key = bytes([3]) * 64 + fill(salt) + fill(text)
    for _ in range(int.from_bytes(count, "big")):
        key = hashlib.sha256(key).digest()
    return hmac.new(key, content, "sha256").digest(), list(fields(digest_info))[1][1]


def swapped(octets, old, new):
    assert len(old) == len(new) and octets.count(old) == 1
    return octets.replace(old, new)


pfx, ca, key, new_key = (open(name, "rb").read() for name in sys.argv[1:5])
made, held = mac_of(pfx)
assert made == held, "this script makes the MAC as OpenSSL does"
pfx = swapped(pfx, ca, ca.replace(b"\x30\x1e\x17\x0d", b"\x30\x1e\x04\x0d"))
pfx = swapped(pfx, key, new_key)
sys.stdout.buffer.write(swapped(pfx, held, mac_of(pfx)[0]))
