"""Print an OpenSSL ASN.1 configuration of an RSA key with a 2047-bit modulus.

Both primes have 1024 bits, so ring takes the key. OpenSSL makes a 2047-bit key from a
1024-bit and a 1023-bit prime, and ring refuses that key for the length of a prime, before
any floor of the server is reached. Run: python3 rsa-2047.py > rsa-2047.cnf
"""

import math
import secrets


def is_prime(n, rounds=64):
    if n % 2 == 0:
        return n == 2
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(low, high, e):
    while True:
        p = (low + secrets.randbelow(high - low)) | 1
        if math.gcd(p - 1, e) == 1 and is_prime(p):
            return p


e = 65537
low = 1 << 1023
# Below 2**1023 * sqrt(2), so the product of two such primes is below 2**2047.
high = math.isqrt(1 << 2047)
while True:
    p, q = prime(low, high, e), prime(low, high, e)
    n = p * q
    if p != q and n.bit_length() == 2047:
        break
if p < q:
    p, q = q, p
d = pow(e, -1, (p - 1) * (q - 1))
fields = [
    ("version", 0),
    ("n", n),
    ("e", e),
    ("d", d),
    ("p", p),
    ("q", q),
    ("dp", d % (p - 1)),
    ("dq", d % (q - 1)),
    ("qinv", pow(q, -1, p)),
]
print("asn1=SEQUENCE:key\n\n[key]")
for name, value in fields:
    print(f"{name}=INTEGER:0x{value:X}")
