# TLS test fixtures

`make.sh` makes the certificates and keys of the DNS over TLS tests. The tests run it once per
test run, into a temporary directory, and read the files from there. No key is in the
repository, because a committed private key trips the secret scanner. The tests need OpenSSL 3
and python3.

The script writes these files:

| File                 | What it is                                                            |
| -------------------- | --------------------------------------------------------------------- |
| `ca.crt`, `ca.key`   | A test certificate authority, ECDSA P-256. It signs every leaf        |
| `p256.*`             | A leaf with an ECDSA P-256 key, the kind certbot issues by default    |
| `p521.*`             | A leaf with an ECDSA P-521 key, which ring refuses to sign with       |
| `rsa-2048.*`         | A leaf with a 2048-bit RSA key, the smallest that the server takes    |
| `rsa-2047.*`         | A leaf with a 2047-bit RSA key, one bit under the floor               |
| `rsa-2048-pkcs1.key` | The key of `rsa-2048.crt` in the PKCS 1 form, `BEGIN RSA PRIVATE KEY` |

Each `.crt` file is a chain: the leaf first, then `ca.crt`. Each leaf names
`dns.example.test`. `rsa-2047.py` makes the 2047-bit key from two primes of 1024 bits each.
OpenSSL makes a 2047-bit key from a 1024-bit and a 1023-bit prime, and ring refuses that key
for the prime, before the floor of the server is reached.

To look at the files, run the script in an empty directory:

```sh
mkdir /tmp/tls && cd /tmp/tls && sh /path/to/ariadne/tests/fixtures/tls/make.sh
```
