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
| `rsa-1024.*`         | A leaf with a 1024-bit RSA key, which ring refuses to sign with       |

Each `.crt` file is a chain: the leaf first, then `ca.crt`. Each leaf names
`dns.example.test`. `rsa-2047.py` makes the 2047-bit key from two primes of 1024 bits each.
OpenSSL makes a 2047-bit key from a 1024-bit and a 1023-bit prime, and ring refuses that key
for the prime, before the floor of the server is reached.

The script also writes the PKCS #12 files of `tls_pkcs12_file`. Each holds a key and its chain,
and a MAC of SHA-256. The password is `secret`, but in `p256-empty.p12`, whose password is empty.
The safes and the key are under PBES2 with AES-256-CBC, as OpenSSL 3 writes them by default, but in
the two `keybag` files and `bad-ca.p12`, which encrypt nothing.

| File                  | What it is                                                           |
| --------------------- | -------------------------------------------------------------------- |
| `p256.p12`            | `p256.key` with `p256.crt`                                           |
| `p256-empty.p12`      | The same with the empty password                                     |
| `p256-keybag.p12`     | The same with nothing encrypted: a clear key bag in a safe of data   |
| `p256-other.p12`      | The same with the password `other`                                   |
| `p256-canary-a.p12`, `p256-canary-b.p12` | The same with the passwords `canary-a-7f3e9b21d4c6` and `canary-b-0a58c2e6f913`, which no word of a restore holds |
| `p256-nokey.p12`      | `p256.crt` with no key, under `secret`                               |
| `rsa-1024.p12`        | `rsa-1024.key` with `rsa-1024.crt`                                   |
| `rsa-2047.p12`        | `rsa-2047.key` with `rsa-2047.crt`                                   |
| `mismatch.p12`        | `ca.key` with `p256.crt`. The leaf of the file is the P-256 leaf     |
| `mismatch-keybag.p12` | The same with nothing encrypted                                      |
| `bad-ca.p12`          | `p256.key` with `p256.crt`, and the CA certificate, the first of the file, has no date that reads. `pkcs12-bad-ca.py` makes it from `mismatch-keybag.p12` |

To look at the files, run the script in an empty directory:

```sh
mkdir /tmp/tls && cd /tmp/tls && sh /path/to/tadoru/tests/fixtures/tls/make.sh
```
