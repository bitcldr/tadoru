# The PKCS #12 test files

These files are the input of the tests of the reader in `crates/cert-files/src/pkcs12/tests.rs`.
`make.sh` writes them, and checks each one with the OpenSSL that wrote it. The salts are random,
so a new run writes other bytes, and every test still passes.

`key.pem` and `cert.pem` are a test key and its certificate: EC P-256, CN `pkcs12.test`, for 100
years. They were made for these files and guard nothing. The key is checked in, so a new run of
`make.sh` packs the same key.

The OpenSSL versions are 1.1.1w (built from its release source, whose checksum and signature were
checked), 3.6.5 and 1.0.2k-fips. Every password is `secret`, except where the table says otherwise.
`WIDE` is `pässwörd✓🔑`, a password outside ASCII with a character outside the BMP.

| File | Written by | Password | For |
| --- | --- | --- | --- |
| `openssl11.p12` | 1.1.1w, defaults: RC2-40 on the certificates, Triple DES on the key, a MAC of SHA-1 | `secret` | A file of 1.1 opens |
| `openssl11-empty.p12` | 1.1.1w, `-passout pass:` | empty | The empty password, in the form with a terminator |
| `openssl11-wide.p12` | 1.1.1w, defaults | `WIDE` | A password outside ASCII, PBES1 |
| `openssl11-wide-aes.p12` | 1.1.1w, `-keypbe AES-256-CBC -certpbe AES-256-CBC` | `WIDE` | A password outside ASCII, PBES2 |
| `openssl3.p12` | 3.6.5, defaults: PBES2 with AES-256-CBC, a MAC of SHA-256 | `secret` | A file of 3 opens. The encoder of the tests changes it |
| `openssl3-empty.p12` | 3.6.5, `-passout pass:` | empty | The empty password, and an AES file of PBES2 |
| `openssl3-wide.p12` | 3.6.5, defaults | `WIDE` | A password outside ASCII, PBES2 |
| `openssl3-wide-pbes1.p12` | 3.6.5, `-keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES` | `WIDE` | A password outside ASCII, PBES1 |
| `openssl3-legacy.p12` | 3.6.5, `-legacy` | `secret` | The defaults of 1.1, from 3 |
| `openssl3-iter-8.p12` | 3.6.5, `-iter 8` | `secret` | Opens within the bounds of a fuzz build |
| `openssl3-iter-100000.p12` | 3.6.5, `-iter 100000 -macsaltlen 64` | `secret` | The bounds of rule 3, which open |
| `openssl3-iter-100001.p12` | 3.6.5, `-iter 100001` | `secret` | Past the bound of iterations: refused |
| `openssl3-salt-65.p12` | 3.6.5, `-macsaltlen 65` | `secret` | Past the bound of a salt: refused |
| `openssl3-nomac.p12` | 3.6.5, `-nomac` | `secret` | No MAC: refused |
| `openssl3-pbmac1.p12` | 3.6.5, `-pbmac1_pbkdf2` | `secret` | A MAC of PBMAC1: refused |
| `openssl3-ber.p12` | `make.sh`, from `openssl3.p12`: its outer `30 82 LL LL` is `30 80`, with `00 00` at the end | `secret` | BER: refused, with the command. OpenSSL 3 reads it, so the command works |
| `openssl10.p12` | 1.0.2k, defaults | `secret` | The defaults of 1.1, from 1.0 |
| `openssl10-wide.p12` | 1.0.2k, defaults | `WIDE` | OpenSSL 1.0 takes each byte of UTF-8 as a unit of UTF-16: refused |
| `bare-empty.p12` | The encoder of the tests, from `openssl3-empty.p12`, with its MAC over no bytes of password | empty | The bare form of the empty password. OpenSSL 1.1.1w and 3.6.5 check it with a NULL password (`make.sh check-bare`) |

The files of the decryption of the safes and of the keys, which `./make.sh task12` writes again alone:

| File | Written by | Password | For |
| --- | --- | --- | --- |
| `key.der`, `cert.der` | 3.6.5, `pkcs8 -topk8 -nocrypt` and `x509`, from `key.pem` and `cert.pem` | | The oracle: every file that opens gives this key and this certificate |
| `openssl10-aes256.p12`, `openssl10-aes128.p12` | 1.0.2k, `-keypbe` and `-certpbe` of AES-256-CBC or AES-128-CBC | `secret` | PBES2 with HMAC-SHA-1, its PRF left out |
| `openssl3-keybag.p12` | 3.6.5, `-keypbe NONE` | `secret` | A clear key bag |
| `openssl3-nocertpbe.p12` | 3.6.5, `-certpbe NONE` | `secret` | Every safe in the clear |
| `openssl3-key-rc2.p12` | 3.6.5, `-legacy -keypbe PBE-SHA1-RC2-40` | `secret` | A key under RC2-40: refused |
| `openssl3-key-rc2-128.p12` | 3.6.5, `-legacy -keypbe PBE-SHA1-RC2-128` | `secret` | A key under a scheme outside the set: refused |
| `openssl3-aes128.p12` | 3.6.5, `-keypbe` and `-certpbe` of AES-128-CBC | `secret` | AES-128 |
| `openssl3-legacy-iter-100000.p12` | 3.6.5, `-legacy -iter 100000` | `secret` | 500,000 iterations in the clear: refused before any KDF |
| `bare-pbes1.p12` | `write.c`, PKCS12_create of OpenSSL 3.6.5 with a NULL password | empty | PBES1 with the bare form of the empty password. OpenSSL opens it with `-passin pass:` |
| `two-passwords.p12` | `write.c`: the safes under `secret`, the MAC under `other` | `other` for the MAC | A MAC that passes and a safe that does not decrypt. `write.c` makes the file again until the first encrypted safe fails its padding under `other`, so the reader refuses it as `Undecrypted` |

The seeds of the fuzz target `pkcs12_read`, which `./make.sh task11c` writes again alone. Each has 8 iterations in every KDF and in its MAC, so it opens within the bounds of a
fuzz build. `src/pkcs12/tests/seeds.rs` copies them, with `openssl3-iter-8.p12`, into
`fuzz/seeds/pkcs12_read/`, and makes the rest of the seeds of them. It also takes the authenticated
safe of each of them, of `openssl3-iter-8.p12`, and of `openssl3-chain-iter-8.p12` of the chains.
These are the `openssl3-*` seeds of the fuzz target `pkcs12_inside`, whose sealer gives each a MAC
of its own:

| File | Written by | Password | For |
| --- | --- | --- | --- |
| `openssl3-legacy-iter-8.p12` | 3.6.5, `-legacy -iter 8` | `secret` | RC2-40 on the certificates, Triple DES on the key, a MAC of SHA-1 |
| `openssl3-keybag-iter-8.p12` | 3.6.5, `-keypbe NONE -iter 8` | `secret` | A clear key bag |
| `openssl3-nocertpbe-iter-8.p12` | 3.6.5, `-certpbe NONE -iter 8` | `secret` | Every safe in the clear |
| `openssl3-clear-iter-8.p12` | 3.6.5, `-keypbe NONE -certpbe NONE -iter 8` | `secret` | Nothing encrypted, so the MAC alone tells the two passwords of the target apart |
| `openssl3-empty-iter-8.p12` | 3.6.5, `-passout pass: -iter 8` | empty | The empty password. The encoder makes its bare form of it |
| `openssl3-other-iter-8.p12` | 3.6.5, `-passout pass:another-password -iter 8` | `another-password` | The third password of the target, which this file alone takes |
| `openssl3-sha1-iter-8.p12` | 3.6.5, AES-128-CBC for both, `-macalg sha1 -iter 8` | `secret` | AES-128 under a MAC of SHA-1 |

The chains, which `./make.sh task13` writes again alone:

| File | Written by | Password | For |
| --- | --- | --- | --- |
| `openssl3-chain-iter-8.p12` | 3.6.5, `-certfile` of an intermediate and a root, `-iter 8` | `secret` | A chain of three that OpenSSL issued, which orders |
| `chain-leaf.der`, `chain-ca.der`, `chain-root.der` | 3.6.5, `x509 -outform DER` | | The oracle of its order: the leaf for the test key, the intermediate `CN=pkcs12.test-ca` and the root `CN=pkcs12.test-root`. Their keys were thrown away |

To write them again:

```bash
OPENSSL_1_1=/path/to/openssl-1.1.1w OPENSSL_3=/path/to/openssl-3 OPENSSL_1_0=/path/to/openssl-1.0.2 \
  ./make.sh
TADORU_WRITE_PKCS12_FILES=1 cargo test -p cert-files --lib pkcs12::tests::files
OPENSSL_1_1=... OPENSSL_3=... OPENSSL_1_0=... ./make.sh check-bare
TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p cert-files seeds
```
