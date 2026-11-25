#!/usr/bin/env bash
# Writes the PKCS #12 test files of `crates/cert-files/src/pkcs12/tests.rs`, and checks each one
# with the OpenSSL that wrote it. README.md says what each file is for.
#
#   OPENSSL_1_1=/path/to/openssl-1.1.1w OPENSSL_3=/path/to/openssl-3 OPENSSL_1_0=/path/to/1.0.2 \
#     OPENSSL_3_PREFIX=/path/to/openssl-3/prefix CC=cc ./make.sh
#
# `./make.sh task12` writes only the files of the decryption of the safes and of the keys,
# `./make.sh task11c` only the seeds of the fuzz target, and `./make.sh task13` only the chains. A
# whole run writes them too. OPENSSL_3_PREFIX holds the headers and the library that write.c links
# against.
#
# The salts are random, so a new run writes other bytes, and every test still passes. After a run,
# write the file of the bare empty password again, and check it with the second step:
#
#   TADORU_WRITE_PKCS12_FILES=1 cargo test -p cert-files --lib pkcs12::tests::files
#   ./make.sh check-bare
#
# The seeds of the fuzz target pkcs12_read are made of these files, so write them again too:
#
#   TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p cert-files seeds
set -euo pipefail
cd "$(dirname "$0")"

: "${OPENSSL_1_1:?the path of an openssl of 1.1.1}"
: "${OPENSSL_3:?the path of an openssl of 3}"
: "${OPENSSL_1_0:?the path of an openssl of 1.0.2}"

# A password outside ASCII, with a character outside the BMP, which UTF-16 writes as a pair.
WIDE='pässwörd✓🔑'

# Checks the MAC of a file with an openssl and a password, and that openssl says so.
verified() {
  local openssl=$1 file=$2 password=$3
  shift 3
  # An openssl that fails the MAC exits with an error, before it reads a bag.
  "$openssl" pkcs12 "$@" -in "$file" -nokeys -passin "pass:$password" >/dev/null 2>&1 \
    || { echo "$file: $openssl does not open it" >&2; exit 1; }
}

if [ "${1:-}" = check-bare ]; then
  # For the empty password, apps/pkcs12.c of OpenSSL 1.1.1w and 3.6.5 tries the MAC with no bytes
  # first (PKCS12_verify_mac with a NULL password), then with the empty text and its terminator. The
  # reader tries them the other way round. The test of the reader holds that the terminated form
  # does not open this file, so a pass here comes from the bare form.
  for openssl in "$OPENSSL_1_1" "$OPENSSL_3"; do
    verified "$openssl" bare-empty.p12 ''
  done
  echo "bare-empty.p12: verified by both"
  exit 0
fi

# The test key and its certificate: EC P-256, CN pkcs12.test, for 100 years. They guard nothing.
if [ ! -f key.pem ]; then
  "$OPENSSL_3" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem \
    -out cert.pem -days 36500 -subj /CN=pkcs12.test 2>/dev/null
fi

export11() { "$OPENSSL_1_1" pkcs12 -export -in cert.pem -inkey key.pem "$@"; }
export3() { "$OPENSSL_3" pkcs12 -export -in cert.pem -inkey key.pem "$@"; }
export10() { "$OPENSSL_1_0" pkcs12 -export -in cert.pem -inkey key.pem "$@"; }

# The files of the decryption of the safes and of the keys.
task12() {
  : "${OPENSSL_3_PREFIX:?the prefix of an openssl of 3, with its headers}"
  # The oracle: the key and the certificate as DER, which every file that opens must give back.
  "$OPENSSL_3" pkcs8 -topk8 -nocrypt -outform DER -in key.pem -out key.der
  "$OPENSSL_3" x509 -outform DER -in cert.pem -out cert.der
  # PBES2 with HMAC-SHA-1 and its PRF left out (its DEFAULT), from OpenSSL 1.0.2.
  export10 -out openssl10-aes256.p12 -passout pass:secret -keypbe AES-256-CBC -certpbe AES-256-CBC
  export10 -out openssl10-aes128.p12 -passout pass:secret -keypbe AES-128-CBC -certpbe AES-128-CBC
  verified "$OPENSSL_1_0" openssl10-aes256.p12 secret
  verified "$OPENSSL_1_0" openssl10-aes128.p12 secret
  # A clear keyBag, safes with no encryption, keys under RC2, AES-128, and a budget passed.
  export3 -out openssl3-keybag.p12 -passout pass:secret -keypbe NONE
  export3 -out openssl3-nocertpbe.p12 -passout pass:secret -certpbe NONE
  export3 -out openssl3-key-rc2.p12 -passout pass:secret -legacy -keypbe PBE-SHA1-RC2-40
  export3 -out openssl3-key-rc2-128.p12 -passout pass:secret -legacy -keypbe PBE-SHA1-RC2-128
  export3 -out openssl3-aes128.p12 -passout pass:secret -keypbe AES-128-CBC -certpbe AES-128-CBC
  export3 -out openssl3-legacy-iter-100000.p12 -passout pass:secret -legacy -iter 100000
  for file in openssl3-keybag.p12 openssl3-nocertpbe.p12 openssl3-aes128.p12; do
    verified "$OPENSSL_3" "$file" secret
  done
  for file in openssl3-key-rc2.p12 openssl3-key-rc2-128.p12 openssl3-legacy-iter-100000.p12; do
    verified "$OPENSSL_3" "$file" secret -legacy
  done
  # The two files that only the library writes: a NULL password everywhere, and two passwords.
  "${CC:-cc}" -Wall -Wextra -O1 -I"$OPENSSL_3_PREFIX/include" write.c -L"$OPENSSL_3_PREFIX/lib" \
    -lcrypto -Wl,-rpath,"$OPENSSL_3_PREFIX/lib" -o "${TMPDIR:-/tmp}/pkcs12-write"
  "${TMPDIR:-/tmp}/pkcs12-write"
  rm -f "${TMPDIR:-/tmp}/pkcs12-write"
  # OpenSSL tries a NULL password first for the empty one, and decrypts the safes with it.
  verified "$OPENSSL_3" bare-pbes1.p12 ''
  chmod 0644 ./*.p12 ./*.der
}

if [ "${1:-}" = task12 ]; then
  task12
  exit 0
fi

# The seeds of the fuzz target pkcs12_read, with 8 iterations each, so they open within the bounds
# of a fuzz build. `src/pkcs12/tests/seeds.rs` copies them into the seeds.
task11c() {
  export3 -out openssl3-legacy-iter-8.p12 -passout pass:secret -legacy -iter 8
  export3 -out openssl3-keybag-iter-8.p12 -passout pass:secret -keypbe NONE -iter 8
  export3 -out openssl3-nocertpbe-iter-8.p12 -passout pass:secret -certpbe NONE -iter 8
  export3 -out openssl3-clear-iter-8.p12 -passout pass:secret -keypbe NONE -certpbe NONE -iter 8
  export3 -out openssl3-empty-iter-8.p12 -passout pass: -iter 8
  export3 -out openssl3-other-iter-8.p12 -passout pass:another-password -iter 8
  export3 -out openssl3-sha1-iter-8.p12 -passout pass:secret -keypbe AES-128-CBC \
    -certpbe AES-128-CBC -macalg sha1 -iter 8
  for file in openssl3-keybag-iter-8.p12 openssl3-nocertpbe-iter-8.p12 openssl3-clear-iter-8.p12 \
    openssl3-sha1-iter-8.p12; do
    verified "$OPENSSL_3" "$file" secret
  done
  verified "$OPENSSL_3" openssl3-legacy-iter-8.p12 secret -legacy
  verified "$OPENSSL_3" openssl3-empty-iter-8.p12 ''
  verified "$OPENSSL_3" openssl3-other-iter-8.p12 another-password
  chmod 0644 ./*.p12
}

# The chains: a chain of three that OpenSSL issued, a root, an intermediate and a leaf for the test
# key, with the DER of each, which the tests hold the order to. The keys of the root and the
# intermediate are thrown away.
task13() {
  local dir
  dir=$(mktemp -d)
  "$OPENSSL_3" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/root.key" \
    -out "$dir/root.pem" -days 36500 -subj /CN=pkcs12.test-root 2>/dev/null
  "$OPENSSL_3" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/ca.key" \
    -out "$dir/ca.csr" -subj /CN=pkcs12.test-ca 2>/dev/null
  printf 'basicConstraints=critical,CA:TRUE\n' >"$dir/ca.ext"
  "$OPENSSL_3" x509 -req -in "$dir/ca.csr" -CA "$dir/root.pem" -CAkey "$dir/root.key" -set_serial 2 \
    -days 36500 -extfile "$dir/ca.ext" -out "$dir/ca.pem" 2>/dev/null
  "$OPENSSL_3" req -new -key key.pem -out "$dir/leaf.csr" -subj /CN=pkcs12.test 2>/dev/null
  "$OPENSSL_3" x509 -req -in "$dir/leaf.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -set_serial 3 \
    -days 36500 -out "$dir/leaf.pem" 2>/dev/null
  "$OPENSSL_3" verify -CAfile "$dir/root.pem" -untrusted "$dir/ca.pem" "$dir/leaf.pem" >/dev/null
  cat "$dir/ca.pem" "$dir/root.pem" >"$dir/chain.pem"
  "$OPENSSL_3" pkcs12 -export -in "$dir/leaf.pem" -inkey key.pem -certfile "$dir/chain.pem" \
    -out openssl3-chain-iter-8.p12 -passout pass:secret -iter 8
  verified "$OPENSSL_3" openssl3-chain-iter-8.p12 secret
  "$OPENSSL_3" x509 -in "$dir/leaf.pem" -outform DER -out chain-leaf.der
  "$OPENSSL_3" x509 -in "$dir/ca.pem" -outform DER -out chain-ca.der
  "$OPENSSL_3" x509 -in "$dir/root.pem" -outform DER -out chain-root.der
  rm -rf "$dir"
  chmod 0644 ./*.p12 ./*.der
}

if [ "${1:-}" = task13 ]; then
  task13
  exit 0
fi

if [ "${1:-}" = task11c ]; then
  task11c
  exit 0
fi

# OpenSSL 1.1.1: RC2-40 on the certificates, Triple DES on the key, a MAC of SHA-1.
export11 -out openssl11.p12 -passout pass:secret
export11 -out openssl11-empty.p12 -passout pass:
export11 -out openssl11-wide.p12 -passout "pass:$WIDE"
export11 -out openssl11-wide-aes.p12 -passout "pass:$WIDE" -keypbe AES-256-CBC -certpbe AES-256-CBC
verified "$OPENSSL_1_1" openssl11.p12 secret
verified "$OPENSSL_1_1" openssl11-empty.p12 ''
verified "$OPENSSL_1_1" openssl11-wide.p12 "$WIDE"
verified "$OPENSSL_1_1" openssl11-wide-aes.p12 "$WIDE"

# OpenSSL 3: PBES2 with AES-256-CBC, a MAC of SHA-256.
export3 -out openssl3.p12 -passout pass:secret
export3 -out openssl3-empty.p12 -passout pass:
export3 -out openssl3-wide.p12 -passout "pass:$WIDE"
export3 -out openssl3-wide-pbes1.p12 -passout "pass:$WIDE" -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES
export3 -out openssl3-legacy.p12 -passout pass:secret -legacy
export3 -out openssl3-iter-8.p12 -passout pass:secret -iter 8
export3 -out openssl3-iter-100000.p12 -passout pass:secret -iter 100000 -macsaltlen 64
export3 -out openssl3-iter-100001.p12 -passout pass:secret -iter 100001
export3 -out openssl3-salt-65.p12 -passout pass:secret -macsaltlen 65
export3 -out openssl3-nomac.p12 -passout pass:secret -nomac
export3 -out openssl3-pbmac1.p12 -passout pass:secret -pbmac1_pbkdf2
for file in openssl3.p12 openssl3-iter-8.p12 openssl3-iter-100000.p12 openssl3-iter-100001.p12 \
  openssl3-salt-65.p12 openssl3-pbmac1.p12; do
  verified "$OPENSSL_3" "$file" secret
done
verified "$OPENSSL_3" openssl3-empty.p12 ''
verified "$OPENSSL_3" openssl3-wide.p12 "$WIDE"
verified "$OPENSSL_3" openssl3-wide-pbes1.p12 "$WIDE"
verified "$OPENSSL_3" openssl3-legacy.p12 secret -legacy
"$OPENSSL_3" pkcs12 -in openssl3-nomac.p12 -info -noout -passin pass:secret 2>&1 \
  | grep -q 'MAC is absent' || { echo "openssl3-nomac.p12 has a MAC" >&2; exit 1; }

# OpenSSL 1.0.2: the defaults of 1.1. Its password outside ASCII takes each byte of UTF-8 as one
# unit of UTF-16, which the reader refuses.
export10 -out openssl10.p12 -passout pass:secret
export10 -out openssl10-wide.p12 -passout "pass:$WIDE"
verified "$OPENSSL_1_0" openssl10.p12 secret
verified "$OPENSSL_1_0" openssl10-wide.p12 "$WIDE"

# BER: the PFX of openssl3.p12, its outer SEQUENCE with a length that it does not state.
header=$(head -c 2 openssl3.p12 | od -An -tx1 | tr -d ' ')
[ "$header" = 3082 ] || { echo "openssl3.p12 does not start with 30 82" >&2; exit 1; }
{ printf '\x30\x80'; tail -c +5 openssl3.p12; printf '\x00\x00'; } >openssl3-ber.p12
verified "$OPENSSL_3" openssl3-ber.p12 secret

task12
task11c
task13
chmod 0644 ./*.p12
echo "written; now write bare-empty.p12 again and run ./make.sh check-bare"
