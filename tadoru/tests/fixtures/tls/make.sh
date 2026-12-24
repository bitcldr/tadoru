#!/bin/sh
# Make the TLS test certificates and keys in the working directory. The tests run this into a
# temporary directory, because a private key in the repository trips the secret scanner.
# Needs OpenSSL 3 and python3.
set -eu
here=$(dirname "$0")
days=3650
name=dns.example.test
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.crt -days $days -subj "/CN=Tadoru test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
# A leaf named $1, signed by the CA. With $2, a new key of that kind. Without, the key in $1.key.
leaf() {
  if [ $# -gt 1 ]; then
    openssl req -new -newkey "$2" ${3:+-pkeyopt "$3"} -nodes -keyout "$1.key" \
      -out "$1.csr" -subj "/CN=$name"
  else
    openssl req -new -key "$1.key" -out "$1.csr" -subj "/CN=$name"
  fi
  printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' \
    "$name" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -days $days \
    -extfile "$1.ext" -out "$1.leaf"
  cat "$1.leaf" ca.crt > "$1.crt"
  rm "$1.csr" "$1.ext" "$1.leaf"
}
leaf p256 ec ec_paramgen_curve:P-256
leaf p521 ec ec_paramgen_curve:P-521
leaf rsa-2048 rsa:2048
openssl pkey -in rsa-2048.key -traditional -out rsa-2048-pkcs1.key
# OpenSSL makes a 2047-bit key from primes of 1024 and 1023 bits, which ring refuses for the
# prime. This key has two 1024-bit primes, so ring takes it, and the server's own floor refuses it.
python3 "$here/rsa-2047.py" > rsa-2047.cnf
openssl asn1parse -genconf rsa-2047.cnf -out rsa-2047.der -noout
openssl pkey -inform DER -in rsa-2047.der -out rsa-2047.key
rm rsa-2047.cnf rsa-2047.der
leaf rsa-2047
# The PKCS #12 files of `tls_pkcs12_file`, each with the password `secret` but `p256-empty.p12`.
# OpenSSL 3 writes PBES2 with AES-256-CBC and a MAC of SHA-256 by default.
leaf rsa-1024 rsa:1024
p12() {
  out=$1
  shift
  openssl pkcs12 -export -out "$out" "$@"
}
p12 p256.p12 -inkey p256.key -in p256.crt -passout pass:secret
p12 p256-empty.p12 -inkey p256.key -in p256.crt -passout pass:
p12 p256-keybag.p12 -inkey p256.key -in p256.crt -keypbe NONE -certpbe NONE -passout pass:secret
# The same chain under the password `other`, and under two passwords that no word of a restore
# holds, for the tests of a restore that can replace the password of the file.
p12 p256-other.p12 -inkey p256.key -in p256.crt -passout pass:other
p12 p256-canary-a.p12 -inkey p256.key -in p256.crt -passout pass:canary-a-7f3e9b21d4c6
p12 p256-canary-b.p12 -inkey p256.key -in p256.crt -passout pass:canary-b-0a58c2e6f913
# The chain with no key: its MAC opens with `secret`, and the reader finds no key in it.
p12 p256-nokey.p12 -nokeys -in p256.crt -passout pass:secret
p12 rsa-1024.p12 -inkey rsa-1024.key -in rsa-1024.crt -passout pass:secret
p12 rsa-2047.p12 -inkey rsa-2047.key -in rsa-2047.crt -passout pass:secret
# The key of the CA beside the P-256 chain. OpenSSL pairs the key with the CA certificate, and the
# reader takes the P-256 leaf as the leaf, so the key does not match it.
p12 mismatch.p12 -inkey ca.key -in p256.crt -passout pass:secret
# The same in the clear: a key bag and safes of type data, so the key is in the file as it is.
p12 mismatch-keybag.p12 -inkey ca.key -in p256.crt -keypbe NONE -certpbe NONE -passout pass:secret
# The same with the P-256 key, and with a CA certificate whose names read and whose dates do not. It
# is the first certificate of the file and the second of the chain.
openssl x509 -in ca.crt -outform DER -out ca.der
openssl pkcs8 -topk8 -nocrypt -in ca.key -outform DER -out ca-key.der
openssl pkcs8 -topk8 -nocrypt -in p256.key -outform DER -out p256-key.der
python3 "$here/pkcs12-bad-ca.py" mismatch-keybag.p12 ca.der ca-key.der p256-key.der > bad-ca.p12
rm ca.der ca-key.der p256-key.der
