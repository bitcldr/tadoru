#!/bin/sh
#
# Signs a copy of a release payload with a key that it makes and removes, so that the jobs `unit`
# and `installer` of `.github/workflows/release.yml` can run the install script with a signature
# before the job `sign` made the real one.
#
#   packaging/release/signed-copy.sh PAYLOAD OUT
#
# PAYLOAD is the checked payload, which stays as it is, and OUT a directory to make. OUT/release is
# a copy of the payload with `SHA256SUMS.sig`. OUT/tadoru-install.sh is the install script of the
# payload with one changed line, the one of the release key: it names the public key of this run.
# The private key is in a directory of this user alone for this run, and nothing prints it.
#
# It refuses a script that does not name one release key in the one form, and a copy that differs
# from the script in anything but that key.

set -eu

fail() {
	echo "signed-copy.sh: $*" >&2
	exit 1
}

[ $# -eq 2 ] || fail "usage: signed-copy.sh PAYLOAD OUT"
payload=$1
out=$2
script=tadoru-install.sh
for name in "$script" SHA256SUMS; do
	if [ -L "$payload/$name" ] || [ ! -f "$payload/$name" ]; then
		fail "$name of the payload is not a regular file"
	fi
done
if [ -e "$payload/SHA256SUMS.sig" ] || [ -L "$payload/SHA256SUMS.sig" ]; then
	fail "the payload has a SHA256SUMS.sig already"
fi

# The line of the release key: one tab, the name, and the base64 of the public key.
line=$(printf '\trelease_key="')
form='MCowBQYDK2VwAyEA[A-Za-z0-9+/]\{43\}='
[ "$(grep -c '^[[:space:]]*release_key=' "$payload/$script")" = 1 ] \
	|| fail "the install script does not set release_key once"
at=$(sed -n "/^$line$form\"\$/=" "$payload/$script")
[ -n "$at" ] || fail "the install script names no release key in the form of a public key"

mkdir "$out" "$out/release"
own=$(mktemp -d)
trap 'rm -rf -- "$own"' EXIT
openssl genpkey -algorithm ed25519 -out "$own/key.pem"
# To a file first: in a pipe, a failed openssl passes as the exit code of sed.
openssl pkey -in "$own/key.pem" -pubout >"$own/public.pem" || fail "openssl gave no public key"
public=$(sed -n 2p "$own/public.pem")
printf '%s\n' "$public" | grep -qx "$form" || fail "openssl gave no public key in the known form"

cp -R -- "$payload/." "$out/release"
openssl pkeyutl -sign -rawin -inkey "$own/key.pem" -in "$out/release/SHA256SUMS" \
	-out "$out/release/SHA256SUMS.sig"
[ "$(wc -c <"$out/release/SHA256SUMS.sig")" -eq 64 ] || fail "the signature has not 64 bytes"

sed "${at}s|$form|$public|" "$payload/$script" >"$out/$script"
# The copy: the new key in that line, and every other byte as it was.
[ "$(sed -n "${at}p" "$out/$script")" = "$line$public\"" ] || fail "the copy does not name the new key"
! cmp -s "$payload/$script" "$out/$script" || fail "the copy names the key of the script"
sed "${at}d" "$payload/$script" >"$own/before"
sed "${at}d" "$out/$script" >"$own/after"
cmp -s "$own/before" "$own/after" || fail "the copy differs from the script in more than the key"
cmp -s "$payload/$script" "$out/release/$script" || fail "the payload changed"
echo "signed-copy.sh: $out/release is signed, and line $at of $out/$script names its key"
