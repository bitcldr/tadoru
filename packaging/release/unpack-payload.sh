#!/bin/sh
#
# Checks a release payload, and unpacks the archive of one architecture for the tests of a release
# that `.github/workflows/release.yml` runs. See "The tests of the payload" in
# docs/18-ops-polish/01-packaging-final.md.
#
#   packaging/release/unpack-payload.sh PAYLOAD SHA ARCH OUT [--emulated]
#
# PAYLOAD is the downloaded payload, SHA the planned commit, ARCH `amd64` or `arm64`, and OUT a
# directory to make. It refuses a runner of another machine, a checkout of another commit, a plan of
# another commit, a sum that does not match, and an archive binary of another machine. A runner with
# an emulator could still run a binary of the wrong machine, so the check reads the ELF header
# rather than waiting for the start to fail. On success it prints the lines that the job appends to
# `$GITHUB_ENV`.
#
# With `--emulated`, the runner must be another machine than ARCH, which it runs under emulation.
# Every other check stays.

set -eu

fail() {
	echo "unpack-payload.sh: $*" >&2
	exit 1
}

usage="usage: unpack-payload.sh PAYLOAD SHA ARCH OUT [--emulated]"
[ $# -eq 4 ] || [ $# -eq 5 ] || fail "$usage"
payload=$1
sha=$2
arch=$3
out=$4
emulated=false
if [ $# -eq 5 ]; then
    [ "$5" = --emulated ] || fail "$usage"
    emulated=true
fi

# The name of the machine as `uname -m` gives it, and the field `e_machine` of the ELF header as
# its two bytes in little-endian order.
case "$arch" in
amd64) machine=x86_64 elf=3e00 ;;
arm64) machine=aarch64 elf=b700 ;;
*) fail "no architecture '$arch'" ;;
esac

runner=$(uname -m)
if [ "$emulated" = true ]; then
    [ "$runner" != "$machine" ] || fail "this runner is $runner, and an emulated job tests $arch on another machine"
else
    [ "$runner" = "$machine" ] || fail "this runner is $runner, and the job tests $arch"
fi

head=$(git rev-parse HEAD)
[ "$head" = "$sha" ] || fail "the checkout is $head, and the plan is $sha"

# The plan is pretty JSON, one field on each line, as the helper writes it: `{`, then lines of
# exactly two spaces, a name and a plain value, then `}`. Anything else, such as a nested object
# whose own `sha` could stand in for the top one, is refused before a field is read. So the
# runner has no need of jq.
if [ "$(sed -n '1p' "$payload/plan.json")" != "{" ] || [ "$(sed -n '$p' "$payload/plan.json")" != "}" ] \
	|| sed '1d;$d' "$payload/plan.json" | grep -qvE '^  "[a-z0-9_]+": ("[^"\\]*"|null|[0-9]+),?$'; then
	fail "plan.json is not the flat plan that the helper writes"
fi
# A name twice could hide the value that a JSON reader takes, which is the last one.
if [ -n "$(sed '1d;$d' "$payload/plan.json" | cut -d '"' -f 2 | sort | uniq -d)" ]; then
	fail "plan.json names a field twice"
fi

# One field of the plan, whose value matches the pattern.
field() {
	value=$(sed -n "s/^  \"$1\": \"\\($2\\)\",\\{0,1\\}\$/\\1/p" "$payload/plan.json")
	if [ -z "$value" ] || [ "$(printf '%s\n' "$value" | wc -l)" -ne 1 ]; then
		fail "plan.json holds no single $1"
	fi
	printf '%s\n' "$value"
}
planned=$(field sha '[0-9a-f]\{40\}')
[ "$planned" = "$sha" ] || fail "plan.json names the commit $planned, not $sha"
version=$(field version '[0-9A-Za-z.-]\{1,\}')

archive="tadoru-$version-linux-$arch.tar.gz"
grep -qxF "$(sha256sum "$payload/$archive" | cut -d ' ' -f 1)  $archive" "$payload/SHA256SUMS" \
	|| fail "SHA256SUMS does not list $archive with its digest"
(cd "$payload" && sha256sum --check --strict SHA256SUMS >&2) || fail "SHA256SUMS does not match"

# The archive is flat and holds these four regular files alone, as the helper writes it: no
# directory, no link, no other name. A link could point the tests at a file of the checkout.
names=$(tar -tzf "$payload/$archive" | tr '\n' ' ')
[ "$names" = "LICENSE install.sh tadoru tadoru.service " ] \
	|| fail "$archive holds '$names', not the four files of a release"
if tar -tvzf "$payload/$archive" | cut -c1 | grep -qvx -- '-'; then
	fail "$archive holds an entry that is not a regular file"
fi

mkdir "$out"
tar -xzf "$payload/$archive" -C "$out"

# The first 20 bytes of the header: the magic, 64-bit, little endian, version 1, then the padding
# and the type, and last the machine.
header=$(od -An -tx1 -N20 "$out/tadoru" | tr -d ' \n')
case "$header" in
7f454c46020101*) ;;
*) fail "the tadoru of $archive is no 64-bit little-endian ELF file" ;;
esac
found=$(printf '%s' "$header" | cut -c37-40)
[ "$found" = "$elf" ] || fail "the tadoru of $archive has the ELF machine bytes $found, and $arch has $elf"

echo "VERSION=$version"
echo "ARCHIVE_DIR=$out"
echo "EXPECTED_VERSION=tadoru $version ($sha)"
