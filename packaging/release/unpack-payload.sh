#!/bin/sh
#
# Checks a release payload, and unpacks the archive of one architecture for the tests of a release
# that `.github/workflows/release.yml` runs.
#
#   packaging/release/unpack-payload.sh PAYLOAD SHA ARCH OUT
#
# PAYLOAD is the downloaded payload, SHA the planned commit, ARCH `amd64` or `arm64` for a Linux
# archive or `macos-arm64` for the one of macOS, and OUT a directory to make. It refuses a runner of another machine, a checkout of another commit, a plan of
# another commit, a file of the payload that is a link or not a regular file, a sum that does not
# match, an install script that is not the one of the commit, an archive binary of another machine,
# and a plan that names no macOS archive where the job tests one. A runner with an emulator could still run a binary of the wrong machine, so the check
# reads the header of the binary rather than waiting for the start to fail. On success it prints the lines
# that the job appends to `$GITHUB_ENV`.

set -eu

fail() {
	echo "unpack-payload.sh: $*" >&2
	exit 1
}

[ $# -eq 4 ] || fail "usage: unpack-payload.sh PAYLOAD SHA ARCH OUT"
payload=$1
sha=$2
arch=$3
out=$4

# The name of the machine as `uname -m` gives it, the target in the name of the archive, its files,
# and the field `e_machine` of the ELF header as its two bytes in little-endian order. A program of
# macOS has no ELF header.
target=linux-$arch
files="LICENSE install.sh tadoru tadoru.service "
case "$arch" in
amd64) machine=x86_64 elf=3e00 ;;
arm64) machine=aarch64 elf=b700 ;;
macos-arm64) machine=arm64 elf="" target=$arch files="LICENSE tadoru " ;;
*) fail "no architecture '$arch'" ;;
esac

# macOS has shasum, which takes the same flags.
sha256() {
	if [ "$target" = macos-arm64 ]; then
		shasum -a 256 "$@"
	else
		sha256sum "$@"
	fi
}

runner=$(uname -m)
[ "$runner" = "$machine" ] || fail "this runner is $runner, and the job tests $arch"

head=$(git rev-parse HEAD)
[ "$head" = "$sha" ] || fail "the checkout is $head, and the plan is $sha"

# A file of the payload that this step reads is a regular file, not a link, before anything opens
# it. A link could name a file outside the payload, and a read of a FIFO waits for a writer.
plain() {
	case "$1" in
	'' | */* | . | ..) fail "SHA256SUMS names '$1', which is no file of the payload" ;;
	esac
	if [ -L "$payload/$1" ] || [ ! -f "$payload/$1" ]; then
		fail "$1 of the payload is not a regular file"
	fi
}
plain plan.json
plain SHA256SUMS

# The plan is pretty JSON, one field on each line, as the helper writes it: `{`, then lines of
# exactly two spaces, a name and a plain value, then `}`. Anything else, such as a nested object
# whose own `sha` could stand in for the top one, is refused before a field is read. So the
# runner has no need of jq.
if [ "$(sed -n '1p' "$payload/plan.json")" != "{" ] || [ "$(sed -n '$p' "$payload/plan.json")" != "}" ] \
	|| sed '1d;$d' "$payload/plan.json" | grep -qvE '^  "[a-z0-9_]+": ("[^"\\]*"|null|true|false|[0-9]+),?$'; then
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

if [ "$target" = macos-arm64 ] && ! grep -qxE '  "macos": true,?' "$payload/plan.json"; then
	fail "plan.json names no macOS archive"
fi

archive="tadoru-$version-$target.tar.gz"
script=tadoru-install.sh
# Every name that SHA256SUMS lists, the archive and the script, before any of them is read.
while IFS= read -r line || [ -n "$line" ]; do
	plain "${line#*  }"
done <"$payload/SHA256SUMS"
plain "$archive"
plain "$script"
grep -qxF "$(sha256 "$payload/$archive" | cut -d ' ' -f 1)  $archive" "$payload/SHA256SUMS" \
	|| fail "SHA256SUMS does not list $archive with its digest"
(cd "$payload" && sha256 --check --strict SHA256SUMS >&2) || fail "SHA256SUMS does not match"

# The install script beside the archives, a regular file as checked above: SHA256SUMS lists it
# with its digest, which is the SHA-256 of the file of the planned commit.
found=$(sha256 <"$payload/$script" | cut -d ' ' -f 1)
grep -qxF "$found  $script" "$payload/SHA256SUMS" || fail "SHA256SUMS does not list $script with its digest"
git cat-file -e "$sha:packaging/$script" 2>/dev/null || fail "the commit $sha holds no packaging/$script"
want=$(git cat-file blob "$sha:packaging/$script" | sha256 | cut -d ' ' -f 1)
[ "$found" = "$want" ] || fail "$script of the payload is not packaging/$script of the commit $sha"

# The archive is flat and holds these regular files alone, as the helper writes it: no
# directory, no link, no other name. A link could point the tests at a file of the checkout.
names=$(tar -tzf "$payload/$archive" | tr '\n' ' ')
[ "$names" = "$files" ] || fail "$archive holds '$names', not the files of a release: '$files'"
if tar -tvzf "$payload/$archive" | cut -c1 | grep -qvx -- '-'; then
	fail "$archive holds an entry that is not a regular file"
fi

mkdir "$out"
tar -xzf "$payload/$archive" -C "$out"

# The first 20 bytes of the header: the magic, 64-bit, little endian, version 1, then the padding
# and the type, and last the machine.
header=$(od -An -tx1 -N20 "$out/tadoru" | tr -d ' \n')
if [ "$target" = macos-arm64 ]; then
	# A 64-bit Mach-O file: the magic, the CPU type and subtype of Apple silicon, and the type of a
	# program.
	case "$header" in
	cffaedfe0c0000010000000002000000*) ;;
	*) fail "the tadoru of $archive is no program of macOS on Apple silicon" ;;
	esac
else
	case "$header" in
	7f454c46020101*) ;;
	*) fail "the tadoru of $archive is no 64-bit little-endian ELF file" ;;
	esac
	found=$(printf '%s' "$header" | cut -c37-40)
	[ "$found" = "$elf" ] || fail "the tadoru of $archive has the ELF machine bytes $found, and $arch has $elf"
fi

echo "VERSION=$version"
echo "ARCHIVE_DIR=$out"
echo "EXPECTED_VERSION=tadoru $version ($sha)"
