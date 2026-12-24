#!/bin/sh
#
# Runs the install script of a release payload in one fresh image, and checks what it refuses there.
# The job `installer` of `.github/workflows/release.yml` runs it for each row of its table.
#
#   packaging/release/check-installer.sh PAYLOAD SCRIPT VERSION ARCH IMAGE EXPECT LACKS
#
# PAYLOAD is a signed copy of the checked payload, and SCRIPT the install script that carries the
# public key of that signature, both as `signed-copy.sh` makes them. VERSION is the version of the
# payload, and ARCH `amd64` or `arm64`, the machine that runs this. IMAGE is an image by its digest.
# LACKS is the tools of the script that the image lacks, in the order of `tools` below, with commas,
# or `-` for none. EXPECT is one of these:
#
#   glibc-N   The image has glibc N, and every check of the fetch passes. A container has no systemd,
#             so the script still refuses the init system and a missing systemctl. Where the openssl
#             of the image can check an Ed25519 signature, the script must check it and say so. Where
#             the image has no openssl, or one before 3.0, the script must name that reason and say
#             that it checked nothing. An openssl that does not work fails the row.
#   musl      The script stops at the C library.
#   32-bit    A 32-bit arm image, under emulation: the script stops at the machine.
#
# Each container has no network, reads the payload read-only, and goes when its command ends. The script
# runs as root in it, once with --check-only and once without. No run installs or leaves anything.

set -eu

fail() {
	echo "check-installer.sh: $image: $*" >&2
	exit 1
}

image=${5:-}
[ $# -eq 7 ] || fail "usage: check-installer.sh PAYLOAD SCRIPT VERSION ARCH IMAGE EXPECT LACKS"
payload=$1
script=$2
version=$3
arch=$4
expect=$6
lacks=$7

case "$image" in
*@sha256:*) ;;
*) fail "the image is not named by its digest" ;;
esac
case "$arch" in
amd64) machine=x86_64 ;;
arm64) machine=aarch64 ;;
*) fail "no architecture '$arch'" ;;
esac
platform=linux/$arch
[ "$expect" != 32-bit ] || platform=linux/arm/v7

# The tools that the script names. curl and sudo are not among them: --from fetches nothing, and root
# needs no sudo.
tools="uname id df getconf getent stat env timeout tar gzip sha256sum mktemp rm head wc install useradd systemctl dpkg-query"
archive=tadoru-$version-linux-$arch.tar.gz

out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT

# in_image COMMAND ARG...: one command in a new container of the image.
in_image() {
	timeout 300 docker run --rm --network none --platform "$platform" \
		-v "$payload:/payload:ro" -v "$script:/tadoru-install.sh:ro" "$image" "$@" </dev/null
}

# A registry can fail for a moment, so the pull gets three tries.
try=1
until timeout 180 docker pull --quiet --platform "$platform" "$image" >/dev/null; do
	[ "$try" -lt 3 ] || fail "the pull failed"
	try=$((try + 1))
	sleep 15
done

# The shell of the image expands the text, and the tools are one word each.
# shellcheck disable=SC2016,SC2086
found=$(in_image sh -c 'for tool; do command -v "$tool" >/dev/null 2>&1 || printf "%s," "$tool"; done' sh $tools) ||
	fail "the shell of the image failed"
found=${found%,}
[ "${found:--}" = "$lacks" ] || fail "the image lacks '${found:--}', and the table says '$lacks'"

# run_script ARG...: the install script in a new container. `code` is its exit code. The files stdout and
# stderr hold what it wrote, without its warnings, such as the one about the owner of the payload.
# After the script, a line `left: PATH` names each file that it left.
run_script() {
	code=0
	# The shell of the image expands the text.
	# shellcheck disable=SC2016
	in_image sh -c 'sh /tadoru-install.sh "$@"
code=$?
for path in /tmp/* /usr/bin/tadoru /usr/bin/tadoru.new /etc/tadoru /var/lib/tadoru /etc/systemd/system/tadoru.service; do
	if [ -e "$path" ]; then echo "left: $path"; fi
done
exit "$code"' sh --from /payload --version "$version" "$@" >"$out/stdout" 2>"$out/all" || code=$?
	grep -v '^tadoru-install: warning: ' "$out/all" >"$out/stderr" || :
	echo "== $image: tadoru-install.sh $* exited $code"
	cat "$out/stdout" "$out/all"
	[ "$code" = 1 ] || fail "the script exited $code, and each row expects 1"
	! grep -q '^left: ' "$out/stdout" || fail "the script left a file"
}

# said TEXT: a line of standard output starts with TEXT.
said() {
	while IFS= read -r line; do
		case "$line" in
		"tadoru-install: $1"*) return 0 ;;
		esac
	done <"$out/stdout"
	return 1
}
passed() {
	said "$1" || fail "no line '$1'"
}

# refused TEXT...: standard error is two lines for each TEXT, in order. The first line starts with it.
refused() {
	[ "$(wc -l <"$out/stderr")" -eq $(($# * 2)) ] || fail "standard error is not $# refusals of two lines"
	at=1
	for text; do
		line=$(sed -n "${at}p" "$out/stderr")
		case "$line" in
		"tadoru-install: $text"*) ;;
		*) fail "the refusal is '$line', not '$text'" ;;
		esac
		at=$((at + 2))
	done
}

no_systemd="systemd does not run as the init system here: "
no_systemctl="a tool of the install is missing: systemctl (systemd)."

case "$expect" in
glibc-*)
	# -rawin came with OpenSSL 3.0. Without it, openssl signs and checks no file with Ed25519. Each
	# version names -sigfile, so a help without it is an error, such as the one of a missing library.
	# The shell of the image expands the text.
	# shellcheck disable=SC2016
	state=$(in_image sh -c 'if ! command -v openssl >/dev/null 2>&1; then echo missing; exit 0; fi
help=$(openssl pkeyutl -help 2>&1) || :
case "$help" in
*-sigfile*-rawin* | *-rawin*-sigfile*) echo new ;;
*-sigfile*) echo old ;;
*) echo broken ;;
esac') || fail "the shell of the image failed"
	case "$state" in
	new) signature="signature: the release key signed SHA256SUMS" ;;
	old) signature="signature: not checked, because the openssl of this machine has no -rawin, as OpenSSL before 3.0 and LibreSSL" ;;
	missing) signature="signature: not checked, because openssl is not installed" ;;
	broken) fail "the openssl of the image does not work: its help for pkeyutl does not name -sigfile" ;;
	*) fail "the image says '$state' for its openssl" ;;
	esac
	run_script --check-only
	refused "$no_systemd" "$no_systemctl"
	for text in \
		"architecture: $machine (linux-$arch)" \
		"C library: glibc ${expect#glibc-}" \
		"user: root, so no sudo" \
		"disk: enough room" \
		"paths: owned by root" \
		"existing install: none" \
		"version: $version" \
		"$signature" \
		"SHA256SUMS: one line names $archive" \
		"checksum: $archive matches SHA256SUMS" \
		"archive: the four files of a release" \
		"binary: tadoru $version (" \
		"check only: tadoru $version, from $archive"; do
		passed "$text"
	done
	run_script
	refused "$no_systemd"
	passed "C library: "
	;;
musl | 32-bit)
	if [ "$expect" = musl ]; then
		stop="getconf has no GNU_LIBC_VERSION, so this system does not run glibc."
		last="architecture: $machine (linux-$arch)"
	else
		stop="this machine is armv7l, and the release is for x86_64 and aarch64 only."
		last="system: Linux"
	fi
	stops() {
		run_script "$@"
		refused "$stop"
		passed "$last"
		! said "C library: " || fail "the script went past the C library"
	}
	stops --check-only
	stops
	;;
*) fail "no expectation '$expect'" ;;
esac
# The last run had no --check-only, or stopped before the fetch, so it read no file of the payload.
! said "version: " || fail "the script went on to the fetch"
echo "check-installer.sh: $image: as expected ($expect)"
