#!/bin/sh
#
# Checks the macOS binary of a release, on the Mac that built it.
#
#   packaging/release/check-macos-binary.sh BINARY MINIMUM LINE
#
# BINARY is the program, MINIMUM the oldest macOS that it must run on, such as `13.0`, and LINE what
# it must print for `--version`. It refuses a program of another machine, one that needs a newer
# macOS, one that needs a library that a new Mac lacks, such as one of Homebrew, and one without a
# valid signature, which macOS does not start on Apple silicon.

set -eu

fail() {
	echo "check-macos-binary.sh: $*" >&2
	exit 1
}

[ $# -eq 3 ] || fail "usage: check-macos-binary.sh BINARY MINIMUM LINE"
binary=$1
minimum=$2
line=$3

archs=$(lipo -archs "$binary")
[ "$archs" = arm64 ] || fail "the binary is for '$archs', not for arm64 alone"

build=$(vtool -show-build "$binary")
platform=$(printf '%s\n' "$build" | awk '$1 == "platform" { print $2 }')
[ "$platform" = MACOS ] || fail "the platform of the binary is '$platform', not MACOS"
found=$(printf '%s\n' "$build" | awk '$1 == "minos" { print $2 }')
[ "$found" = "$minimum" ] || fail "the binary needs macOS '$found', not $minimum"

# The first line of otool names the binary. Each other line is a library and its versions.
libraries=$(otool -L "$binary" | sed '1d' | awk '{ print $1 }')
[ -n "$libraries" ] || fail "otool names no library"
for library in $libraries; do
	case $library in
	/usr/lib/libSystem.B.dylib | /usr/lib/libiconv.2.dylib) ;;
	/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation) ;;
	/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices) ;;
	/System/Library/Frameworks/Security.framework/Versions/A/Security) ;;
	*) fail "the binary needs $library, which is not in the list of this script" ;;
	esac
done

codesign --verify --strict "$binary" || fail "the signature of the binary is not valid"

said=$("$binary" --version)
[ "$said" = "$line" ] || fail "the binary says '$said', not '$line'"
echo "$said: arm64, macOS $minimum or later"
