#!/bin/sh
#
# Commits a formula to a Homebrew tap and pushes it.
#
#   packaging/release/push-formula.sh TAP FORMULA VERSION
#
# TAP is the address of the repository of the tap, FORMULA the file that homebrew-formula.sh wrote,
# and VERSION its version. The caller gives git the login. The script pushes nothing in three cases,
# and says which one it is: the tap has the same formula, the tap has a newer version, as a re-run
# of an older release finds it, or the tap has a release and VERSION is a pre-release, so a person
# with a release never moves to a test version.

set -eu

fail() {
	echo "push-formula.sh: $*" >&2
	exit 1
}

[ $# -eq 3 ] || fail "usage: push-formula.sh TAP FORMULA VERSION"
tap=$1
formula=$2
version=$3
[ -f "$formula" ] || fail "there is no file $formula"
grep -qxF "  version \"$version\"" "$formula" || fail "$formula is not the formula of $version"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --quiet "$tap" "$work/tap"
at="$work/tap/Formula/tadoru.rb"

# A pre-release ranks below its release: `sort -V` puts a `~` before the end of the text.
rank() {
	printf '%s\n' "$1" | sed 's/-/~/'
}
if [ -f "$at" ]; then
	there=$(sed -n 's/^  version "\(.*\)"$/\1/p' "$at")
	[ -n "$there" ] || fail "the formula of the tap names no version"
	if cmp -s "$formula" "$at"; then
		echo "the tap has this formula of $version already"
		exit 0
	fi
	newest=$( (rank "$there" && rank "$version") | sort -V | tail -n 1)
	if [ "$there" != "$version" ] && [ "$newest" = "$(rank "$there")" ]; then
		echo "the tap has $there, which is newer than $version, so it stays"
		exit 0
	fi
	case $there in
	*-*) ;;
	*)
		case $version in
		*-*)
			echo "the tap has the release $there, and $version is a pre-release, so it stays"
			exit 0
			;;
		esac
		;;
	esac
fi

mkdir -p "$work/tap/Formula"
cp "$formula" "$at"
git -C "$work/tap" add Formula/tadoru.rb
git -C "$work/tap" -c user.name='github-actions[bot]' \
	-c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
	commit --quiet -m "tadoru v$version"
git -C "$work/tap" push --quiet origin HEAD
echo "the tap has the formula of $version"
