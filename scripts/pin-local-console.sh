#!/usr/bin/env bash
#
# Build the server with a console that you built from source. See
# docs/10-web-console/01-console-listener.md, "A console built from source", and
# manual/building.md.
#
#   scripts/pin-local-console.sh ../tadoru-console           # build the console, pin it, unpack it
#   scripts/pin-local-console.sh --force ../tadoru-console   # also replace a pin that is not local
#
# It runs `pnpm install --frozen-lockfile`, `pnpm build` and `pnpm release` in the console
# checkout, through `mise exec` where mise is there. Then it gives the zip of `pnpm release` to
# `scripts/fetch-console.sh --local`, which checks it, unpacks it into
# crates/console-files/unpacked/ and writes crates/console-files/console.toml, with the code that
# it uses for a release. After it, `cargo build -p tadoru --features console` works.
#
# THIS CREATES OR REWRITES console.toml. That file names the release that the server embeds, and
# this script fills it with a build of your machine. Its url names the release that the version of
# the checkout would have, but your build is not that release, even where a release of that version
# exists. Never commit that file. Its first line is `# A LOCAL PIN`. The script replaces a pin with
# that line, and refuses to replace any other pin unless it gets --force. Put the old file back
# with `git checkout crates/console-files/console.toml`, or remove it where the repository has none.
#
# It needs node and pnpm, at the versions of mise.toml in the console checkout, and what
# fetch-console.sh needs: unzip, a UTF-8 locale such as LANG=C.UTF-8, and sha256sum or shasum.
# curl is not used. TADORU_CONSOLE_RELEASES sets the base of the url, as for fetch-console.sh.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
pin="$(cd "$here/.." && pwd)/crates/console-files/console.toml"

die() {
	echo "pin-local-console.sh: $*" >&2
	exit 1
}

usage() {
	cat <<'EOT'
Usage: pin-local-console.sh [--force] CONSOLE_CHECKOUT

  CONSOLE_CHECKOUT  A checkout of tadoru-console. The script builds it, pins the build in
                    console.toml and unpacks it. This rewrites console.toml: never commit it.
  --force           Also replace a console.toml that is not a local pin
EOT
}

force=()
checkout=""
for arg in "$@"; do
	case $arg in
	--force) force=(--force) ;;
	-h | --help)
		usage
		exit 0
		;;
	-*)
		usage >&2
		exit 2
		;;
	*)
		[ -z "$checkout" ] || {
			usage >&2
			exit 2
		}
		checkout=$arg
		;;
	esac
done
[ -n "$checkout" ] || {
	usage >&2
	exit 2
}

command -v node >/dev/null || die "needs node"
command -v pnpm >/dev/null || command -v mise >/dev/null || die "needs pnpm"
[ -f "$checkout/package.json" ] || die "$checkout is not a checkout of tadoru-console: it has no package.json"
checkout=$(cd "$checkout" && pwd)
version=$(cd "$checkout" && node -p 'require("./package.json").version') ||
	die "could not read the version from $checkout/package.json"

# Refuse a pin that is not local before the long build. fetch-console.sh refuses it again.
if [ -e "$pin" ] && [ ${#force[@]} = 0 ]; then
	first=""
	IFS= read -r first <"$pin" || true
	case $first in
	"# A LOCAL PIN"*) ;;
	*) die "$pin is not a local pin, so it may be a real one. Look at it with git diff, then run again with --force to replace it" ;;
	esac
fi

if command -v mise >/dev/null; then
	pnpm() { mise exec -C "$checkout" -- pnpm "$@"; }
fi
echo "pin-local-console.sh: building the console in $checkout" >&2
(
	cd "$checkout"
	pnpm install --frozen-lockfile
	pnpm build
	pnpm release
) || die "the build of the console failed"

zip="$checkout/dist/tadoru-console-$version.zip"
[ -f "$zip" ] || die "$zip is missing after the release"

"$here/fetch-console.sh" --local "$version" "$zip" ${force[@]+"${force[@]}"}

cat >&2 <<EOT
pin-local-console.sh: ************************************************************************
pin-local-console.sh: I CREATED OR REWROTE $pin
pin-local-console.sh: It pins a local build of version $version and is NOT A RELEASE.
pin-local-console.sh: Do not commit it. To put it back:
pin-local-console.sh:   git checkout crates/console-files/console.toml   (or delete it where untracked)
pin-local-console.sh: ************************************************************************
pin-local-console.sh: now run: cargo build -p tadoru --features console
EOT
