#!/usr/bin/env bash
# No trace, before anything else: `bash -x`, SHELLOPTS or BASH_ENV would print the token.
set +x
#
# Fetch, check and unpack the one release of tadoru-console that this server embeds (ADR-090). See
# docs/10-web-console/01-console-listener.md, "The script".
#
#   scripts/fetch-console.sh                  # the release that console.toml pins
#   scripts/fetch-console.sh --pin 0.2.0      # a new release, and a new console.toml for it
#   scripts/fetch-console.sh --local 0.2.0 console.zip [--force]   # a zip that you built (below)
#
# With no argument it reads crates/console-files/console.toml, downloads the zip, checks it against
# the digest of the pin, and unpacks it into crates/console-files/unpacked/. With --pin it downloads
# the zip of that version and the .sha256 file beside it, checks one against the other, unpacks the
# zip, and writes console.toml with the digest of each file. Read the change of the pin, and commit
# it. The build checks every unpacked file against the pin, whatever the zip held. The checks here
# are a first filter, and the reader of the build is the full one.
#
# With --local it takes the zip of a console that you built, as scripts/pin-local-console.sh does,
# and downloads nothing. It checks, unpacks and pins the zip with the same code as --pin, and the
# url of the pin is where that version would be released. The first line of that pin is
# `# A LOCAL PIN`, and a pin with it must never be committed. --local replaces a pin with that
# line. It refuses to replace a pin without it, which may be a real one, unless it gets --force.
#
# The zip is unpacked into a fresh directory beside the target, and that directory is renamed onto
# it. So a second run replaces the directory whole, and an unpack cut short never leaves half a
# console where the build reads.
#
# It needs a UTF-8 locale, such as LANG=C.UTF-8, because unzip turns a UTF-8 name into the
# characters of the locale, and the names of the console are UTF-8. It downloads at most 100 MiB.
#
# A private repository answers 404 to a plain download. Where GH_TOKEN, GITHUB_TOKEN or
# `gh auth token` gives a token, and the release is on github.com, the script reads the files of the
# release through the GitHub API, https://api.github.com, with that token. It makes the same checks.
# The token goes to curl on its standard input alone: never in an argument, a URL, a message, a
# file, the pin or the environment of a child process. It goes to no other host.
#
# Four variables serve the tests. None lets anything but HTTPS through.
#   TADORU_CONSOLE_RELEASES    the releases of --pin. Default https://github.com/TadoruDNS/tadoru-console
#   TADORU_CONSOLE_API         a stand-in for the GitHub API. Where it is set, the script reads no
#                              real token: no GH_TOKEN, no GITHUB_TOKEN and no gh
#   TADORU_CONSOLE_TEST_TOKEN  the token that goes to TADORU_CONSOLE_API, and only there
#   TADORU_CONSOLE_CA          a file of certificates that curl trusts in place of its own

set -euo pipefail
# Nothing that the script starts traces either: a child shell takes no xtrace from SHELLOPTS and
# reads no file of BASH_ENV or ENV.
export -n SHELLOPTS
unset BASH_ENV ENV

# The tokens, read once and taken out of the environment before the first child process, so that
# no child, curl or unzip or gh, inherits one.
given_gh_token=${GH_TOKEN:-}
given_github_token=${GITHUB_TOKEN:-}
given_test_token=${TADORU_CONSOLE_TEST_TOKEN:-}
export -n GH_TOKEN GITHUB_TOKEN TADORU_CONSOLE_TEST_TOKEN
unset GH_TOKEN GITHUB_TOKEN TADORU_CONSOLE_TEST_TOKEN

# unzip takes options from these, and `-:` would let a name with `../` write outside the crate.
unset UNZIP UNZIPOPT ZIPINFO ZIPINFOOPT

here=$(cd "$(dirname "$0")" && pwd)
files="$(cd "$here/.." && pwd)/crates/console-files"
pin="$files/console.toml"
target="$files/unpacked"
releases="${TADORU_CONSOLE_RELEASES:-https://github.com/TadoruDNS/tadoru-console}"
work=""
# The state of the run. `armed` is set before the first rename, and from then until `finished`,
# any stop puts the old console and the old pin back. `had_console` and `had_pin` say whether
# there was an old one of each; the old pin is copied to $work/old.toml.
armed=""
finished=""
had_console=""
had_pin=""
# Set by --local: the pin written is a local one.
is_local=""
# The token that reads a private release, and the API that takes it, where the run uses one.
token=""
api=""

die() {
	echo "fetch-console.sh: $*" >&2
	exit 1
}

usage() {
	cat <<'EOF'
Usage: fetch-console.sh [--pin VERSION | --local VERSION ZIP [--force]]

  (no argument)    Fetch, check and unpack the release that console.toml pins
  --pin VERSION    Fetch, check and unpack that release, and write console.toml for it
  --local VERSION ZIP [--force]
                   Check and unpack a zip that you built, and write a local console.toml for it.
                   Never commit that pin. --force replaces a pin that is not a local one
EOF
}

# Put the state from before the first rename back: the old console onto the target and the old
# pin onto the pin, or neither of them where there was none. It says what it did, and fails where
# it could not do it, so the work directory stays with what it holds.
rollback() {
	local said=""
	if [ -e "$target" ] && { [ -e "$work/old" ] || [ -z "$had_console" ]; }; then
		mv "$target" "$work/new" || return 1
	fi
	if [ -e "$work/old" ]; then
		mv "$work/old" "$target" || return 1
	fi
	if [ -n "$had_pin" ]; then
		cp "$work/old.toml" "$pin" || return 1
	else
		rm -f "$pin" || return 1
	fi
	[ -n "$had_console" ] && said="put the old console back" || said="left no console"
	[ -n "$had_pin" ] && said="$said and put the old pin back" || said="$said and no pin"
	echo "fetch-console.sh: the run stopped, so it $said" >&2
}

cleanup() {
	trap '' INT TERM HUP
	set +e
	[ -n "$work" ] || return
	if [ -n "$armed" ] && [ -z "$finished" ] && ! rollback; then
		echo "fetch-console.sh: could not put the old state back. In $work:" \
			"old/ is the old console, old.toml the old pin, new/ the new console" \
			"(each where it is there). $target and $pin are as they are now" >&2
		return
	fi
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

for tool in curl unzip; do
	command -v "$tool" >/dev/null || die "needs $tool"
done
# The character set of the locale, from `locale` where it is there, or from the variables.
charmap=$(locale charmap 2>/dev/null) || charmap=${LC_ALL:-${LC_CTYPE:-${LANG:-}}}
case $charmap in
*UTF-8* | *utf-8* | *UTF8* | *utf8*) ;;
*) die "needs a UTF-8 locale, such as LANG=C.UTF-8, not ${charmap:-none}. unzip writes a name in the characters of the locale" ;;
esac
if command -v sha256sum >/dev/null; then
	sha256() { sha256sum <"$1"; }
elif command -v shasum >/dev/null; then
	sha256() { shasum -a 256 <"$1"; }
else
	die "needs sha256sum, or shasum on macOS"
fi

# The SHA-256 of a file, as 64 lower case hex digits, or the script stops.
digest() {
	local out
	out=$(sha256 "$1") || die "could not read $1"
	out=${out%% *}
	[[ $out =~ ^[0-9a-f]{64}$ ]] || die "could not read the SHA-256 of $1"
	printf '%s\n' "$out"
}

# The shape that the reader of the pin takes, in crates/console-files/src/check.rs. Pin::read holds
# the exact rules; this keeps the script from fetching what the build would refuse.
version_ok() {
	local LC_ALL=C
	[[ $1 =~ ^[0-9][A-Za-z0-9.-]{0,63}$ && $1 != *..* ]]
}
url_ok() {
	local LC_ALL=C segment='[A-Za-z0-9._-]+' owner repo port version
	local shape="^https://([A-Za-z0-9-]+[.])*[A-Za-z0-9-]+[.]?(:([0-9]{1,5}))?/($segment)/($segment)/releases/download/v([^/]+)/tadoru-console-([^/]+)[.]zip\$"
	[[ $1 =~ $shape ]] || return 1
	port=${BASH_REMATCH[3]} owner=${BASH_REMATCH[4]} repo=${BASH_REMATCH[5]}
	version=${BASH_REMATCH[6]}
	[ -z "$port" ] || ((10#$port >= 1 && 10#$port <= 65535)) || return 1
	case $owner/$repo in . | .. | ./* | ../* | */. | */..) return 1 ;; esac
	[ "$version" = "${BASH_REMATCH[7]}" ] && version_ok "$version"
}

# At most 100 MiB. --max-filesize stops a download whose length is known up front, and curl before
# 8.4.0 ignores it for one without, so head bounds the bytes whatever the version.
# A third argument sets a lower bound in bytes. A fourth is the Accept header of a call to the
# API, which sends the token: curl reads it as a line of configuration on its standard input.
fetch() {
	local size="" limit=${3:-$((100 * 1024 * 1024))} accept=${4:-} hint=""
	local args=(--fail --location --proto =https --proto-redir =https --silent --show-error
		--connect-timeout 30 --max-time 600 --max-filesize "$limit")
	[ -z "${TADORU_CONSOLE_CA:-}" ] || args+=(--cacert "$TADORU_CONSOLE_CA")
	# `-q` comes first, so that no .curlrc can turn the checks off. curl sends the token to no
	# other host that a redirect names.
	if [ -n "$accept" ]; then
		printf 'header = "Authorization: Bearer %s"\n' "$token" |
			curl -q --config - "${args[@]}" -H "Accept: $accept" -H "X-GitHub-Api-Version: 2022-11-28" \
				--output - "$1" 2>"$work/curl.err" |
			head -c "$((limit + 1))" >"$2" && size=ok
	else
		curl -q "${args[@]}" --output - "$1" </dev/null 2>"$work/curl.err" |
			head -c "$((limit + 1))" >"$2" && size=ok
	fi
	if [ "$size" != ok ]; then
		cat "$work/curl.err" >&2
		if grep -q 'error: 404' "$work/curl.err"; then
			if [ -n "$accept" ]; then
				hint=". The token has no read access to the repository, or the release is not there"
			else
				hint=". A private repository answers 404: set GH_TOKEN to a token with read access to it, or log in with gh"
			fi
		fi
		die "could not download $1$hint"
	fi
	size=$(wc -c <"$2") || die "could not read $2"
	((size <= limit)) || die "$1 is larger than $limit bytes"
}

# The token from GH_TOKEN, GITHUB_TOKEN or `gh auth token`, or none. With TADORU_CONSOLE_API, the
# token of the tests alone. A message never shows it.
find_token() {
	local LC_ALL=C
	if [ -n "${TADORU_CONSOLE_API:-}" ]; then
		# A stand-in API gets the token of the tests, and never a real one.
		token=$given_test_token
	else
		token=${given_gh_token:-$given_github_token}
		if [ -z "$token" ] && command -v gh >/dev/null; then
			token=$(gh auth token 2>/dev/null </dev/null) || token=""
		fi
	fi
	[ -z "$token" ] || [[ $token =~ ^[A-Za-z0-9_]{1,255}$ ]] ||
		die "the GitHub token holds a character other than a letter, a digit or _"
}

# The id of the asset named $1 in the release that $work/release.json describes. The JSON of the
# API is read with shell tools alone: each value of a key "url" that is the URL of an asset starts
# the object of that asset, and the key "name" before the next "url" names it.
asset_id() {
	local LC_ALL=C json rest chunk id="" shape='^[[:space:]]*:[[:space:]]*"[^"]*/releases/assets/([0-9]{1,20})"'
	local name_shape='"name"[[:space:]]*:[[:space:]]*"([^"\\]*)"'
	json=$(tr -d '\r\n' <"$work/release.json") || die "could not read the release from the API"
	rest=$json
	while [[ $rest == *'"url"'* ]]; do
		rest=${rest#*\"url\"}
		chunk=${rest%%\"url\"*}
		[[ $chunk =~ $shape ]] || continue
		local found=${BASH_REMATCH[1]}
		[[ $chunk =~ $name_shape ]] && [ "${BASH_REMATCH[1]}" = "$1" ] || continue
		[ -z "$id" ] || die "the release names the file $1 twice"
		id=$found
	done
	[ -n "$id" ] || die "the release has no file $1"
	printf '%s\n' "$id"
}

# Chooses how the files of the release of the zip URL $1 come: through https://api.github.com where
# there is a real token and the release is on github.com, through TADORU_CONSOLE_API where there is
# a token of the tests, or else by the URL.
choose_way() {
	local LC_ALL=C rest host
	find_token
	[ -n "$token" ] || return 0
	rest=${1#https://}
	host=${rest%%/*}
	if [ -n "${TADORU_CONSOLE_API:-}" ]; then
		api=$TADORU_CONSOLE_API
		[[ $api =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._-]+)*$ ]] ||
			die "TADORU_CONSOLE_API is not https://<host>[/<path>]: $api"
	else
		[ "$host" = github.com ] || return 0
		api=https://api.github.com
	fi
	rest=${rest#*/}
	local owner=${rest%%/*}
	rest=${rest#*/}
	local repo=${rest%%/*}
	rest=${rest#*/releases/download/}
	local tag=${rest%%/*}
	api="$api/repos/$owner/$repo/releases"
	fetch "$api/tags/$tag" "$work/release.json" $((1024 * 1024)) application/vnd.github+json
}

# The file of the release at the URL $1, through the API where choose_way chose it.
download() {
	local id
	if [ -z "$api" ]; then
		fetch "$@"
		return
	fi
	id=$(asset_id "${1##*/}")
	fetch "$api/assets/$id" "$2" "${3:-$((100 * 1024 * 1024))}" application/octet-stream
}

# The one value of a key at the top of the pin, before the first [[file]]. The pin is TOML, and
# this reads only the lines that the script writes, so a pin written by hand in another shape is
# refused rather than guessed.
pin_value() {
	local LC_ALL=C line found="" seen="" shape="^$1 = \"([^\"\\]*)\"\$"
	while IFS= read -r line || [ -n "$line" ]; do
		case $line in '['*) break ;; esac
		if [[ $line =~ $shape ]]; then
			[ -z "$seen" ] || die "$pin names $1 twice"
			seen=1
			found=${BASH_REMATCH[1]}
		fi
	done <"$pin"
	[ -n "$found" ] || die "$pin has no line \`$1 = \"...\"\` before the first [[file]]"
	printf '%s\n' "$found"
}

# Check the zip against the digest, then unpack it into a fresh directory beside the target.
unpack() {
	local actual names name
	actual=$(digest "$work/console.zip")
	[ "$actual" = "$1" ] || die "the zip has the SHA-256 $actual, not $1. Nothing was unpacked"
	# unzip strips a leading `/` and a `..` segment and goes on, so such a name stops the script.
	names=$(unzip -Z1 "$work/console.zip" </dev/null) || die "could not list the zip"
	while IFS= read -r name; do
		[ -n "$name" ] || continue
		case /$name/ in
		//* | */../* | *\\*) die "the zip holds the name $(printf %q "$name"), which climbs out of its directory" ;;
		esac
	done <<<"$names"
	unzip -q -n "$work/console.zip" -d "$work/unpacked" </dev/null || die "could not unpack the zip"
}

# Rename the fresh directory onto the target. Between the two renames there is no target, which
# the build reports as missing, and never half a console. From `armed` on, a stop runs `rollback`.
replace() {
	[ ! -e "$target" ] || had_console=1
	if [ -e "$pin" ]; then
		cp "$pin" "$work/old.toml" || die "could not copy $pin aside"
		had_pin=1
	fi
	armed=1
	if [ -n "$had_console" ]; then
		mv "$target" "$work/old" || die "could not move $target aside"
	fi
	mv "$work/unpacked" "$target" || die "could not move the new console onto $target"
}

write_pin() {
	local LC_ALL=C path found sum name count index="" missing="" hashes=""
	found=$(find "$work/unpacked" ! -type f ! -type d -print -quit) || die "could not list the zip"
	[ -z "$found" ] || die "the zip holds a link or a special file, which the build refuses"
	(cd "$work/unpacked" && find . -type f -print0) >"$work/list" || die "could not list the zip"
	LC_ALL=C sort -z "$work/list" >"$work/sorted" || die "could not sort the list of the zip"
	{
		if [ -n "$is_local" ]; then
			echo "# A LOCAL PIN, written by scripts/fetch-console.sh --local for a console built on one machine."
			echo "# It is not a release. Never commit this file."
		else
			echo "# The one release of tadoru-console that this server embeds. scripts/fetch-console.sh --pin"
			echo "# writes this file. A new console is a commit that changes it."
		fi
		printf 'version = "%s"\nurl = "%s"\nsha256 = "%s"\n' "$1" "$2" "$3"
	} >"$work/console.toml"
	count=$(tr -cd '\0' <"$work/sorted" | wc -c) || die "could not count the files of the zip"
	((count <= 4096)) || die "the zip holds more than 4096 files"
	while IFS= read -r -d '' path; do
		path=${path#./}
		((${#path} <= 512)) || die "the zip holds a name of more than 512 bytes: $(printf %q "$path")"
		[[ $path != *[[:cntrl:]%?#\\]* ]] ||
			die "the zip holds a name with a control character, %, ?, # or \\: $(printf %q "$path")"
		name=${path##*/}
		[[ $name == *.* ]] || die "the zip holds a name with no extension: $(printf %q "$path")"
		case ${name##*.} in
		html | js | mjs | css | txt | json | webmanifest | svg | ico | png | webp | woff2 | woff) ;;
		*) die "the zip holds a file of a type outside the table of the build: $(printf %q "$path")" ;;
		esac
		case $path in
		index.html) index=1 ;;
		404.html) missing=1 ;;
		csp-hashes.json) hashes=1 ;;
		esac
		sum=$(digest "$work/unpacked/$path")
		printf '\n[[file]]\npath = "%s"\nsha256 = "%s"\n' "${path//\"/\\\"}" "$sum" >>"$work/console.toml"
	done <"$work/sorted"
	[ -n "$index" ] || die "the zip holds no index.html"
	[ -n "$missing" ] || die "the zip holds no 404.html"
	[ -n "$hashes" ] || die "the zip holds no csp-hashes.json"
}

# The digest of the zip from its .sha256 file, one line in the format of sha256sum.
published() {
	local LC_ALL=C line="" extra="" lines=1 shape='^([0-9a-f]{64}) [ *](.*)$'
	{
		IFS= read -r line || true
		if IFS= read -r extra || [ -n "$extra" ]; then lines=2; fi
	} <"$work/console.zip.sha256" || die "could not read $url.sha256"
	if ((lines == 1)) && [[ $line =~ $shape ]] && [ "${BASH_REMATCH[2]}" = "tadoru-console-$1.zip" ]; then
		printf '%s\n' "${BASH_REMATCH[1]}"
	else
		die "$url.sha256 is not one line of 64 lower case hex digits, two spaces and tadoru-console-$1.zip"
	fi
}

force=""
case $# in
0) mode=fetch ;;
2)
	[ "$1" = "--pin" ] || {
		usage >&2
		exit 2
	}
	mode=pin
	version=$2
	;;
3 | 4)
	[ "$1" = "--local" ] && { [ $# = 3 ] || [ "$4" = "--force" ]; } || {
		usage >&2
		exit 2
	}
	mode=pin
	is_local=1
	version=$2
	zip=$3
	[ $# = 3 ] || force=1
	;;
*)
	usage >&2
	exit 2
	;;
esac

for stale in "$files"/unpacked.work.*; do
	[ ! -e "$stale" ] || echo "fetch-console.sh: $stale is left from a run that stopped. It may hold the old console in old/ and the old pin in old.toml" >&2
done
if [ -n "$is_local" ] && [ -e "$pin" ] && [ -z "$force" ]; then
	first=""
	IFS= read -r first <"$pin" || true
	case $first in
	"# A LOCAL PIN"*) ;;
	*) die "$pin is not a local pin, so it may be a real one. Look at it with git diff, then run again with --force to replace it" ;;
	esac
fi
work=$(mktemp -d "$files/unpacked.work.XXXXXX")

if [ "$mode" = fetch ]; then
	[ -f "$pin" ] || die "$pin is missing. Write one with --pin VERSION"
	url=$(pin_value url)
	sha256=$(pin_value sha256)
	url_ok "$url" || die "the url of $pin is not https://<host>/<owner>/<repo>/releases/download/v<version>/tadoru-console-<version>.zip"
	[[ $sha256 =~ ^[0-9a-f]{64}$ ]] || die "the sha256 of $pin is not 64 lower case hex digits"
	choose_way "$url"
	download "$url" "$work/console.zip"
	unpack "$sha256"
	replace
	finished=1
	echo "fetch-console.sh: unpacked $url into $target" >&2
else
	version_ok "$version" || die "the version $version is not up to 64 letters, digits, . and - from a digit, with no .."
	url="$releases/releases/download/v$version/tadoru-console-$version.zip"
	url_ok "$url" || die "TADORU_CONSOLE_RELEASES is not https://<host>/<owner>/<repo>: $releases"
	if [ -n "$is_local" ]; then
		[ -f "$zip" ] || die "$zip is not a file"
		cp "$zip" "$work/console.zip" || die "could not copy $zip"
		sha256=$(digest "$work/console.zip")
	else
		choose_way "$url"
		download "$url" "$work/console.zip"
		download "$url.sha256" "$work/console.zip.sha256" 4096
		sha256=$(published "$version")
	fi
	unpack "$sha256"
	write_pin "$version" "$url" "$sha256"
	replace
	mv "$work/console.toml" "$pin" || die "could not write $pin"
	finished=1
	if [ -n "$is_local" ]; then
		echo "fetch-console.sh: unpacked $zip into $target and wrote the LOCAL pin $pin. It is not a release. Never commit it" >&2
	else
		echo "fetch-console.sh: unpacked $url into $target and wrote $pin. Read the change, and commit it" >&2
	fi
fi
