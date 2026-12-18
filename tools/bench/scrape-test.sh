#!/usr/bin/env bash
# A test of how `run.sh` reads the query log counter around a window: a failed scrape, an absent
# series and a counter that went down each say what is unknown, and never print a count that is
# not known. It runs the function `dropped_text` of `lib.sh`, which `run.sh` sources, as it stands.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=tools/bench/lib.sh
. "$here/lib.sh"

failures=0
expect() {
	local want="$1" got
	got=$(dropped_text "$2" "$3")
	if [[ "$got" != *"$want"* ]]; then
		echo "FAIL: dropped_text '$2' '$3' gave '$got', which lacks '$want'" >&2
		failures=$((failures + 1))
	fi
}
refuse() {
	local text="$1" got
	got=$(dropped_text "$2" "$3")
	if [[ "$got" == *"$text"* ]]; then
		echo "FAIL: dropped_text '$2' '$3' gave '$got', which holds '$text'" >&2
		failures=$((failures + 1))
	fi
}

[ "$(dropped_text 3 11)" = "8" ] || { echo "FAIL: 3 then 11 is not 8" >&2; failures=$((failures + 1)); }
[ "$(dropped_text 0 0)" = "0" ] || { echo "FAIL: 0 then 0 is not 0" >&2; failures=$((failures + 1)); }
expect "window delta is unknown" absent 8
expect "8 since the server started" absent 8
expect "counter was absent" absent 8
expect "counter was failed" failed 8
refuse "nothing was dropped" absent 8
refuse "nothing was dropped" failed 8
expect "window crossed a reset" 8 3
refuse "-5" 8 3
expect "scrape at the end of the window failed" 8 failed
refuse "dropped no row" 8 failed
expect "no series reported at the end" 8 absent
expect "no series reported at the end" absent absent
expect "not a whole number" 3 1.5e3

[ "$failures" -eq 0 ] && echo "scrape-test: ok"
exit "$failures"
