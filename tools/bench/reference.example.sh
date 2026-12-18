# shellcheck shell=bash
# The adapter of the reference server. Copy this file to the server machine, outside the checkout, make it
# yours alone (`chmod 700`), and fill in each function. `side.sh` sources it and calls six functions. Run
# `side.sh check-adapter --reference FILE` to see that it loads and names a version.
#
# The file says what each setting does and names no product. Read the documentation of the server that you
# set up for the name of each setting. The settings are those of the table of the comparison, and both
# servers get the same behavior:
#
#   - It answers UDP on the listen address, and on no other port of DNS.
#   - The zone of the fixture goes to the upstream, as plain UDP, with no validation of the answers.
#   - It asks no other server. Nothing of a run reaches the real DNS.
#   - It keeps the default cache size, and it writes no cache file to disk. Its cache is empty at the start.
#   - It keeps no answer past its time to live, and raises no time to live: the lowest is 0.
#   - It limits no rate for the generator, and it limits the resolutions in flight at the default.
#   - It reads the same lists, the same bytes, from the address of the lists. A blocked name answers 0.0.0.0
#     with a time to live of 2 seconds. One name is blocked for the generator alone, and one is allowed.
#   - It sends no client subnet in its queries.
#   - Its own log goes to a file, at the default level, not to a terminal.
#   - Its console and its management interface are on at their defaults.
#   - It uses every core, with no pinning.
#
# `side.sh` calls these functions from a shell with `set -euo pipefail`. A function that fails stops the step, and
# that includes `reference_pids`: it prints nothing and exits 0 where no process runs, and a failure of it is a
# failure of the adapter, never "no process".

# Says which kinds of query log the adapter can set, as "on off" or as "off". An adapter that cannot turn the
# log on says "off", and the comparison runs without the row that has the log on.
# side.sh reads this variable after it sources the file.
# shellcheck disable=SC2034
reference_query_log="on off"

# Prints the version number of the server, on one line and nothing else.
reference_version() {
	:
}

# Takes four arguments: the listen address as ADDR:PORT, the upstream as ADDR:PORT, the address of the lists
# as a URL, and the state of the query log of the server, `on` or `off`.
#
# Starts the server with the settings above and an empty cache, so that a start is a fresh start. Any state
# that it keeps goes under the scratch directory, never in a place that a past run used. When the function
# returns, the server runs: its process exists, and `reference_pids` names it. It need not answer yet,
# because `side.sh` waits for the first answer itself.
# `side.sh` runs it detached from the terminal, in a session of its own, so a process that it leaves behind
# does not end with the shell that called it.
reference_start() {
	local listen="$1" upstream="$2" lists="$3" query_log="$4"
	: "$listen" "$upstream" "$lists" "$query_log"
}

# Stops the server. When the function returns, its processes are gone and its port is free. Where the server
# runs in a container, this stops the container.
reference_stop() {
	:
}

# Prints the pid of each process of the server on this host, one in a line. Where it runs in a container,
# these are the pids of the host, not of the container. The CPU and the memory of the run are the sums over
# these processes.
reference_pids() {
	:
}

# Prints each setting that the adapter applied, one `name: value` in a line, with the state of the query log
# as the last line. They go into the record, so a reader can check the setup and run it again. Print the
# settings by what they do, as the comments above say.
reference_settings() {
	:
}

# Prints the count of rules that the server loaded from the lists, or nothing where the server does not say.
# Where it prints nothing, the check of the blocked names alone decides that the lists are loaded.
reference_rules() {
	:
}
