#!/bin/sh
#
# The guards, the recovery and the cleanup of the jobs that test a release on the self-hosted runner.
# See "The self-hosted runner" in docs/18-ops-polish/01-packaging-final.md.
#
#   packaging/runner.sh tools NAME...            each NAME is on the PATH
#   packaging/runner.sh disk MIN_GB DIR...       the file system of each DIR has MIN_GB free
#   packaging/runner.sh ports PORT...            no listener holds a PORT on the loopback or a wildcard
#   packaging/runner.sh builders PREFIX CURRENT  remove the old BuildKit builders of the release
#
# A refusal prints `::error::` lines and exits 1.

set -u

error() {
    printf '::error::%s\n' "$*"
}

fail() {
    error "$@"
    exit 1
}

tools() {
    missing=0
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || {
            error "$tool is missing on this runner"
            missing=1
        }
    done
    [ "$missing" = 0 ] || exit 1
}

disk() {
    [ $# -ge 2 ] || fail "usage: runner.sh disk MIN_GB DIR..."
    floor=$1
    shift
    case "$floor" in
    '' | *[!0-9]*) fail "runner.sh disk: '$floor' is not a number of GB" ;;
    esac
    low=0
    for dir in "$@"; do
        free=$(df -Pk "$dir" | awk 'NR == 2 { print $4 }')
        case "$free" in
        '' | *[!0-9]*) fail "runner.sh disk: no free space for $dir" ;;
        esac
        if [ "$free" -lt $((floor * 1024 * 1024)) ]; then
            error "the file system of $dir has $((free / 1024 / 1024)) GB free, and this job needs $floor GB"
            low=1
        fi
    done
    if [ "$low" = 1 ]; then
        error "clear space by hand: docker image prune, docker builder prune, rm -rf ~/.cargo/registry/cache"
        exit 1
    fi
}

# Each listener of the protocol (u or t), as its local address and port.
listeners() {
    ss -Hln"$1" | awk '{ print $4 }'
}

ports() {
    [ $# -ge 1 ] || fail "usage: runner.sh ports PORT..."
    held=0
    for port in "$@"; do
        for protocol in u t; do
            for address in $(listeners "$protocol"); do
                # A listener bound to one device reads `address%device:port`.
                host=$(printf '%s' "${address%:*}" | sed 's/%.*//')
                case "$host" in
                127.0.0.1 | 0.0.0.0 | '*' | '[::]') ;;
                *) continue ;;
                esac
                if [ "${address##*:}" = "$port" ]; then
                    error "$address holds port $port ($protocol)"
                    held=1
                fi
            done
        done
    done
    [ "$held" = 0 ] || exit 1
}

builders() {
    [ $# -eq 2 ] || fail "usage: runner.sh builders PREFIX CURRENT"
    status=0
    for name in $(docker buildx ls --format '{{.Name}}' | sed 's/^[\\_ ]*//; s/[ *]*$//'); do
        case "$name" in
        "$1"*) ;;
        *) continue ;;
        esac
        [ "$name" != "$2" ] || continue
        # A node of a builder is listed too, and its name is no builder.
        docker buildx inspect "$name" >/dev/null 2>&1 || continue
        if docker buildx rm --force "$name"; then
            echo "removed the builder $name"
        else
            error "the builder $name cannot be removed"
            status=1
        fi
    done
    [ "$status" = 0 ] || exit 1
}

[ $# -ge 1 ] || fail "usage: runner.sh tools|disk|ports|builders ..."
command=$1
shift
case "$command" in
tools) tools "$@" ;;
disk) disk "$@" ;;
ports) ports "$@" ;;
builders) builders "$@" ;;
*) fail "runner.sh: no command '$command'" ;;
esac
