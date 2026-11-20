#!/bin/sh
#
# The guards, the recovery and the cleanup of the jobs that test a release on the self-hosted runner.
# See "The self-hosted runner" in docs/18-ops-polish/01-packaging-final.md.
#
#   packaging/runner.sh tools NAME...            each NAME is on the PATH
#   packaging/runner.sh disk MIN_GB DIR...       the file system of each DIR has MIN_GB free
#   packaging/runner.sh recover                  remove what a test left, then check that nothing is left
#   packaging/runner.sh foreign                  refuse an object with a name of the tests that no test made
#   packaging/runner.sh ports PORT...            no listener holds a PORT on the loopback or a wildcard
#   packaging/runner.sh host                     sudo without a password, and a running systemd
#   packaging/runner.sh claim                    mark the next install as one that a test made
#   packaging/runner.sh emulation IMAGE          the runner runs arm64 programs under QEMU
#   packaging/runner.sh cargo-config TOP         no cargo configuration outside the checkout TOP
#   packaging/runner.sh builders PREFIX CURRENT  remove the old BuildKit builders of the release
#
# A test made a Docker object where the object carries the label key `org.tadoru.test`, or where
# it is a tag of the repository `tadoru-test`. A test made the install of the service where the
# marker /etc/tadoru-packaging-test is there. The script removes nothing else, and never removes
# an object by its name alone. A refusal prints `::error::` lines and exits 1.
#
# TEST_LABEL is the label of the job, `org.tadoru.test=<run>.<attempt>.<job>`. TADORU_RUNNER_ROOT
# goes in front of each path of the file system. It is empty on the runner, and only the tests of
# tadoru/tests/packaging.rs set it.

set -u

root=${TADORU_RUNNER_ROOT:-}
key=org.tadoru.test
repository=tadoru-test
marker="$root/etc/tadoru-packaging-test"
# The paths that the install of the job `unit` writes, and the file that its change through the
# socket writes.
paths="/etc/systemd/system/tadoru.service /usr/bin/tadoru /usr/bin/tadoru.new /etc/tadoru /var/lib/tadoru /run/tadoru /tmp/server.toml"
# The names that the test jobs give their containers and their volumes.
containers="tadoru tadoru-host tadoru-53 tadoru-arm64 tadoru-source"
volumes="tadoru-data tadoru-arm64-data tadoru-source-data"

error() {
    printf '::error::%s\n' "$*"
}

fail() {
    error "$@"
    exit 1
}

# Whether a label value read from Docker is there. A missing key reads as empty or `<no value>`.
labelled() {
    [ -n "$1" ] && [ "$1" != "<no value>" ]
}

container_label() {
    docker container inspect --format "{{ index .Config.Labels \"$key\" }}" "$1" 2>/dev/null
}

volume_label() {
    docker volume inspect --format "{{ index .Labels \"$key\" }}" "$1" 2>/dev/null
}

labelled_containers() {
    docker ps -aq --filter "label=$key"
}

labelled_volumes() {
    docker volume ls -q --filter "label=$key"
}

test_tags() {
    docker image ls --format '{{.Repository}}:{{.Tag}}' "$repository" | grep -v ':<none>$'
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

# The Docker objects of the tests. Each removal is tried, and an object that is gone counts as
# removed. The label is read again right before each removal.
recover_docker() {
    for id in $(labelled_containers); do
        label=$(container_label "$id") || continue
        labelled "$label" || continue
        if ! docker rm -f -v "$id" >/dev/null && container_label "$id" >/dev/null; then
            error "the container $id of a test ($label) cannot be removed"
        fi
    done
    for volume in $(labelled_volumes); do
        label=$(volume_label "$volume") || continue
        labelled "$label" || continue
        if ! docker volume rm -f "$volume" >/dev/null && volume_label "$volume" >/dev/null; then
            error "the volume $volume of a test ($label) cannot be removed"
        fi
    done
    for tag in $(test_tags); do
        docker image rm "$tag" >/dev/null || error "the image $tag of a test cannot be removed"
    done
}

# What a test left in Docker. Each object is named, and the status is 1 where one is left.
left_docker() {
    status=0
    for id in $(labelled_containers); do
        error "a container of a test is left: $id"
        status=1
    done
    for volume in $(labelled_volumes); do
        error "a volume of a test is left: $volume"
        status=1
    done
    for tag in $(test_tags); do
        error "an image of a test is left: $tag"
        status=1
    done
    return "$status"
}

# What is left of an install of the service: the paths, the account, the group and the unit.
left_install() {
    status=0
    for path in $paths; do
        if [ -e "$root$path" ] || [ -L "$root$path" ]; then
            error "$path is there"
            status=1
        fi
    done
    if getent passwd tadoru >/dev/null 2>&1; then
        error "the account tadoru is there"
        status=1
    fi
    if getent group tadoru >/dev/null 2>&1; then
        error "the group tadoru is there"
        status=1
    fi
    if systemctl is-active --quiet tadoru; then
        error "the service tadoru runs"
        status=1
    fi
    return "$status"
}

# The install that a test made. Each step is tried, whatever the others did. A unit, a file, an
# account or a group that is gone counts as removed. The marker goes only after an inspection
# finds nothing.
recover_install() {
    [ -e "$marker" ] || return 0
    sudo -n true 2>/dev/null || fail "a test install is left, and this job has no sudo to remove it"
    if ! sudo systemctl stop tadoru && systemctl is-active --quiet tadoru; then
        error "the service tadoru does not stop"
    fi
    if ! sudo systemctl disable tadoru && systemctl is-enabled --quiet tadoru; then
        error "the service tadoru cannot be disabled"
    fi
    sudo rm -f "$root/etc/systemd/system/tadoru.service" || error "the unit file cannot be removed"
    sudo systemctl daemon-reload || error "systemd does not reload its units"
    if ! sudo systemctl reset-failed tadoru && systemctl is-failed --quiet tadoru; then
        error "the failed state of tadoru stays"
    fi
    sudo rm -f "$root/usr/bin/tadoru" "$root/usr/bin/tadoru.new" || error "the binary cannot be removed"
    for path in /etc/tadoru /var/lib/tadoru /run/tadoru /tmp/server.toml; do
        sudo rm -rf "$root$path" || error "$path cannot be removed"
    done
    if getent passwd tadoru >/dev/null 2>&1; then
        sudo userdel tadoru || error "the account tadoru cannot be removed"
    fi
    if getent group tadoru >/dev/null 2>&1; then
        sudo groupdel tadoru || error "the group tadoru cannot be removed"
    fi
}

recover() {
    out=$(
        recover_docker
        recover_install
        left_docker
        if [ -e "$marker" ]; then
            left_install
        fi
    )
    status=$?
    [ -z "$out" ] || printf '%s\n' "$out"
    case "$out" in
    *::error::*) status=1 ;;
    esac
    [ "$status" = 0 ] || exit 1
    if [ -e "$marker" ]; then
        sudo rm -f "$marker" || fail "the marker $marker cannot be removed"
    fi
    echo "recover: nothing of a test is left"
}

foreign() {
    refused=0
    for name in $containers; do
        if label=$(container_label "$name") && ! labelled "$label"; then
            error "a container named $name is there, and no test made it"
            refused=1
        fi
    done
    for name in $volumes; do
        if label=$(volume_label "$name") && ! labelled "$label"; then
            error "a volume named $name is there, and no test made it"
            refused=1
        fi
    done
    if [ ! -e "$marker" ] && ! left_install; then
        error "an install of tadoru is there, and no test made it"
        refused=1
    fi
    [ "$refused" = 0 ] || exit 1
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

host() {
    sudo -n true 2>/dev/null || fail "the runner user has no sudo without a password"
    first=$(ps -p 1 -o comm=)
    [ "$first" = systemd ] || fail "PID 1 is '$first', not systemd"
    state=$(systemctl is-system-running 2>/dev/null)
    case "$state" in
    running | degraded) ;;
    *) fail "systemd is '$state', not running or degraded" ;;
    esac
    # root runs them, through sudo, whose path has the directories of system programs.
    sudo -n sh -c 'command -v useradd && command -v userdel' >/dev/null \
        || fail "useradd or userdel is missing for root"
}

claim() {
    sudo touch "$marker" || fail "the marker $marker cannot be made"
}

emulation() {
    [ $# -eq 1 ] || fail "usage: runner.sh emulation IMAGE"
    setup="this runner cannot run arm64 programs. Set up QEMU user emulation as 'The self-hosted runner' in docs/18-ops-polish/01-packaging-final.md says"
    entry="$root/proc/sys/fs/binfmt_misc/qemu-aarch64"
    [ -f "$entry" ] || fail "$setup: there is no $entry"
    [ "$(sed -n 1p "$entry")" = enabled ] || fail "$setup: qemu-aarch64 is not enabled"
    flags=$(sed -n 's/^flags: *//p' "$entry")
    case "$flags" in
    *F*) ;;
    *) fail "$setup: qemu-aarch64 has the flags '$flags', without F" ;;
    esac
    case "${TEST_LABEL:-}" in
    "$key="?*) ;;
    *) fail "TEST_LABEL is not a label $key=..." ;;
    esac
    machine=$(docker run --rm --label "$TEST_LABEL" --platform linux/arm64 "$1" uname -m)
    [ "$machine" = aarch64 ] || fail "$setup: an arm64 container says '$machine'"
}

cargo_config() {
    [ $# -eq 1 ] || fail "usage: runner.sh cargo-config TOP"
    top=$1
    found=0
    home=${CARGO_HOME:-$HOME/.cargo}
    for file in "$home/config" "$home/config.toml"; do
        if [ -e "$file" ] || [ -L "$file" ]; then
            error "$file is a cargo configuration outside the checkout"
            found=1
        fi
    done
    dir=$top
    while [ "$dir" != / ] && [ -n "$dir" ]; do
        dir=$(dirname "$dir")
        for file in "$dir/.cargo/config" "$dir/.cargo/config.toml"; do
            if [ -e "$file" ] || [ -L "$file" ]; then
                error "$file is a cargo configuration outside the checkout"
                found=1
            fi
        done
    done
    [ "$found" = 0 ] || exit 1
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

[ $# -ge 1 ] || fail "usage: runner.sh tools|disk|recover|foreign|ports|host|claim|emulation|cargo-config|builders ..."
command=$1
shift
case "$command" in
tools) tools "$@" ;;
disk) disk "$@" ;;
recover) recover ;;
foreign) foreign ;;
ports) ports "$@" ;;
host) host ;;
claim) claim ;;
emulation) emulation "$@" ;;
cargo-config) cargo_config "$@" ;;
builders) builders "$@" ;;
*) fail "runner.sh: no command '$command'" ;;
esac
