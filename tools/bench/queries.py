#!/usr/bin/env python3
"""Build the query files and the fixture zone a benchmark run needs.

Four query files for `dnsperf`, and the zone that answers them. See
manual/server/benchmarks.md for what each run measures.

The answers are a fixture rather than whatever the internet says today, so two runs a month apart
compare. The zone this writes is served by a second instance, the upstream, and the server under
test forwards to it. That is what makes the cached target a cache measurement: after the prefill
pass every answer in `hot.txt` is in the cache of the server under test.

Every answer is sized to the same number of bytes, because a bigger answer moves more bytes per
query and the network becomes the limit. The size is a target rather than a promise: `run.sh`
measures what a real answer came to and puts that number in the record.

    ./queries.py --out /tmp/bench --blocklist crates/blocklist/tests/lists/hagezi-pro.txt
"""

import argparse
import pathlib
import random
import sys

# The suffix the whole fixture lives under. `.example` is reserved and resolves nowhere, so a
# forward for it cannot reach the real DNS by accident. It is also not one of the names this server
# serves itself, which `test`, `invalid`, `localhost`, `home.arpa`, `local` and `onion` are: a query
# for one of those never leaves the server, and then nothing is cached and nothing is measured.
SUFFIX = "bench.example"

# What the DNS message around a TXT answer costs, so the payload can be sized to hit a target.
#
#   header                12
#   question              name + 4
#   answer name           2, because it is a pointer back to the question
#   answer type and class 4
#   answer TTL            4
#   answer rdlength       2
#
# A TXT string carries one length byte per 255 bytes of text.
HEADER = 12
QUESTION_TAIL = 4
ANSWER_OVERHEAD = 2 + 4 + 4 + 2
STRING_MAX = 255

# The OPT record a response carries when the query had EDNS: the root name, then type, class, TTL
# and rdlength. `dnsperf -e` and `dig` both send EDNS, so a response is 11 bytes bigger than the
# arithmetic above. Measuring 523 bytes against a 512 byte target was the first thing a real run
# showed.
OPT = 1 + 2 + 2 + 4 + 2


def wire_length(name: str) -> int:
    """How many bytes a name takes on the wire.

    One length byte per label, the label itself, and one zero byte for the root.
    """
    return sum(len(label) + 1 for label in name.split(".")) + 1


def txt_payload(name: str, target: int, edns: bool = True) -> str:
    """The TXT text that makes the whole answer about `target` bytes.

    It is one repeated character, because the content is not what is being measured.
    """
    around = HEADER + wire_length(name) + QUESTION_TAIL + ANSWER_OVERHEAD
    if edns:
        around += OPT
    rdata = max(target - around, 1)
    # Each string in the rdata costs a length byte, so the text is shorter than the rdata. The
    # count is taken from the text that results rather than from the rdata, because the two
    # disagree at a boundary: an rdata of 513 needs three strings and dividing 513 by 256 says two.
    text = rdata
    while text > 0 and text + string_count(text) > rdata:
        text -= 1
    return "x" * max(text, 1)


def string_count(text: int) -> int:
    """How many 255 byte strings a text of this length takes."""
    return max(1, -(-text // STRING_MAX))


def zone_text(
    hot: list[str],
    cold: list[str],
    target: int,
    ttl: int,
    miss_ttl: int,
    edns: bool = True,
) -> str:
    """The fixture zone, in the master file format the zone reader takes.

    A long TXT is split into 255 byte strings, which is what the format requires.

    The two sets of names get different TTLs, and that is what makes a hit ratio hold. A cold name
    at TTL 0 is never cached: RFC 2181 section 8 makes a zero TTL mean use once, and this server
    stores nothing for it. So every query for a cold name is a miss, however many times the load
    cycles the file. With one TTL for both sets the prefill and the warm-up cache everything, and
    the measured window is 100 percent hits whatever the file says.
    """
    out = [
        f"$TTL {ttl}",
        f"@   IN SOA ns.{SUFFIX}. admin.{SUFFIX}. ( 1 3600 600 604800 300 )",
        f"@   IN NS  ns.{SUFFIX}.",
        "ns  IN A   127.0.0.1",
    ]
    for name in hot:
        out.append(record(name, target, edns))
    for name in cold:
        out.append(record(name, target, edns, miss_ttl))
    return "\n".join(out) + "\n"


def record(name: str, target: int, edns: bool, ttl: int | None = None) -> str:
    """One TXT record line, with a TTL of its own where one is given."""
    label = name.removesuffix("." + SUFFIX)
    text = txt_payload(name, target, edns)
    pieces = [text[at : at + STRING_MAX] for at in range(0, len(text), STRING_MAX)]
    quoted = " ".join(f'"{piece}"' for piece in pieces)
    own = "" if ttl is None else f"{ttl} "
    return f"{label} {own}IN TXT {quoted}"


LABEL_ALPHABET = set("abcdefghijklmnopqrstuvwxyz0123456789-_")


def plain_name(text: str) -> str | None:
    """A queryable name, or `None` where the line is not one.

    Two or more labels, and each label from the alphabet a name uses. Anything else is a line this
    does not understand, and guessing at one puts a name in the file that the list never blocked.
    """
    labels = text.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not label or not set(label) <= LABEL_ALPHABET:
            return None
    return text


def read_blocklist(path: pathlib.Path, want: int) -> list[str]:
    """Names from a real blocklist, each one a name the list blocks.

    It reads the three forms the lists in `crates/blocklist/tests/lists/` come in: a plain name, the
    Adblock Plus `||name^`, and Hagezi's `*.name`. A line this cannot read is skipped rather than
    guessed at.

    A `*.name` line blocks the names under `name` and not always `name` itself, so what goes in the
    query file is `www.name`. That name is blocked either way, because a plain rule covers its
    subtree as well. It is also the more expensive lookup of the two, so the measurement is the
    conservative one.
    """
    found = []
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip().lower()
        if not line or line.startswith(("#", "!", "[", "@@")):
            continue
        under = False
        if line.startswith("||") and line.endswith("^"):
            line = line[2:-1]
        elif line.startswith("*."):
            line, under = line[2:], True
        elif " " in line or "\t" in line:
            # A hosts line is `0.0.0.0 name`.
            line = line.split()[-1]
        name = plain_name(line)
        if name is None or name in ("localhost", "local"):
            continue
        found.append(f"www.{name}" if under else name)
        if len(found) >= want:
            break
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=pathlib.Path, required=True, help="where to write")
    parser.add_argument("--blocklist", type=pathlib.Path, help="a real list, for blocked.txt")
    parser.add_argument("--hot", type=int, default=1000, help="names in hot.txt")
    parser.add_argument("--mixed", type=int, default=100_000, help="queries in mixed.txt")
    parser.add_argument("--blocked", type=int, default=10_000, help="queries in blocked.txt")
    parser.add_argument(
        "--hit-ratio",
        type=float,
        default=0.95,
        help="the share of mixed.txt that the cache answers",
    )
    parser.add_argument("--response-bytes", type=int, default=512, help="the answer size to aim at")
    parser.add_argument("--ttl", type=int, default=3600, help="the TTL of a hot name")
    parser.add_argument(
        "--miss-ttl",
        type=int,
        default=0,
        help="the TTL of a name that has to stay a miss. 0 means never cached",
    )
    parser.add_argument(
        "--no-edns",
        action="store_true",
        help="size the answer for a query without EDNS, which is 11 bytes smaller",
    )
    parser.add_argument("--seed", type=int, default=1, help="so two runs build the same files")
    parser.add_argument("--self-test", action="store_true", help="check the output and say so")
    args = parser.parse_args()

    if not 0.0 < args.hit_ratio <= 1.0:
        print("queries.py: --hit-ratio is a share above 0 and at most 1", file=sys.stderr)
        return 2

    # A floor, because the arithmetic below cannot make an answer smaller than the message around
    # it. A ceiling, because 65535 is the whole of a DNS message and a TXT record is not all of it.
    if not 128 <= args.response_bytes <= 4096:
        print("queries.py: --response-bytes is between 128 and 4096", file=sys.stderr)
        return 2

    if args.miss_ttl < 0:
        print("queries.py: --miss-ttl is 0 or more", file=sys.stderr)
        return 2

    random.seed(args.seed)
    args.out.mkdir(parents=True, exist_ok=True)

    # The hot set: every name is in the fixture zone, so the prefill pass caches all of them.
    hot = [f"h{index:05d}.{SUFFIX}" for index in range(args.hot)]
    (args.out / "hot.txt").write_text("".join(f"{name} TXT\n" for name in hot))

    # The mixed set. A hit is a name from the hot set, which the prefill cached. A miss is a name
    # that is in the zone and not in the prefill, so the server under test has to ask the upstream.
    # Every miss name is distinct, or the second query for one is a hit and the ratio drifts.
    misses = round(args.mixed * (1.0 - args.hit_ratio))
    hits = args.mixed - misses
    cold = [f"m{index:06d}.{SUFFIX}" for index in range(misses)]
    mixed = [random.choice(hot) for _ in range(hits)] + cold
    random.shuffle(mixed)
    (args.out / "mixed.txt").write_text("".join(f"{name} TXT\n" for name in mixed))

    # The cold set: the names of mixed.txt that stay misses, each once, in the order mixed.txt asks
    # for them. They are already in the zone at the miss TTL, so the cold load adds no record.
    cold_set = set(cold)
    cold_asked = [name for name in mixed if name in cold_set]
    (args.out / "cold.txt").write_text("".join(f"{name} TXT\n" for name in cold_asked))

    # The zone answers the hot names and every cold name, because a miss has to find an answer at
    # the upstream rather than an NXDOMAIN. An NXDOMAIN is a different measurement.
    names = hot + cold

    blocked = []
    if args.blocklist:
        blocked = read_blocklist(args.blocklist, args.blocked)
        if not blocked:
            print(f"queries.py: {args.blocklist} gave no usable names", file=sys.stderr)
            return 1
        drawn = [random.choice(blocked) for _ in range(args.blocked)]
        (args.out / "blocked.txt").write_text("".join(f"{name} A\n" for name in drawn))

    (args.out / "records.zone").write_text(
        zone_text(hot, cold, args.response_bytes, args.ttl, args.miss_ttl, not args.no_edns)
    )

    print(f"hot.txt      {len(hot):>7} names")
    print(f"mixed.txt    {len(mixed):>7} queries, {hits} hits and {misses} misses")
    print(f"cold.txt     {len(cold_asked):>7} names, all of them misses")
    if blocked:
        print(f"blocked.txt  {args.blocked:>7} queries from {len(blocked)} blocked names")
    print(f"records.zone {len(names):>7} names at about {args.response_bytes} bytes an answer")
    print(f"             {len(cold):>7} of them at TTL {args.miss_ttl}, so they stay misses")

    if args.self_test:
        return self_test(args, hot, mixed, names, cold, cold_asked)
    return 0


def self_test(
    args,
    hot: list[str],
    mixed: list[str],
    names: list[str],
    cold: list[str],
    cold_asked: list[str],
) -> int:
    """Hold the files to what they claim.

    The hit ratio is the one worth asserting. A `mixed.txt` that claims 95 percent and gives 80 is
    a run measuring something nobody asked for, and nothing else in the harness would notice.
    """
    hot_set = set(hot)
    found = sum(1 for name in mixed if name in hot_set) / len(mixed)
    if abs(found - args.hit_ratio) > 0.001:
        print(
            f"self-test: mixed.txt is {found:.4f} hits, and --hit-ratio said {args.hit_ratio}",
            file=sys.stderr,
        )
        return 1

    # Every name a query file asks for is in the zone, or the run measures NXDOMAIN.
    in_zone = set(names)
    for name in set(mixed) | hot_set:
        if name not in in_zone:
            print(f"self-test: {name} is asked for and is not in the zone", file=sys.stderr)
            return 1

    # Each answer is within a few bytes of the target. A TXT string boundary costs one byte, so an
    # exact hit is not always reachable.
    edns = not args.no_edns
    text = txt_payload(hot[0], args.response_bytes, edns)
    size = (
        HEADER
        + wire_length(hot[0])
        + QUESTION_TAIL
        + ANSWER_OVERHEAD
        + len(text)
        + string_count(len(text))
    )
    if edns:
        size += OPT
    if abs(size - args.response_bytes) > 2:
        print(
            f"self-test: an answer comes to {size} bytes and the target was {args.response_bytes}",
            file=sys.stderr,
        )
        return 1

    # Every name that has to stay a miss carries its own TTL of 0 in the zone. Without that the
    # prefill and the warm-up cache them, and the mixed load measures 100 percent hits.
    zone = (args.out / "records.zone").read_text()
    for name in cold[: min(len(cold), 20)]:
        label = name.removesuffix("." + SUFFIX)
        if f"{label} {args.miss_ttl} IN TXT" not in zone:
            print(
                f"self-test: {name} has no TTL of its own, so the cache keeps it and it stops "
                "being a miss",
                file=sys.stderr,
            )
            return 1

    # cold.txt is the misses of mixed.txt and nothing else, and each of its names carries the miss
    # TTL in the zone. The whole file is read, not a sample: it is small, and one name at a
    # long TTL would be cached and would turn the cold load into a hit.
    from_file = (args.out / "cold.txt").read_text().splitlines()
    if from_file != [f"{name} TXT" for name in cold_asked] or set(cold_asked) != set(cold):
        print("self-test: cold.txt is not the miss names of mixed.txt", file=sys.stderr)
        return 1
    own_line = {line.split()[0]: line for line in zone.splitlines() if line and line[0] != "$"}
    for line in from_file:
        name = line.split()[0]
        label = name.removesuffix("." + SUFFIX)
        own = own_line.get(label)
        if own is None or not own.startswith(f"{label} {args.miss_ttl} IN TXT "):
            print(
                f"self-test: {name} of cold.txt does not carry TTL {args.miss_ttl} in the zone",
                file=sys.stderr,
            )
            return 1

    print(f"self-test: {found:.4f} hits, every name in the zone, {size} bytes an answer")
    print(f"self-test: every miss name carries TTL {args.miss_ttl} of its own")
    print(f"self-test: cold.txt holds {len(cold_asked)} names, each at TTL {args.miss_ttl}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
