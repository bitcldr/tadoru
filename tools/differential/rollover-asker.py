#!/usr/bin/env python3
"""The asker of `run.sh --rollover-gate`, and the judge of what it wrote.

`ask` runs in the container of the BIND tools, which has dnspython. Each second it asks each resolver four
questions, and it writes one line for each answer. It never asks a question twice, so an answer that
does not come in time is a failure. `judge` reads those lines after the run and needs the standard library
alone. A name that a round asks for is new, so its answer is in no cache.

A line is: the time in milliseconds, the round, the resolver, the question, `ok` or what is wrong, the
lifetime of the DNSKEY set or `-`, and the key tags, or `-`. The tags are those of the keys of the DNSKEY
set, and of the signatures of each other answer.
"""

import argparse
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 3
QUESTIONS = ("wildcard", "fixed", "missing", "keys")
# The most milliseconds between two rounds, and the fewest rounds of a stage.
GAP = 2000
FEWEST = 10


def answer(address, zone, kind, number):
    """Ask one question, and give what is wrong or `ok`, the lifetime and the key tags."""
    import dns.dnssec
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype as types

    name, rtype, expected = {
        "wildcard": (f"n{number}.wild.{zone}", types.TXT, '"w"'),
        "fixed": (f"www.{zone}", types.A, "192.0.2.80"),
        "missing": (f"n{number}.{zone}", types.A, None),
        "keys": (zone, types.DNSKEY, None),
    }[kind]
    query = dns.message.make_query(name, rtype, want_dnssec=True)
    try:
        reply, _ = dns.query.udp_with_fallback(query, address, timeout=TIMEOUT)
    except Exception as error:  # Each failure of an exchange is one of the run.
        return type(error).__name__, "-", "-"
    section = reply.authority if kind == "missing" else reply.answer
    signers = {str(one.key_tag) for of in section if of.rdtype == types.RRSIG for one in of}
    data = [of for of in reply.answer if of.rdtype == rtype]
    ttl = "-"
    if kind == "keys":
        signers = {str(dns.dnssec.key_id(key)) for of in data for key in of}
        ttl = str(min((of.ttl for of in data), default=0))
    tags = ",".join(sorted(signers)) or "-"
    wanted = dns.rcode.NXDOMAIN if kind == "missing" else dns.rcode.NOERROR
    if reply.rcode() != wanted:
        return dns.rcode.to_text(reply.rcode()), ttl, tags
    if expected and expected not in [one.to_text() for of in data for one in of]:
        return "other-data", ttl, tags
    if not reply.flags & dns.flags.AD:
        return "no-AD", ttl, tags
    if tags == "-":
        return "no-signature", ttl, tags
    return "ok", ttl, tags


def ask(arguments):
    """Ask until SIGTERM, then wait for the answers that are open and write `end`."""
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    resolvers = [one.split("=") for one in arguments.resolver]
    writing = threading.Lock()
    with open(arguments.log, "w", encoding="ascii", buffering=1) as log:

        def one(started, number, resolver, address, kind):
            said = answer(address, arguments.zone, kind, f"{number}-{resolver}")
            with writing:
                print(started, number, resolver, kind, *said, file=log)

        with ThreadPoolExecutor(8 * TIMEOUT * len(resolvers)) as pool:
            number, due = 0, time.monotonic()
            while not stop.is_set():
                started = time.time_ns() // 1_000_000
                for resolver, address in resolvers:
                    for kind in QUESTIONS:
                        pool.submit(one, started, number, resolver, address, kind)
                number += 1
                due += 1
                stop.wait(max(0, due - time.monotonic()))
        print("end", number, file=log)
    return 0


def nothing(why):
    print(f"rollover-asker.py: no result: {why}", file=sys.stderr)
    sys.exit(2)


def read(arguments):
    """The answers of the log, after the checks that the asker looked at each moment of the run."""
    with open(arguments.log, encoding="ascii") as log:
        lines = [line.split() for line in log]
    if not lines or lines[-1][0] != "end":
        nothing("the log of the asker has no end")
    rounds = int(lines[-1][1])
    rows = [
        (int(at), int(number), resolver, kind, said, ttl, set(tags.split(",")))
        for at, number, resolver, kind, said, ttl, tags in lines[:-1]
    ]
    resolvers = {row[2] for row in rows}
    asked = {(row[1], row[2], row[3]) for row in rows}
    if resolvers != set(arguments.resolver) or len(asked) != len(rows):
        nothing("the log has other resolvers, or one answer twice")
    if len(rows) != rounds * len(resolvers) * len(QUESTIONS):
        nothing(f"{rounds} rounds gave {len(rows)} answers")
    times = sorted({row[0] for row in rows})
    gap = max((after - before for before, after in zip(times, times[1:])), default=0)
    if gap > GAP:
        nothing(f"{gap} ms went by between two rounds")
    for name, start, end in arguments.stages:
        count = sum(start <= at < end for at in times)
        if count < FEWEST:
            nothing(f"the stage {name} had {count} rounds, and not {FEWEST}")
        print(f"{name}: {count} rounds")
    return rows


def staged(arguments):
    """The answers, with each stage of the arguments as its name, its start and its end."""
    stages = [one.split("=") for one in arguments.stage]
    ends = [int(start) for _, start in stages[1:]] + [int(arguments.end)]
    arguments.stages = [(name, int(start), end) for (name, start), end in zip(stages, ends)]
    return read(arguments)


def judge(arguments):
    rows = staged(arguments)
    bad = [row for row in rows if row[4] != "ok"]
    largest = max((int(row[5]) for row in rows if row[5] != "-"), default=0)
    if arguments.control is not None:
        return control(arguments, rows, bad, largest)
    faults = [" ".join(map(str, row[:5])) for row in bad[:20]]
    if largest > arguments.most_ttl:
        faults.append(f"a DNSKEY set has a lifetime of {largest} s, above {arguments.most_ttl}")
    old, new = arguments.old, arguments.new
    for resolver in arguments.resolver:
        of = [row for row in rows if row[2] == resolver]
        for kind in QUESTIONS:
            tags = [row[6] for row in of if row[3] == kind]
            seen = set().union(*tags)
            if not {old, new} <= seen:
                faults.append(f"{resolver}: the answers of {kind} never showed both ZSKs, but {seen}")
            if old in tags[-1] or new not in tags[-1]:
                faults.append(f"{resolver}: the last answer of {kind} shows {tags[-1]}")
        if not any({old, new} <= row[6] for row in of if row[3] == "keys"):
            faults.append(f"{resolver}: no DNSKEY set had both ZSKs")
    if faults:
        print(f"{len(bad)} of {len(rows)} answers are wrong", *faults, sep="\n", file=sys.stderr)
        return 1
    print(f"all {len(rows)} answers are good, and a DNSKEY set has a lifetime of {largest} s at most")
    return 0


def control(arguments, rows, bad, largest):
    """The caches keep the DNSKEY set past its wait. So `below` has to fail once the new ZSK signs, and
    nothing fails before that."""
    early = [row for row in bad if row[0] < arguments.control - arguments.seen]
    late = [row for row in bad if row[2] == "below" and row[3] == "wildcard" and row[4] == "SERVFAIL"]
    if largest <= arguments.most_ttl:
        nothing(f"no DNSKEY set has a lifetime above {arguments.most_ttl} s")
    if early or not late:
        print(f"{len(early)} answers fail too early, and {len(late)} new names fail in time", file=sys.stderr)
        print(*(" ".join(map(str, row[:5])) for row in early[:20]), sep="\n", file=sys.stderr)
        return 1
    after = late[0][0] - arguments.control
    print(f"{len(late)} new names fail, the first {after} ms after the look that saw the new ZSK sign, and none before")
    return 0


def judge_off(arguments):
    """The signing ends. Each answer is good, at first with the AD bit and at the end with no signature. In the
    control the DS record stays, so each resolver has to fail for new names, and nothing fails before."""
    rows = staged(arguments)
    starts = {name: start for name, start, _ in arguments.stages}
    # The answers that the resolvers validate, up to the first change.
    signed = arguments.stages[0][2]
    faults = [row for row in rows if row[4] != "ok" and (row[0] < signed or row[4] != "no-AD")]
    if arguments.control:
        early = [row for row in faults if row[0] < signed]
        failed = {row[2] for row in faults if row[3] == "wildcard" and row[4] == "SERVFAIL"}
        if early or failed != set(arguments.resolver):
            print(f"{len(early)} answers fail too early, and {sorted(failed)} fail in time", file=sys.stderr)
            return 1
        print(f"{len(faults)} answers fail at {' and '.join(sorted(failed))} after the signing ended, and none before")
        return 0
    last = [row for row in rows if row[0] > starts["off"] + (arguments.cache + 2) * 1000]
    if len(last) < FEWEST * len(arguments.resolver) * len(QUESTIONS):
        nothing(f"{len(last)} answers came after no cache had a record of before")
    faults += [row for row in last if row[4] != "no-AD" or row[6] != {"-"}]
    if faults:
        print(f"{len(faults)} of {len(rows)} answers are wrong", file=sys.stderr)
        print(*(" ".join(map(str, row[:5])) for row in faults[:20]), sep="\n", file=sys.stderr)
        return 1
    print(f"no answer of {len(rows)} fails while the signing ends, and the last {len(last)} have no signature")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    forms = parser.add_subparsers(dest="form", required=True)
    asking = forms.add_parser("ask")
    asking.add_argument("--zone", required=True)
    asking.add_argument("--resolver", action="append", required=True, help="NAME=ADDRESS")
    ending = forms.add_parser("judge-off")
    ending.add_argument("--cache", type=int, default=0, help="how long a cache keeps a record, in seconds")
    ending.add_argument("--control", action="store_true", help="the DS record stays, so the resolvers have to fail")
    judging = forms.add_parser("judge")
    judging.add_argument("--old", required=True, help="the key tag of the old ZSK")
    judging.add_argument("--new", required=True, help="the key tag of the new ZSK")
    judging.add_argument("--most-ttl", type=int, required=True)
    judging.add_argument("--control", type=int, help="when a look saw that the new ZSK signs, in ms")
    judging.add_argument("--seen", type=int, default=0, help="how late that look can be, in ms")
    for form in (ending, judging):
        form.add_argument("--resolver", action="append", required=True, help="NAME")
        form.add_argument("--stage", action="append", required=True, help="NAME=MS, in their order")
        form.add_argument("--end", required=True, help="when the last stage ended, in ms")
    for form in (asking, ending, judging):
        form.add_argument("--log", required=True)
    arguments = parser.parse_args()
    return {"ask": ask, "judge": judge, "judge-off": judge_off}[arguments.form](arguments)


if __name__ == "__main__":
    sys.exit(main())
