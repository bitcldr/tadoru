#!/usr/bin/env python3
"""Compare how this server and BIND read each case of `cases.py`.

`layouts.sh` leaves, for each case NAME, the directory results/NAME: `ours` with what
`master_dump` printed, `theirs` with what `named-checkzone -D` printed, and `ours.status` and
`theirs.status` with the exit status of each. A status of 0 is a reading and 1 a refusal, from
`master_dump` and from `named-checkzone` alike. Any other status, or a file that is missing, is a
reader that did not run, and the comparison stops with the exit status 2 rather than count it as a
refusal.

A reading is the set of its records, each with its owner, lifetime, class, type and data, in
lower case and with single spaces. BIND writes a comment line or two around its dump, and both
sides write the SOA in their own spacing, so each line is cut into its words. The reading of a
case is told by where the address 2001:db8::2 lands: its owner, or nothing where a reader
refuses.

    python3 compare.py DIR    prints one line per case and a count of each verdict

The verdicts are `same` (both read the same records), `differ` (both read, other records),
`ours-refuses`, `theirs-refuses` and `both-refuse`. The exit status is 0 where both readers ran on
every case: the probe decides nothing, and the table goes to the maintainer.
"""

import collections
import pathlib
import sys


def records(text):
    """The records of a dump, each as a tuple of its lower-case words."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";") or line.startswith("zone ") or line == "OK":
            continue
        words = line.lower().split()
        # named-checkzone writes `IN` after the lifetime, as master_dump does.
        out.add(tuple(words))
    return out


def owner_of_the_case(found):
    """Where the address of the case lands, or `-` where no record holds it."""
    owners = sorted(words[0] for words in found if words[-1] == "2001:db8::2")
    return ",".join(owners) or "-"


class NotRun(Exception):
    """A reader that did not run on a case: a missing file, or a status that is no answer."""


def reading(path, side):
    """Whether `side` read the case, and what it printed."""
    status_file, text_file = path / f"{side}.status", path / side
    if not status_file.exists() or not text_file.exists():
        raise NotRun(f"{path.name}: no {side} result")
    status = status_file.read_text().strip()
    if status not in ("0", "1"):
        printed = text_file.read_text()
        raise NotRun(f"{path.name}: {side} stopped with the status {status}: {printed}")
    return status == "0", text_file.read_text()


def main():
    if len(sys.argv) != 2:
        print("usage: compare.py DIR", file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[1])
    counts = collections.Counter()
    for line in (root / "cases.txt").read_text().splitlines():
        name, lines = line.split("\t", 1)
        case = root / "results" / name
        try:
            ours_read, ours = reading(case, "ours")
            theirs_read, theirs = reading(case, "theirs")
        except NotRun as error:
            print(f"compare.py: {error}", file=sys.stderr)
            return 2
        if ours_read and theirs_read:
            same = records(ours) == records(theirs)
            verdict = "same" if same else "differ"
        elif ours_read:
            verdict = "theirs-refuses"
        elif theirs_read:
            verdict = "ours-refuses"
        else:
            verdict = "both-refuse"
        counts[verdict] += 1
        ours_owner = owner_of_the_case(records(ours)) if ours_read else "refused"
        theirs_owner = owner_of_the_case(records(theirs)) if theirs_read else "refused"
        print(f"{verdict:15} {name:36} ours={ours_owner:24} theirs={theirs_owner:24} {lines}")
        if verdict in ("ours-refuses", "theirs-refuses", "both-refuse"):
            for side, read, text in (("ours", ours_read, ours), ("theirs", theirs_read, theirs)):
                if not read:
                    message = " ".join(text.split())[:160]
                    print(f"{'':15} {side}: {message}")
    print()
    print(", ".join(f"{verdict} {count}" for verdict, count in sorted(counts.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
