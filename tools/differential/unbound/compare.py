#!/usr/bin/env python3
"""Ask this server and Unbound the same names, and compare the response code and the AD bit.

An outcome is a response code, with `+ad` where the answer has the AD bit: `NOERROR+ad`, `NXDOMAIN`,
`SERVFAIL`. It is `none` where a server gives no answer.

The names file has one question on a line, `NAME TYPE [EXPECTED]`. Where the line has an expected
outcome, both servers must give it, so two servers that fail in the same way do not pass.

The known file has one difference on a line, `NAME TYPE OURS THEIRS REASON`. It covers that exact pair
of outcomes alone. A line whose servers agree now is stale, and fails the run.

In both files a name is absolute, and `#` starts a comment. The exit status is 0 where each question
passes, 1 where one fails, and 2 where a file does not read.
"""

import argparse
import re
import subprocess
import sys

CODES = ("NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "NOTIMP")
OUTCOMES = tuple(code + bit for code in CODES for bit in ("", "+ad"))


class Unreadable(Exception):
    """A file that the run cannot use."""


def lines(path):
    """Each line of a file that holds words, with its number."""
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            words = line.split("#", 1)[0].split()
            if words:
                yield number, words


def question(path, number, words):
    """The name and the type at the start of a line."""
    if len(words) < 2 or not words[0].endswith("."):
        raise Unreadable(f"{path}:{number}: a line starts with an absolute name and a type")
    return words[0].lower(), words[1].upper()


def outcome(path, number, word):
    if word not in OUTCOMES:
        raise Unreadable(f"{path}:{number}: {word} is not an outcome")
    return word


def read_names(path):
    """The questions in the order of the file, each with its expected outcome or None."""
    names = {}
    for number, words in lines(path):
        asked = question(path, number, words)
        if len(words) > 3:
            raise Unreadable(f"{path}:{number}: a line is a name, a type and one outcome at most")
        if asked in names:
            raise Unreadable(f"{path}:{number}: {' '.join(asked)} is asked twice")
        names[asked] = outcome(path, number, words[2]) if len(words) == 3 else None
    if not names:
        raise Unreadable(f"{path} asks nothing")
    return names


def read_known(path, names):
    """The known differences: (name, type) to (ours, theirs, reason)."""
    known = {}
    for number, words in lines(path):
        asked = question(path, number, words)
        if len(words) < 5:
            raise Unreadable(f"{path}:{number}: a known difference has two outcomes and a reason")
        ours, theirs = (outcome(path, number, word) for word in words[2:4])
        if ours == theirs:
            raise Unreadable(f"{path}:{number}: the two outcomes are the same")
        if asked not in names:
            raise Unreadable(f"{path}:{number}: no question asks {' '.join(asked)}")
        if names[asked] is not None:
            raise Unreadable(f"{path}:{number}: {' '.join(asked)} expects one outcome of both")
        if asked in known:
            raise Unreadable(f"{path}:{number}: {' '.join(asked)} is there twice")
        known[asked] = (ours, theirs, " ".join(words[4:]))
    return known


def ask(server, name, rtype):
    """The outcome of one question, asked with RD and AD set. `dig` asks again over TCP where TC is set."""
    host, port = server.rsplit(":", 1)
    printed = subprocess.run(
        ["dig", f"@{host}", "-p", port, "-q", name, "-t", rtype,
         "+rec", "+adflag", "+nocdflag", "+tries=1", "+timeout=15"],
        capture_output=True, text=True, check=False,
    ).stdout
    status = re.search(r"status: ([A-Z]+)", printed)
    flags = re.search(r";; flags: ([a-z ]*);", printed)
    if not status or not flags:
        return "none"
    return status.group(1) + ("+ad" if "ad" in flags.group(1).split() else "")


def asked_now(arguments, names):
    """Each question of each pass, asked of both servers."""
    for number in range(1, arguments.passes + 1):
        for name, rtype in names:
            ours = ask(arguments.ours, name, rtype)
            theirs = ask(arguments.theirs, name, rtype)
            yield number, (name, rtype), ours, theirs


def replayed(path, names):
    """The answers of a file that `--record` wrote. It must hold each question."""
    missing = set(names)
    for number, words in lines(path):
        if len(words) != 5 or not words[0].isdigit():
            raise Unreadable(f"{path}:{number}: a line is a pass, a name, a type and two outcomes")
        asked = question(path, number, words[1:])
        if asked not in names:
            raise Unreadable(f"{path}:{number}: no question asks {' '.join(asked)}")
        missing.discard(asked)
        yield int(words[0]), asked, words[3], words[4]
    if missing:
        raise Unreadable(f"{path} holds no answer to {' '.join(sorted(missing)[0])}")


def judge(expected, known, ours, theirs):
    """The verdict on one pair of outcomes, and whether it passes."""
    pair = f"this server {ours}, Unbound {theirs}"
    if "none" in (ours, theirs):
        return "DIFFER", f"{pair}, so a server gave no answer", False
    if known and (ours, theirs) == known[:2]:
        return "known", f"{pair}: {known[2]}", True
    if ours != theirs:
        return "DIFFER", pair, False
    if known:
        return "STALE", f"both {ours}, so the known difference is gone", False
    if expected and ours != expected:
        return "WRONG", f"both {ours}, and the line expects {expected}", False
    return "agree", f"both {ours}", True


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ours", help="this server, as host:port")
    parser.add_argument("--theirs", help="Unbound, as host:port")
    parser.add_argument("--names", required=True)
    parser.add_argument("--known", required=True)
    parser.add_argument("--passes", type=int, default=2, help="how often each question is asked")
    parser.add_argument("--record", help="write each pair of outcomes to this file")
    parser.add_argument("--replay", help="judge the pairs of this file, and ask nobody")
    arguments = parser.parse_args()
    if not arguments.replay and not (arguments.ours and arguments.theirs):
        parser.error("--ours and --theirs are needed without --replay")
    if arguments.passes < 1:
        parser.error("--passes is 1 or more")

    names = read_names(arguments.names)
    known = read_known(arguments.known, names)
    answers = replayed(arguments.replay, names) if arguments.replay else asked_now(arguments, names)
    record = open(arguments.record, "w", encoding="utf-8") if arguments.record else None
    total = failed = 0
    for number, asked, ours, theirs in answers:
        if record:
            record.write(f"{number} {' '.join(asked)} {ours} {theirs}\n")
        word, why, passes = judge(names[asked], known.get(asked), ours, theirs)
        total += 1
        failed += not passes
        print(f"{word:<7} {number} {' '.join(asked)}: {why}", flush=True)
    if record:
        record.close()
    print(f"\n{total - failed} of {total} answers pass, over {len(names)} questions")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Unreadable, OSError) as error:
        print(f"compare.py: {error}", file=sys.stderr)
        sys.exit(2)
