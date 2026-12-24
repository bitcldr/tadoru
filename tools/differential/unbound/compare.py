#!/usr/bin/env python3
"""Ask this server and Unbound the same names, and compare the response code and the AD bit.

An outcome is a response code, with `+ad` where the answer has the AD bit: `NOERROR+ad`, `NXDOMAIN`,
`SERVFAIL`. It is `none` where a server gives no answer.

The names file has one question on a line, `NAME TYPE [EXPECTED]`. Where the line has an expected
outcome, both servers must give it, so two servers that fail in the same way do not pass.

The known file has one difference on a line, `NAME TYPE OURS THEIRS REASON`. It covers that exact pair
of outcomes alone. A line whose servers agree now is stale, and fails the run.

In both files a name is absolute, and `#` starts a comment.

The popular file has a domain on each line, or `RANK,DOMAIN`, with the most popular first. The run asks
the A record of the first `--top` of them, with no expected outcome.

With `--tries`, a question that does not pass is asked again of both servers after `--pause` seconds,
because a server of the Internet can fail for a moment. The report names each question that passed on a
later try alone, because a server that fails only on its first answer looks the same. The exit status is 0 where each question
passes, 1 where one fails, and 2 where a file does not read.
"""

import argparse
import collections
import concurrent.futures
import hashlib
import re
import subprocess
import sys
import time

CODES = ("NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "NOTIMP")
OUTCOMES = tuple(code + bit for code in CODES for bit in ("", "+ad"))


DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*")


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


def read_popular(path, top):
    """The first `top` domains of a popularity list, as absolute names, and the SHA-256 of the file."""
    with open(path, "rb") as handle:
        whole = handle.read()
    popular = {}
    for number, line in enumerate(whole.decode("utf-8", "replace").splitlines(), 1):
        if len(popular) == top:
            break
        rank, comma, domain = line.strip().lower().rpartition(",")
        if (comma and not rank.isdecimal()) or not DOMAIN.fullmatch(domain):
            raise Unreadable(f"{path}:{number}: a line is a domain, or a rank, a comma and a domain")
        popular[domain + "."] = None
    if not popular:
        raise Unreadable(f"{path} names no domain")
    return list(popular), hashlib.sha256(whole).hexdigest()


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


def asked_now(arguments, names, passes):
    """Each question of each pass, asked of both servers, with the try that `passes` took or the last."""
    def both(asked):
        return ask(arguments.ours, *asked), ask(arguments.theirs, *asked)

    with concurrent.futures.ThreadPoolExecutor(arguments.jobs) as pool:
        for number in range(1, arguments.passes + 1):
            left = list(names)
            for tried in range(1, arguments.tries + 1):
                if tried > 1 and left:
                    time.sleep(arguments.pause)
                again = []
                for asked, pair in zip(left, pool.map(both, left)):
                    if tried < arguments.tries and not passes(asked, pair):
                        again.append(asked)
                    else:
                        yield number, asked, *pair, tried
                left = again


def replayed(path, names):
    """The answers of a file that `--record` wrote, once the whole file reads.

    Each pass from 1 to the last must hold each question once. A run that stopped early leaves fewer
    lines, and must not pass as a whole one.
    """
    saved = []
    passes = {}
    for number, words in lines(path):
        if len(words) != 5 or not re.fullmatch("[1-9][0-9]{0,8}", words[0]):
            raise Unreadable(f"{path}:{number}: a line is a pass, a name, a type and two outcomes")
        asked = question(path, number, words[1:])
        if asked not in names:
            raise Unreadable(f"{path}:{number}: no question asks {' '.join(asked)}")
        ours, theirs = (word if word == "none" else outcome(path, number, word) for word in words[3:])
        held = passes.setdefault(int(words[0]), set())
        if asked in held:
            raise Unreadable(f"{path}:{number}: pass {words[0]} holds {' '.join(asked)} twice")
        held.add(asked)
        saved.append((int(words[0]), asked, ours, theirs, 1))
    for number in range(1, max(passes, default=1) + 1):
        missing = set(names) - passes.get(number, set())
        if missing:
            raise Unreadable(f"{path}: pass {number} holds no answer to {' '.join(sorted(missing)[0])}")
    return saved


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
    parser.add_argument("--popular", help="a popularity list, whose names are asked after those of --names")
    parser.add_argument("--top", type=int, default=1000, help="how many names of the popularity list to ask")
    parser.add_argument("--tries", type=int, default=1, help="how often a question that does not pass is asked")
    parser.add_argument("--pause", type=float, default=10, help="the seconds before a question is asked again")
    parser.add_argument("--jobs", type=int, default=1, help="how many questions are open at once")
    parser.add_argument("--record", help="write each pair of outcomes to this file")
    parser.add_argument("--replay", help="judge the pairs of this file, and ask nobody")
    arguments = parser.parse_args()
    if not arguments.replay and not (arguments.ours and arguments.theirs):
        parser.error("--ours and --theirs are needed without --replay")
    if min(arguments.passes, arguments.top, arguments.tries, arguments.jobs) < 1 or arguments.pause < 0:
        parser.error("--passes, --top, --tries and --jobs are 1 or more, and --pause is not negative")

    names = read_names(arguments.names)
    known = read_known(arguments.known, names)
    popular = []
    if arguments.popular:
        found, digest = read_popular(arguments.popular, arguments.top)
        popular = [(name, "A") for name in found]
        for asked in popular:
            names.setdefault(asked, None)
        print(f"the first {len(popular)} names of {arguments.popular}, SHA-256 {digest}\n")

    def verdict(asked, pair):
        return judge(names[asked], known.get(asked), *pair)

    if arguments.replay:
        answers = replayed(arguments.replay, names)
    else:
        answers = asked_now(arguments, names, lambda asked, pair: verdict(asked, pair)[2])
    record = open(arguments.record, "w", encoding="utf-8") if arguments.record else None
    total = failed = 0
    later = []
    counts = {"this server": collections.Counter(), "Unbound": collections.Counter()}
    ranked = set(popular)
    for number, asked, ours, theirs, tried in answers:
        if record:
            record.write(f"{number} {' '.join(asked)} {ours} {theirs}\n")
            record.flush()
        word, why, passes = verdict(asked, (ours, theirs))
        total += 1
        failed += not passes
        if passes and tried > 1:
            later.append(f"{number} {' '.join(asked)}, on try {tried}")
        if number == 1 and asked in ranked:
            counts["this server"][ours] += 1
            counts["Unbound"][theirs] += 1
        print(f"{word:<7} {number} {' '.join(asked)}: {why}", flush=True)
    if record:
        record.close()
    if popular:
        print(f"\nthe {len(popular)} popular names in the first pass:")
        for who, seen in counts.items():
            print(f"  {who}: " + ", ".join(f"{outcome} {count}" for outcome, count in sorted(seen.items())))
    if later:
        print(f"\n{len(later)} answers passed on a later try alone:")
        for line in later:
            print(f"  {line}")
    print(f"\n{total - failed} of {total} answers pass, over {len(names)} questions")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Unreadable, OSError) as error:
        print(f"compare.py: {error}", file=sys.stderr)
        sys.exit(2)
