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

Where both servers answer SERVFAIL and the line has no expected outcome, the verdict is `UNKNOWN`: two
servers with no network give the same. It neither passes nor fails. The run says nothing, and exits with
2, where more than 5% of the popular names end so in one pass or the other.

With `--tries`, a question is asked again of both servers after `--pause` seconds where its failure can
pass by itself: a server gave no answer, or SERVFAIL where an answer was due. Any other failure stands at
once. The report has the outcomes of each try that failed. A server that gives an answer on one try and
another outcome on the last one fails.

`--record` writes a line for each question of each pass, `PASS NAME TYPE` and the two outcomes of each try,
and `whole PASSES` as the last line. `--replay` judges such a file.

The exit status is 0 where no question fails, 1 where one fails, and 2 where a file does not read or the
run says nothing.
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
# The share of the popular names that can end as UNKNOWN before the run says nothing.
UNKNOWN_SHARE = 0.05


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


def asked_now(arguments, names, passes_later):
    """Each question of each pass, asked of both servers, with the pair of outcomes of each try."""
    def both(asked):
        return ask(arguments.ours, *asked), ask(arguments.theirs, *asked)

    with concurrent.futures.ThreadPoolExecutor(arguments.jobs) as pool:
        for number in range(1, arguments.passes + 1):
            tries = {asked: [] for asked in names}
            left = list(names)
            for tried in range(1, arguments.tries + 1):
                if tried > 1 and left:
                    time.sleep(arguments.pause)
                again = []
                for asked, pair in zip(left, pool.map(both, left)):
                    tries[asked].append(pair)
                    if tried < arguments.tries and passes_later(asked, pair):
                        again.append(asked)
                    else:
                        yield number, asked, tries[asked]
                left = again


def replayed(path, names):
    """The answers of a file that `--record` wrote, once the whole file reads.

    The last line says how many passes the run had, and each of them must hold each question once. A run
    that stopped early has no such line, and must not pass as a whole one.
    """
    saved = []
    passes = {}
    whole = None
    for number, words in lines(path):
        if whole is not None:
            raise Unreadable(f"{path}:{number}: a line comes after the last one")
        if words[0] == "whole" and len(words) == 2 and re.fullmatch("[1-9][0-9]{0,8}", words[1]):
            whole = int(words[1])
            continue
        if len(words) < 5 or len(words) % 2 == 0 or not re.fullmatch("[1-9][0-9]{0,8}", words[0]):
            raise Unreadable(f"{path}:{number}: a line is a pass, a name, a type and two outcomes for each try")
        asked = question(path, number, words[1:])
        if asked not in names:
            raise Unreadable(f"{path}:{number}: no question asks {' '.join(asked)}")
        outcomes = [word if word == "none" else outcome(path, number, word) for word in words[3:]]
        held = passes.setdefault(int(words[0]), set())
        if asked in held:
            raise Unreadable(f"{path}:{number}: pass {words[0]} holds {' '.join(asked)} twice")
        held.add(asked)
        saved.append((int(words[0]), asked, list(zip(outcomes[::2], outcomes[1::2]))))
    if whole is None:
        raise Unreadable(f"{path} has no last line `whole PASSES`, so its run stopped early")
    for number in range(1, max(whole, *passes) + 1 if passes else 2):
        missing = set(names) - passes.get(number, set())
        if missing:
            raise Unreadable(f"{path}: pass {number} holds no answer to {' '.join(sorted(missing)[0])}")
    if max(passes) != whole:
        raise Unreadable(f"{path} holds {max(passes)} passes, and its last line says {whole}")
    return saved


def pair_text(pair):
    return f"this server {pair[0]}, Unbound {pair[1]}"


def is_answer(outcome):
    return outcome not in ("none", "SERVFAIL")


def passes_later(expected, known, pair):
    """Whether a pair that does not pass can pass by itself on a later try.

    A server with no answer can, and so can a server with SERVFAIL where an answer is due. The question
    is not asked again where a server gave an outcome that is wrong by itself, or where both answer and
    differ.
    """
    due = known[:2] if known else (expected, expected)
    for got, wanted in zip(pair, due):
        if wanted and got not in (wanted, "none", "SERVFAIL"):
            return False
    # The pair does not pass, so a SERVFAIL that was due stands beside a failure of the other server.
    return not all(is_answer(got) for got in pair)


def judge(expected, known, tries):
    """The verdict on the last try of a question, and whether it passes: True, False, or None where
    it says nothing."""
    ours, theirs = tries[-1]
    pair = pair_text(tries[-1])
    if "none" in (ours, theirs):
        return "DIFFER", f"{pair}, so a server gave no answer", False
    for who, side in (("this server", 0), ("Unbound", 1)):
        for tried, earlier in enumerate(tries[:-1], 1):
            if is_answer(earlier[side]) and earlier[side] != tries[-1][side]:
                return "DIFFER", f"{pair}, and {who} gave {earlier[side]} on try {tried}", False
    if known and (ours, theirs) == known[:2]:
        return "known", f"{pair}: {known[2]}", True
    if ours != theirs:
        return "DIFFER", pair, False
    if known:
        return "STALE", f"both {ours}, so the known difference is gone", False
    if expected and ours != expected:
        return "WRONG", f"both {ours}, and the line expects {expected}", False
    if not expected and ours == "SERVFAIL":
        return "UNKNOWN", "both SERVFAIL, and the line expects no outcome", None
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
    parser.add_argument("--tries", type=int, default=1, help="how often a question is asked where its failure can pass by itself")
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

    if arguments.replay:
        answers = replayed(arguments.replay, names)
    else:
        answers = asked_now(arguments, names, lambda asked, pair: passes_later(names[asked], known.get(asked), pair)
                            and not judge(names[asked], known.get(asked), [pair])[2])
    record = open(arguments.record, "w", encoding="utf-8") if arguments.record else None
    total = passed = failed = last = 0
    later = []
    unknown = collections.defaultdict(set)
    counts = {"this server": collections.Counter(), "Unbound": collections.Counter()}
    ranked = set(popular)
    for number, asked, tries in answers:
        if record:
            outcomes = " ".join(outcome for pair in tries for outcome in pair)
            record.write(f"{number} {' '.join(asked)} {outcomes}\n")
            record.flush()
        word, why, passes = judge(names[asked], known.get(asked), tries)
        last = number
        total += 1
        passed += passes is True
        failed += passes is False
        if passes is None:
            unknown[number].add(asked)
        history = [f"try {tried}: {pair_text(pair)}" for tried, pair in enumerate(tries[:-1], 1)]
        if passes and history:
            later += [f"{number} {' '.join(asked)}, on try {len(tries)}"] + [f"  {line}" for line in history]
        if number == 1 and asked in ranked:
            counts["this server"][tries[-1][0]] += 1
            counts["Unbound"][tries[-1][1]] += 1
        print(f"{word:<7} {number} {' '.join(asked)}: {why}", flush=True)
        for line in history:
            print(f"        {line}", flush=True)
    if record:
        record.write(f"whole {last}\n")
        record.close()
    if popular:
        print(f"\nthe {len(popular)} popular names in the first pass:")
        for who, seen in counts.items():
            print(f"  {who}: " + ", ".join(f"{outcome} {count}" for outcome, count in sorted(seen.items())))
    if later:
        count = sum(not line.startswith(" ") for line in later)
        print(f"\n{count} answers passed on a later try alone:")
        for line in later:
            print(f"  {line}")
    silent = sum(len(asked) for asked in unknown.values())
    if silent:
        print(f"\n{silent} answers are SERVFAIL from both with no expected outcome, which says nothing")
    print(f"\n{passed} of {total} answers pass, over {len(names)} questions")
    for number, asked in sorted(unknown.items()):
        share = len(asked & ranked)
        if share > UNKNOWN_SHARE * len(ranked):
            print(f"compare.py: {share} of {len(ranked)} popular names are UNKNOWN in pass {number}, "
                  "so the run says nothing", file=sys.stderr)
            return 2
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Unreadable, OSError) as error:
        print(f"compare.py: {error}", file=sys.stderr)
        sys.exit(2)
