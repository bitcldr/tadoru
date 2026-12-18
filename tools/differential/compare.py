#!/usr/bin/env python3
"""Ask two servers the same questions, and say where their answers differ.

The differential test against BIND (tools/differential/README.md). Each line of the questions file is a
name, a type, and options: `rd` where the question sets the recursion bit, and `noedns` where it
carries no EDNS, so the answer has 512 bytes. `dig` asks both servers over UDP, and does not retry
over TCP, so a truncated answer is compared as it arrived. This script compares what came back:

- the response code, and the AA, TC and RA bits;
- the answer, authority and additional sections, each as a set of records, so the order of the
  records does not count.

One difference is chosen rather than found, and the comparison allows it. In a referral, this
server also puts in the additional section the addresses of a server outside the cut that the zone
holds as its own data, as RFC 1034 section 4.3.2 step 3b asks: "whatever addresses are available".
BIND puts the glue alone. Such a record of this server's answer, absent from BIND's, is set
aside where BIND answers that same record as data when asked for it, and the report says so for
that question.

The second difference is one of RFC 9471. Where the in-domain glue of a referral does not fit,
section 3 says that the server must set TC. This server does. BIND 9.20 puts one address per
server, leaves the rest out, and sets no TC. Such a question is allowed where the UDP answers
differ in TC and in the glue alone: the same code, the same other bits, the same answer and
authority sections, BIND's answer lacking glue that this server's whole answer holds, and every
additional record of this server's UDP answer in its whole answer. This server's UDP answer must
also carry glue, and each set of it whole, as the writer keeps the sets that fit. Whether it keeps
every set that fits is a question of bytes, which the tests of the writer in `dns-proto` hold. The
two must then agree when the question is asked again over TCP. The report says so for that
question.
Any other difference fails.

`--local-root` compares the replies of a local copy of the root with BIND as the authority of the
same root (`run.sh --local-root`). It turns on one more allowance, and no other mode passes it. A
question for RRSIG at a cut of the root can get a referral from BIND, where the copy answers with
the RRSIG records that the parent holds there, over the DS and NSEC sets of the cut. The difference
is allowed only in this shape, read from the same two servers in the same run. The answer of this
server holds NOERROR and AA, and in its answer section alone the RRSIG records of the cut that its
answers to DS and NSEC at that cut carry. The answer of BIND is the whole answer of BIND to NS at
that cut. Any other pair fails. Every lifetime must agree: no allowance covers one.

`--leave-out ZONE` names a zone that BIND cannot serve: a zone with an ANAME, which BIND reads in no
file and which no transfer carries. A question at or below that zone is asked of neither server,
and the report names it. Two guards keep the option to such a zone. A zone at or above the origin
is refused, so the origin and its names stay in. Any other zone can be named, such as a zone below
the origin, so before any question BIND is asked the SOA of each zone left out, and an answer with
NOERROR and AA, which says that BIND serves the zone, stops the run.

A record is compared as `dig` prints it, with the owner in lower case, and the data in lower case
with its spaces collapsed, except for TXT, whose data is compared as printed. The OPT record is
not compared. It carries the EDNS settings of each server, which are not what this test is about.

The exit status is 0 where every answer agrees, and 1 where one differs. The report names each
question that differs, with both answers.
"""

import argparse
import re
import subprocess
import sys

SECTIONS = ("ANSWER", "AUTHORITY", "ADDITIONAL")
FLAGS = ("aa", "tc", "ra")
OPTIONS = ("rd", "noedns", "do", "tcp")


def questions(path, origin):
    """The questions of the file, as (name, type, options).

    `do` sets the DNSSEC OK bit, and `tcp` asks over TCP.
    """
    out = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            words = line.split("#", 1)[0].split()
            if not words:
                continue
            options = tuple(words[2:])
            if len(words) < 2 or any(option not in OPTIONS for option in options):
                sys.exit(f"{path}:{number}: a line is a name, a type, and options of {OPTIONS}")
            name, rtype = words[0], words[1].upper()
            if name == "@":
                name = f"{origin}."
            elif not name.endswith("."):
                name = f"{name}.{origin}."
            out.append((name, rtype, options))
    return out


def zone_name(text):
    """A zone of `--leave-out`, in lower case, with its final dot."""
    text = text.lower()
    return text if text.endswith(".") else f"{text}."


def at_or_below(name, zone):
    """Whether a name is the zone or below it, both in lower case with their final dots."""
    return name == zone or name.endswith("." + zone)


def no_cookie():
    """`+nocookie` where this `dig` knows it, and nothing where it does not.

    `dig` 9.11 and later send a cookie by default, and the answer then carries the cookie of the
    server, which differs by server. `dig` 9.10, which macOS ships, sends none and refuses the
    option.
    """
    probe = subprocess.run(
        ["dig", "+nocookie", "-p", "1", "@127.0.0.1", ".", "+tries=1", "+timeout=1"],
        capture_output=True, text=True, check=False,
    )
    return [] if "Invalid option" in probe.stdout + probe.stderr else ["+nocookie"]


def ask(server, name, rtype, options, cookie):
    """What `dig` printed for one question, read into its parts.

    `+ignore` keeps a truncated answer rather than asking again over TCP, so the TC bit and the
    records of the UDP answer are what is compared. `+bufsize=1232` makes the size of an answer
    with EDNS the same whatever the version of `dig`.
    """
    host, port = server.rsplit(":", 1)
    command = [
        "dig", f"@{host}", "-p", port, name, rtype,
        "+rec" if "rd" in options else "+norec",
        "+noedns" if "noedns" in options else "+bufsize=1232",
        "+tcp" if "tcp" in options else "+notcp",
        "+dnssec" if "do" in options else "+nodnssec",
        *cookie,
        "+ignore", "+nocmd", "+nostats", "+noquestion", "+tries=1", "+timeout=3",
    ]
    printed = subprocess.run(command, capture_output=True, text=True, check=False).stdout
    status = re.search(r"status: ([A-Z]+)", printed)
    flags = re.search(r";; flags: ([a-z ]*);", printed)
    if not status or not flags:
        return {"error": printed.strip() or "no answer"}
    answer = {
        "status": status.group(1),
        "flags": sorted(set(flags.group(1).split()) & set(FLAGS)),
    }
    for section in SECTIONS:
        answer[section] = []
    section = None
    for line in printed.splitlines():
        heading = re.match(r";; ([A-Z]+) SECTION:", line)
        if heading:
            section = heading.group(1) if heading.group(1) in SECTIONS else None
            continue
        if not line.strip():
            section = None
            continue
        if section and not line.startswith(";"):
            answer[section].append(record(line))
    for section in SECTIONS:
        answer[section].sort()
    return answer


def record(line):
    """One record in the form both servers are compared in."""
    fields = line.split(None, 4)
    if len(fields) < 4:
        return line.strip()
    owner, ttl, klass, rtype = fields[:4]
    data = fields[4].rstrip() if len(fields) == 5 else ""
    if rtype != "TXT":
        data = " ".join(data.split()).lower()
    return f"{owner.lower()} {ttl} {klass} {rtype} {data}".rstrip()


def set_aside(ours, theirs, server, cookie):
    """The addresses of servers outside the cut in a referral of this server, absent from BIND's.

    A referral is an answer whose authority section holds an NS set. With `minimal-responses
    no-auth`, no other answer of either server holds one there. AA is clear, or set where aliases
    of the zone come before the referral (RFC 1034 section 4.3.2 step 3b). Each record set
    aside is an A or AAAA record of a server that the NS set names and that sits outside every
    cut of that NS set, and that BIND answers as data, with AA, when asked for that name and type.
    So a wrong address is not set aside. The records stay in `ours` where BIND has them too.
    """
    if "error" in ours:
        return []
    cuts, servers = set(), set()
    for line in ours["AUTHORITY"]:
        fields = line.split()
        if len(fields) == 5 and fields[3] == "NS":
            cuts.add(fields[0])
            servers.add(fields[4])
    if not cuts:
        return []

    def inside(name):
        return any(name == cut or name.endswith("." + cut) for cut in cuts)

    aside = []
    for line in ours["ADDITIONAL"]:
        fields = line.split()
        if (
            len(fields) == 5
            and fields[3] in ("A", "AAAA")
            and fields[0] in servers
            and not inside(fields[0])
            and line not in theirs.get("ADDITIONAL", [])
        ):
            data = ask(server, fields[0], fields[3], (), cookie)
            if "error" not in data and "aa" in data["flags"] and line in data["ANSWER"]:
                aside.append(line)
    return aside


def truncated_for_glue(ours, theirs, whole):
    """Whether the two UDP referrals differ in TC and in the in-domain glue alone.

    `whole` is this server's answer over TCP. In-domain glue is an address of a server that the NS
    set names, at or below the cut that the NS set is at. This server's UDP answer must carry TC
    where BIND's does not, nothing that its whole answer lacks, and glue in whole sets. BIND's must
    lack glue that the whole answer holds.
    """
    for answer in (ours, theirs, whole):
        if "error" in answer:
            return False
    if ours["flags"] != sorted(set(theirs["flags"]) | {"tc"}) or "tc" in theirs["flags"]:
        return False
    if any(ours[part] != theirs[part] for part in ("status", "ANSWER", "AUTHORITY")):
        return False
    if any(line not in whole["ADDITIONAL"] for line in ours["ADDITIONAL"]):
        return False
    cuts = {line.split()[0] for line in ours["AUTHORITY"] if line.split()[3:4] == ["NS"]}
    if not cuts:
        return False
    glue = [
        line for line in whole["ADDITIONAL"]
        if line.split()[3] in ("A", "AAAA")
        and any(line.split()[0] == cut or line.split()[0].endswith("." + cut) for cut in cuts)
    ]
    # Glue in this server's UDP answer, each set of it whole: an owner and a type are there with
    # every record of the whole answer, or not at all.
    kept = [line for line in ours["ADDITIONAL"] if line in glue]
    sets = {tuple(line.split()[0:4:3]) for line in kept}
    if not kept or any(
        tuple(line.split()[0:4:3]) in sets and line not in kept for line in glue
    ):
        return False
    return any(line not in theirs["ADDITIONAL"] for line in glue)


def rrsig_at_cut(name, rtype, options, ours, theirs, servers, cookie):
    """Whether two answers to RRSIG at a cut of the root differ in the one shape `--local-root` allows.

    This server must answer NOERROR with AA, with no authority and no additional records, and in its
    answer section exactly the RRSIG records owned by the cut that its own answers to DS and NSEC at
    the cut carry, asked again now. BIND must answer exactly as it answers NS at the cut.
    """
    if rtype != "RRSIG" or name == "." or "error" in ours or "error" in theirs:
        return False
    signatures = set()
    for asked in ("DS", "NSEC"):
        reply = ask(servers[0], name, asked, options, cookie)
        if "error" in reply:
            return False
        for section in ("ANSWER", "AUTHORITY"):
            signatures.update(
                line for line in reply[section]
                if line.split()[0] == name.lower() and line.split()[3] == "RRSIG"
            )
    referral = ask(servers[1], name, "NS", options, cookie)
    return (
        bool(signatures)
        and ours == {
            "status": "NOERROR",
            "flags": ["aa"],
            "ANSWER": sorted(signatures),
            "AUTHORITY": [],
            "ADDITIONAL": [],
        }
        and theirs == referral
    )


def show(answer):
    if "error" in answer:
        return f"    {answer['error']}"
    lines = [f"    {answer['status']}, flags {' '.join(answer['flags']) or 'none'}"]
    for section in SECTIONS:
        for line in answer[section]:
            lines.append(f"    {section.lower():<10} {line}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ours", required=True, help="this server, as host:port")
    parser.add_argument("--theirs", required=True, help="BIND, as host:port")
    parser.add_argument("--questions", required=True)
    parser.add_argument("--origin", default="example.test")
    parser.add_argument(
        "--local-root", action="store_true",
        help="this server is a local copy of the root: allow BIND's referral for RRSIG at a cut",
    )
    parser.add_argument(
        "--leave-out", action="append", default=[], metavar="ZONE",
        help="a zone that BIND cannot serve, whose names neither server is asked",
    )
    arguments = parser.parse_args()

    origin = zone_name(arguments.origin)
    left_out = [zone_name(zone) for zone in arguments.leave_out]
    for zone in left_out:
        if at_or_below(origin, zone):
            sys.exit(f"--leave-out {zone} holds the origin {origin}, so it leaves out its zones")
    cookie = no_cookie()
    for zone in left_out:
        served = ask(arguments.theirs, zone, "SOA", (), cookie)
        if served.get("status") == "NOERROR" and "aa" in served.get("flags", []):
            sys.exit(f"--leave-out {zone}: BIND serves it, so its answers can be compared")
    asked = questions(arguments.questions, arguments.origin)
    differ = 0
    skipped = 0
    for name, rtype, options in asked:
        label = " ".join([name, rtype, *options])
        zone = next((zone for zone in left_out if at_or_below(name.lower(), zone)), None)
        if zone:
            skipped += 1
            print(f"left    {label}, a name of {zone}, which BIND cannot serve")
            continue
        ours = ask(arguments.ours, name, rtype, options, cookie)
        theirs = ask(arguments.theirs, name, rtype, options, cookie)
        note = ""
        if "tc" in ours.get("flags", []) and "tc" not in theirs.get("flags", []):
            whole = ask(arguments.ours, name, rtype, (*options, "tcp"), cookie)
            if truncated_for_glue(ours, theirs, whole):
                ours = whole
                theirs = ask(arguments.theirs, name, rtype, (*options, "tcp"), cookie)
                note = ", over TCP. Over UDP this server sets TC for in-domain glue, as RFC 9471 asks"
        aside = set_aside(ours, theirs, arguments.theirs, cookie)
        if aside:
            ours["ADDITIONAL"] = [line for line in ours["ADDITIONAL"] if line not in aside]
        if (
            arguments.local_root
            and ours != theirs
            and rrsig_at_cut(
                name, rtype, options, ours, theirs, (arguments.ours, arguments.theirs), cookie
            )
        ):
            print(f"agree   {label}, where BIND answers NS at the cut and this server the RRSIG "
                  "records that the parent holds there")
            continue
        if ours == theirs and "error" not in ours:
            if aside:
                note = f", apart from {len(aside)} addresses outside the cut{note}"
            print(f"agree   {label}{note}")
            continue
        differ += 1
        print(f"DIFFER  {label}")
        print("  this server:")
        print(show(ours))
        print("  BIND:")
        print(show(theirs))
    compared = len(asked) - skipped
    left = f", and {skipped} left out" if skipped else ""
    print(f"\n{compared - differ} of {compared} questions agree{left}")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
