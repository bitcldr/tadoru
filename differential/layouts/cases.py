#!/usr/bin/env python3
"""Write the cases of the probe of a `(` that opens an entry, one master file to a case.

Each case is a zone at home.arpa with a SOA, an NS set and the address record `above`, then one
entry that opens with `(` and holds the AAAA record 2001:db8::2, of another type than `above`, so
the two never meet in one set. The reading shows where that address lands: at `above`, which the
entry takes the owner of, at the owner the entry names, or nowhere, where a reader refuses the
file. `layouts.sh` reads each file with this server and with BIND.

The cases cross what follows the `(` (nothing, a blank, a tab, a comment), where the `(` stands
(alone on a line, alone on an indented line, or in front of the first word on its line), and what
the next line starts with (an indent, an owner, a class, a lifetime, a type, an indented owner, or
an owner that starts with a digit). The lines end in LF, and a smaller set ends in CRLF, where the
CR stands after the `(` too. A few more cases put a type name of other servers, or a number past
the largest lifetime, first. `crates/zone/src/master.rs` builds the same cases in `paren_cases`,
in the same order, for its table test.

    python3 cases.py DIR    writes DIR/NAME.zone for each case, and DIR/cases.txt
"""

import pathlib
import sys

HEAD = [
    "$TTL 300",
    "@ IN SOA ns admin 1 3600 600 604800 300",
    "@ IN NS ns.example.org.",
    "above IN A 192.0.2.1",
]

# What follows the `(` on its line.
AFTER = {"none": "", "blank": " ", "tab": "\t", "comment": " ; c", "tight-comment": "; c"}

# What the line after the `(` starts with.
NEXT = {
    "indent": " IN AAAA 2001:db8::2 )",
    "owner": "www IN AAAA 2001:db8::2 )",
    "class": "IN AAAA 2001:db8::2 )",
    "lifetime": "60 IN AAAA 2001:db8::2 )",
    "type": "AAAA 2001:db8::2 )",
    "indented-owner": " www IN AAAA 2001:db8::2 )",
    "digit-owner": "1host IN AAAA 2001:db8::2 )",
}

# A `(` in front of the first word on its own line.
INLINE = {
    "inline-owner": "( www IN AAAA 2001:db8::2 )",
    "inline-tight-owner": "(www IN AAAA 2001:db8::2 )",
    "inline-class": "( IN AAAA 2001:db8::2 )",
    "inline-lifetime": "( 60 IN AAAA 2001:db8::2 )",
    "indented-inline-owner": " ( www IN AAAA 2001:db8::2 )",
    "inline-digit-owner": "( 1host IN AAAA 2001:db8::2 )",
}

# A blank after a `(` at the start of its line, and a first word that is a name of a type in another
# server but not in this one, or a number past the largest lifetime.
EXTRA = {
    "extra-spf": ["( ", "spf IN AAAA 2001:db8::2 )"],
    "extra-afsdb": ["( ", "afsdb IN AAAA 2001:db8::2 )"],
    "extra-big-number": ["( ", "4294967296 IN AAAA 2001:db8::2 )"],
}


def cases():
    """Each case as its name and its lines after the head, with the line end it takes."""
    for place, paren in (("alone", "("), ("indented", " (")):
        for after, rest in AFTER.items():
            for start, line in NEXT.items():
                yield f"{place}-{after}-{start}", [paren + rest, line], "\n"
    for name, line in INLINE.items():
        yield name, [line], "\n"
    for name, lines in EXTRA.items():
        yield name, lines, "\n"
    # In a CRLF file the CR follows the `(` as it follows every line.
    for place, paren in (("alone", "("), ("indented", " (")):
        for start, line in NEXT.items():
            yield f"crlf-{place}-{start}", [paren, line], "\r\n"


def main():
    if len(sys.argv) != 2:
        print("usage: cases.py DIR", file=sys.stderr)
        return 2
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    index = []
    for name, lines, eol in cases():
        text = eol.join(HEAD + lines) + eol
        (out / f"{name}.zone").write_bytes(text.encode())
        index.append(f"{name}\t{eol.join(lines)!r}")
    (out / "cases.txt").write_text("\n".join(index) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
