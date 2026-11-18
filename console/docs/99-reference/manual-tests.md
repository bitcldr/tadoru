# Manual Tests

Checks that need a tool or a machine that the development machine does not have. The maintainer
runs them by hand when the tool is at hand. Each entry says what it checks, what it needs, and the
task line it closes. A task line that moved here is ticked, and its entry here stays open until a
run passes. The server keeps its own list in `docs/99-reference/manual-tests.md` of its
repository.

## The zone replication screens against a BIND secondary

From `06-serve/04-zone-replication.md`. It needs a scratch Tadoru server with the zone routes of
server phase 12, a BIND 9 secondary that transfers a zone from it, and Chrome.

- [ ] Check the DNS page, the panel and the drawer in Chrome against that server.
- [ ] Read `manual/settings.md` and `manual/zones.md` whole against the screens.
- [ ] Write what the check found under Testing in `06-serve/04-zone-replication.md`.

## Screenshots that a change owes

The maintainer takes these by hand, in a browser. Each set is in both themes and at 360 px. A
"before" picture comes from the commit before the change.

- [ ] The labels audit, from `01-foundation/01-shell.md`, before and after: the token of "New
      token", "New TTLs" and the records of a zone on a phone, a question such as "Remove the
      account bob?", and the blocking switch on and off.
- [ ] The weights 400 and 600, from `01-foundation/01-shell.md`, before and after: a table with
      its column headers, an empty state, a problem in a dialog, and the save bar.
- [ ] The overview, from `02-monitor/02-overview.md`, at 360 px and wide: every state, and the
      popup opened by hover, tap and keyboard. Among them, the top blocked names with
      `blockedSince` and `blockedMissing` together, and with `blockedMissing` alone. Check the
      keyboard and touch paths by hand.
- [ ] The panel titles at 600, from `06-serve/04-zone-replication.md`.

## The fold of a long line of the Server log

From task 4 of `07-parity/05-server-log.md`. It needs three things: a server with a line of more
than 600 characters in its recent lines, a desktop Chrome or Firefox, and a Safari.
The checks in headless Chrome passed on 2026-11-12, and the design says what they held.

- [ ] In desktop Chrome and in Firefox, press Ctrl+F (Cmd+F on a Mac), and type a word of the
      folded part of a line. The line unfolds, the button says "Show less", and the find marks
      the word.
- [ ] In Safari, open a page with a long line. The folded part does not show under "Show the whole
      line", and a click on it shows the whole line.

## DoT and DoQ from the DNS client

From the exit criterion of the DNS client in `07-parity/00-phase.md` (decision 736). It needs a
server of `main` on a network where ports 53 and 853 to the internet are open, and a browser. The
development machine cannot reach a public server on those ports. UDP, TCP, DoH and DoH3 passed
from it on 2026-11-17 (task 7b of `07-parity/04-tools.md`).

- [ ] On the DNS client page, ask `example.com` of `tls://dns.quad9.net (9.9.9.9)` over DoT, on
      port 853, and of a public DoQ server with `quic://`. Each shows "Answered in" with its
      response code, and its attempt names DNS over TLS (DoT) or DNS over QUIC (DoQ).
