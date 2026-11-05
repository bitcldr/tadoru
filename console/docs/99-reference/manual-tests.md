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
