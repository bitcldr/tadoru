# Phase 04: Server

## Goal

The user changes the server in forms, sees each revision, and rolls one back.
An administrator manages accounts and tokens.

## Exit criteria

- [ ] The DNS and This node forms save with `PATCH` and `If-Match`, and show a conflict.
- [ ] The revisions page lists revisions and rolls back to one.
- [ ] The accounts page creates, changes and removes accounts, and shows the history.
- [ ] A user changes their own password and manages their own tokens.

## Features

1. `01-forms.md` - the form pattern: fields from the schema, the revision guard, the conflict, and
   the link from a save to its revision.
2. `02-dns.md` - `server.toml`: the resolver, the cache, DNSSEC, the forwarders read-only.
3. `03-this-node.md` - `node.toml`: listeners, TLS, logging, privacy.
4. `04-history.md` - the revisions and the rollback.
5. `05-accounts.md` - accounts, roles, tokens, history, and your own account.
