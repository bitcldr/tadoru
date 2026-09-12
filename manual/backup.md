# Backup and restore

One archive holds the state root: the generation store, the databases, the secrets, and a
manifest with a checksum for every file. Both commands need the server stopped, because
they take the state root's own lock.

```bash
# Write an archive. The passphrase encrypts the secrets and is not stored.
ariadne backup --data-dir ./data --output ariadne-backup.tar.gz \
  --passphrase-file ./passphrase

# Say what a restore will replace and what it will delete, and write nothing.
# The same passphrase as the real one, or the two see different files.
ariadne restore ariadne-backup.tar.gz --data-dir ./data \
  --passphrase-file ./passphrase

# Do it.
ariadne restore ariadne-backup.tar.gz --data-dir ./data \
  --passphrase-file ./passphrase --yes
```

## What is in the archive, and what is not

A database goes in through SQLite's own backup interface rather than as a file copy. A copy
of a live database is missing whatever is in its write-ahead log.

The configuration files you edit are not in it, and that is deliberate. The generation is
what the server runs. The config root is a copy of it you can edit, so a restore writes that
copy from the generation it put back. An archive carrying both restores an edit nobody
adopted, and then adopts it.

The query log is left out unless `--include-telemetry` asks for it. It is the one an
operator sometimes wants and never needs.

## The passphrase

A passphrase encrypts the secrets. Give one, and the signing keys, the node key and the
credentials database travel encrypted. Leave it out, and a state root holding signing keys
is refused, so those never leave in the clear.

The credentials database is the one exception. Without a passphrase it travels in the clear,
because a backup nobody can take is a backup nobody has. It holds password verifiers and
token hashes, not keys.

A passphrase comes from a file rather than an argument. An argument is in the process list
and in the shell's history.

## What a restore does

A restore stages the archive and checks every checksum. It reads the configuration inside
the archive's generations with the server's own reader, and it opens the control database and
the credentials database. So a configuration or a schema this build cannot read is refused
before anything is replaced.

Then it says what it will replace and what it will delete, and writes nothing.
`--yes` is what makes it write. Read the deletion list: a file in your state root that the
archive does not have is a file the restore removes.

After it writes, the restored configuration becomes a revision of its own, which is also
what writes your config root.

Without the passphrase it restores everything else, leaves the sealed secrets alone on
disk, and says how many stayed in the archive.

A restore that puts the credentials database back ends the sessions the archive carried. A
session is a cookie one server issued, and the machine you restore onto never issued it.
The accounts stay, because carrying them is what the archive is for.

A restore without the passphrase leaves that database alone, so the accounts and the
sessions you have now are the ones you keep.

## After a restore

Start the server and read `GET /api/health`, which says the revision it is running. `GET
/api/revisions` says what the restore became and what came before it.

A restore that replaced the credentials database ends every session, so everybody logs in
again. API tokens from the archive keep working, because a token belongs to an account
rather than to a machine.
