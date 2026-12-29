# The command line

`tadoru` with no subcommand runs the server. Every subcommand reads or changes something and then
exits. Most of them work whether or not a server is running. Some need it running: `health`, `cache
show` and the `blocking` commands. So do the `zone` commands `list`, `records`,
`change`, `create`, `delete`, `enable` and `disable`, which work on the zones of the running server.
A `config` command that changes something goes through the server's socket where a server answers,
and takes the [state root](glossary.md#state-root)'s lock where none does. The `accounts` commands
let the database order the writers, and a backup copies a live state root. `config validate` asks a
running server to check `server.toml`, `node.toml`, `blocking.toml` and `clients.toml`, and reads a
file on its own where no server answers. `config show` asks nothing and reads on its own. `blocklist
import` goes through the socket where a server answers, and takes the state root's lock where none
does. Some need the server stopped, such as `restore` and `rewrite`, because they replace the files
the server is reading.

```
tadoru [--data-dir DIR] [--config-dir DIR] [--state-dir DIR] [--runtime-dir DIR]
        [config|accounts|blocklist|blocking|cache|acme|secret|tsig|transfer|regex-test|zone|health|debug-bundle|dig|backup|restore|rewrite] ...
```

## The flags every command takes

| Flag                | Sets                                             |
| ------------------- | ------------------------------------------------ |
| `--data-dir DIR`    | Both storage roots: `DIR/config` and `DIR/state` |
| `--config-dir DIR`  | The [config root](glossary.md#config-root), holding the text you edit       |
| `--state-dir DIR`   | The state root, holding what the server manages  |
| `--runtime-dir DIR` | Where the API socket goes                        |

They are global, so they read the same before or after a subcommand.
`tadoru config show --data-dir ./data` means what `tadoru --data-dir ./data config show`
means. [Install and run](install.md) says what each root holds and what the defaults are.

`--version` prints the version, and the commit of the build after it where the build knew it
([Install and run](install.md) says how). `--help` prints this, and `tadoru <command> --help` prints
one command's own.

## Which commands need the server stopped

| Command             | With the server running                                         |
| ------------------- | --------------------------------------------------------------- |
| `config validate`   | Works. The server checks the file, and it takes no lock         |
| `config show`       | Works. It reads the running configuration                       |
| `config apply`      | Works. The change goes to the server over its socket            |
| `config edit`       | Works. The same way, and it sends the [revision](glossary.md#revision) back             |
| `config rollback`   | Works. The same way                                             |
| `config recover-pending` | Refused. It needs the state root to itself                 |
| `accounts ...`      | Works. Each of them, reads and writes alike. Refused while a restore runs, and after one that stopped half-way |
| `audit`             | Needs it. The server reads the audit                            |
| `blocklist export`  | Works. It reads a file and takes no lock                        |
| `blocklist import`  | Works. The server imports the file, sent over its socket        |
| `blocklist status`  | Works. It reads what the server is serving                      |
| `blocklist refresh` | Works. The server makes the pass                                |
| `blocklist accept`  | Works. The same way                                             |
| `blocking disable`, `enable`, `status` | Needs it. The switch lives in the memory of the server |
| `regex-test`        | Works. Both forms read only, and neither takes a lock           |
| `zone tlsa`         | Works. It reads one certificate and no root                     |
| `zone list`         | Needs it. It lists the zones that the server runs               |
| `zone records`      | Needs it. It reads the records that the server serves           |
| `zone change`       | Needs it. The server changes the records of the zone            |
| `zone create`       | Needs it. The server makes the zone                             |
| `zone delete`       | Needs it. The server deletes the zone                           |
| `zone enable`       | Needs it. The server turns the zone on                          |
| `zone disable`      | Needs it. The server turns the zone off                         |
| `zone convert`      | Needs it. The server changes the kind of the zone               |
| `zone refresh`      | Needs it. The server refreshes the stub or secondary zone       |
| `zone catalog release` | Needs it. The server applies the plan of the catalog zone    |
| `zone export`       | Works. It asks the server for the zone at its head              |
| `zone checkpoint`   | Works. The server makes the checkpoint at once                  |
| `zone import`       | Works. The server imports the master file. `--merge` needs the server running |
| `zone freeze`       | Works. The server waits for the updates of the zone, then freezes it |
| `zone thaw`         | Works. The server reads the edit and thaws the zone             |
| `zone clock resume` | Works. The server resumes its [zone clock](glossary.md#zone-clock)                        |
| `zone signing show` | Works. It asks the server for the keys and the state of the signing |
| `zone signing override` | Works. The server ends the hold of the name, or the signing of its zone |
| `zone signing import` | Works. It sends the key to the server over its socket, or writes the key file with the server stopped |
| `zone signing on`   | Refused in this version, which cannot sign zones yet. A build that can sign asks the server |
| `zone signing off`  | Works. It asks the server over its socket. With the server stopped it is refused |
| `zone signing rollover` | Its `start` is refused in this version, which cannot sign zones yet. A build that can sign asks the server |
| `zone journal remake` | Refused. It writes the journal that the server holds         |
| `zone journal cut`  | Refused. It writes the journal that the server holds            |
| `zone journal settle-freeze` | Refused. It writes the journal and `state.sqlite`, which the server holds |
| `zone witness list` | Refused. It reads the part `serials` of `state.sqlite`, which the server writes, as a file that nothing changes |
| `zone witness accept`, `raise`, `reset` | Refused. They write `state.sqlite`, which the server holds |
| `cache show`        | Needs it. The cache is in the server's memory                   |
| `cache flush`       | Needs it, except `--all`, which then deletes the snapshot       |
| `acme rotate-account-key` | Refused. The server writes the ACME account itself       |
| `secret set`        | Works. The server writes the value, sent over its socket. It tries a password of the node first |
| `secret clear`      | Works. The server clears the secret                             |
| `secret list`       | Works. It asks the server over its socket, or reads the files with the server stopped |
| `tsig list`, `tsig add`, `tsig remove` | Works. The server lists, adds or removes the TSIG key, sent over its socket |
| `transfer identity` | Works. It asks the server over its socket, or reads the files with the server stopped. `--make` and `--replace` need the server running |
| `health`            | Needs it. It reads the running server over the socket           |
| `debug-bundle`      | Works. It then leaves out what only a running server knows |
| `dig`               | Works. It asks from its own process, and needs no server        |
| `backup`            | Works. With the lock where it is free, and live where it is not |
| `restore`           | Refused. It replaces what the server is reading                 |
| `rewrite`           | Refused. It replaces each state store that the server holds open |

Eleven commands need the server stopped. `config recover-pending` moves aside `pending-lists.toml`, which the
running server writes, so it takes the state root's lock. `restore` replaces the files the server is reading, so it
takes the state root's lock. `rewrite` replaces each state store with a copy of it, so it takes the
lock too. `acme rotate-account-key` writes the account key, which the
running server writes too. `zone journal
remake`, `zone journal cut` and `zone journal settle-freeze` write the journal of a zone and
`state.sqlite`, which the server holds. The four commands of `zone witness` read or write the
[serial witness](glossary.md#serial-witness), the part `serials` of `state.sqlite`, which the server writes at each change of a zone. Those four
and `zone journal settle-freeze` also refuse while the mark of a restore that did not finish
stands, as `zone export` does, and write nothing. `zone journal cut` and `zone journal remake` do
not look at the mark. `zone checkpoint`, `zone freeze` and `zone thaw` write them too. While the server runs, they
go to it over the socket, which does the checkpoint, the freeze or the thaw itself.

A `config` command asks the socket first. A configuration change writes files and flips
one pointer, and only one writer at a time can do that. A server that answers does the
work, and nobody there means the command does it itself under the lock. A socket it cannot
reach is refused rather than worked around.

An `accounts` command takes no lock of the state root. An account is a few statements in a
database, and the database is what orders them, so the command and the server can both write. The
last-administrator rule still holds, because the check and the change are one
transaction.

A restore can replace `state.sqlite`, so it keeps the `accounts` commands out while it runs. Each
command holds `auth.lock` in the state root shared, `list` included. A restore holds it exclusive,
behind `auth.gate`. That gate keeps a new command out while the restore waits for one that runs. A
`tadoru rewrite` of `state.sqlite` holds them the same way. A command that finds a restore or a
rewrite there refuses at once and reads and changes no account. Run it again when that has finished.
After a restore that stopped half-way, the commands refuse until the same archive runs again, or
until a run with `--replace-unfinished` replaces that restore with another archive.

What proves the command to a running server is the kernel. The uid on the other end of the
socket arrives with the connection, and a server accepts its own uid and root. There is no
token to make and no password to type, and the audit trail records the uid that asked, as
`uid:998`. Another user in the server's own group reaches the socket and gets nothing from this
path. They log in like any other client.

A refusal from `restore` says so and names the way in, which is to stop the server.

### The lock of the state root

The lock is `owner.lock`, an empty file in the state root. The process that owns the state root
holds an exclusive `flock` of it while it runs. The operating system lets it go when the process
ends, by a crash or a `kill -9` too, so nothing needs to be cleaned up. A second process that takes
the state root is refused at once, with the message of
[The command line refuses](troubleshooting.md#the-command-line-refuses).

Only a start of the server and `tadoru restore` make the file. Every other command that takes the
lock refuses a state root with no `owner.lock`, makes no file, and says that no server took this
state root yet. Start the server once, and run the command again.

With the server stopped, `tadoru backup` and each command that takes the lock also look for
`state.sqlite`, the state file that a start makes. They look before they make a directory and
before they read standard input. Five commands do not look: `tadoru restore`, `tadoru rewrite`,
`tadoru secret`, `tadoru zone export` and `tadoru zone witness list`. Neither does `tadoru transfer
identity`, which takes the lock as `tadoru secret` does. Where the file is not there,
the command refuses, makes no directory and no file, and says that no server made it yet. Where
the marker `state.sqlite.aside` of a cut-short publication stands, it says to start the server to
finish it. `tadoru restore` takes a state root with no state file, and the next start makes the
file.

A state root that holds `owner.sqlite`, the lock of an older build, is refused by the start and by
every command that takes the lock, and nothing changes. An older build does not see the lock of this
one. Stop each process of the older build, and delete `owner.sqlite` with every process stopped. Do
not delete or replace `owner.lock` while a process can run: a new file under the name is another
lock. Keep the state root on local storage. A network volume may not lock a file, and the take then
refuses with that reason.

## `tadoru config`

```bash
# Check a file and change nothing. No lock, so this works any time. A running server checks
# server.toml and node.toml as it would apply them.
tadoru config validate ./data/config/server.toml
tadoru config validate ./data/config/server.toml --json
# Read the file alone, whatever runs: a file for another node.
tadoru config validate --alone ./other-node/node.toml

# Print the running configuration, or one setting of it. No lock either.
tadoru config show
tadoru config show server.max_retries --json
# A key of a table by its dotted name, and the table whole, which --json writes as an object.
tadoru config show server.zones.default_ttl
tadoru config show server.zones --json

# Submit a file as a change, from a path or from standard input.
tadoru config apply ./server.toml
cat server.toml | tadoru config apply - --as-file server.toml

# Open a file in $EDITOR, check what you save, and submit it.
tadoru config edit server.toml
# A name that the config root skips, such as notes~ or .notes, is refused by both.

# Run an older revision's configuration again, as a new revision.
tadoru config rollback 4

# With the server stopped: set aside a record of owed lists that does not read.
tadoru config recover-pending
```

| Command               | Argument                 | Options             |
| --------------------- | ------------------------ | ------------------- |
| `validate <file>`     | A path or a name         | `--json`, `--alone` |
| `show [setting]`      | `<file>.<setting>`       | `--json`            |
| `apply <file>`        | A path, or `-` for stdin | `--as-file NAME`    |
| `edit <file>`         | A file name              |                     |
| `rollback <revision>` | A revision number        |                     |
| `recover-pending`     |                          |                     |

`validate` takes a path or a config file's name. A relative path that is not in the current
directory is read from the config root. So `tadoru config validate server.toml` means what
`tadoru config edit server.toml` means, and `tadoru config validate zones/home-arpa` works
from anywhere. The answer names the file it read, so there is no doubt about which one was
checked.

A zone is two files, so `validate` takes the zone's directory and reads both:
`tadoru config validate zones/home-arpa`. Either file alone is refused, because the records
cannot be read without the name that `zone.toml` declares.

With a server running, `validate` sends `server.toml`, `node.toml`, `blocking.toml` or
`clients.toml` to the server's dry run. The routes are `POST /api/server/check`, `POST
/api/node/check`, `POST /api/blocking/check` or `POST /api/clients/check`, in [API
Reference](api.md). The server checks the file as it would check `config apply` of the same file,
against the configuration that runs, and changes nothing. So it finds what the file alone cannot
show, for example a forward that points at this node. The answer says that the server checked it,
and against which revision:

```
./new/node.toml: valid. The running server checked it against revision 41
Applied, these wait for a restart: udp_workers
The check binds no listener, so a port in use, or a port that the server may not take, is refused only when the change is applied
```

- "runs this already" means that applying the file makes no revision.
- "wait for a restart" names the settings that apply only after the server restarts.
- "This answer is provisional" means that a zone owes the result of a change of its records. The
  server settles that first when you apply, and that can change the answer either way.
- The check never binds a listener, so a port in use passes here and `config apply` refuses it.
  The answer says so for `server.toml` and `node.toml`, the two files that name listeners.
- At most four checks wait for the server at once. Past that, the server answers that it is busy,
  and `validate` says that the running server did not check the file. A save keeps at least four
  places, so `config apply` still goes through. Run `validate` again in a moment.

With the server stopped, `config apply` and `config edit` check the forwarders of `server.toml`
against proxy settings. Those are the proxy settings of the `node.toml` of the active configuration,
not of the config root. That is the `node.toml` that the write pairs the file with. So an encrypted
forwarder with no addresses passes where the active configuration sends the forwarders through a
SOCKS5 proxy. An active configuration whose `node.toml` is gone, or differs from what was recorded
for it, is refused. `validate` takes no lock. So with no server to ask, and with `--alone`, it
checks the file alone. It leaves the routes of the forwarders to the write. With no server to ask,
it says so on the line after `valid`. With a server running, `config apply` and `config edit` leave
that check to the server, which makes it under the lock of its write.

A refusal of the server is a failure, with the file, the setting and the line. Where the server
names its own copy of the file, the message names the file that you passed instead. A server that
will not check now, for example one that is stopping or busy, is a failure too. The answer says `The
running server did not check` the file, because nothing checked it.

A server that does not let your user check is not a refusal of the file. The socket admits the
server's own user and root. For any other user the file is read alone, and the answer says that the
server did not let this user check.

The file is read alone, as with no server installed, when no server answers on the socket. It is
also read alone when the socket cannot be reached. The same holds when the server takes the request
and closes it, or gives no answer in 40 seconds. A server from before the dry run, an old process
during an upgrade, has no dry run of the file. Then the file is read alone too. A server without the
dry run of `blocking.toml` reads that file alone in the same way. A file other than these four, such
as `zone.toml`, is always read alone. So is every file with `--alone`. Use it for a file of another
node, which the configuration of this server must not decide. Use it also for a check of the file
without the running server. The answer then says `valid. Read alone, because` and the reason. The
exit code does not depend on who checked the file. It is 0 for a pass, and 1 for a refusal or a file
that nothing checked.

`--json` prints one object. `checked_by` is `server` or `file`. A pass of the server holds the
answer of the dry run: `revision`, `unchanged`, `waits_for_restart`, `results_owed` and
`warnings`, with `listeners_bound: false`. `warnings` lists what the file holds that an operator wants
to know, such as a rule of transfers that holds every address of IPv4. The text output does not show
it yet. A refusal of the server holds `valid: false`, `status`, `type`,
`problem` and `results_owed`. A server that did not check the file gives `checked: false` in place
of `valid`, with `status`, `type` and `problem`. A file read alone holds `read_alone`, the reason.

`validate` reads a zone alone. A zone can also hold dynamic updates in its journal in the state
root, and `validate` does not read that journal. The server checks each zone with the updates of its
journal when you apply the change, and a change that it refuses writes nothing. So `config apply`
can still refuse an edit that `validate` passes. An example is an MX record at a name that an update
made an alias.

The name decides how a file is read, so a copy has to keep it. `server.toml` works, and
`server.toml.new` is refused with a message naming the files this build checks. A refusal
rather than a pass, because a pipeline reading "valid" from a file nothing looked at is
worse than no check at all.

`apply` from standard input needs `--as-file`, because there is no name to read. A file that you
pass to `apply` or `validate` and that is not there is refused before anything goes to the server.

`apply` and `edit` of `blocking.toml` or `clients.toml` work with the server running or stopped.
With a server running, they go over its socket (`PUT /api/blocking` or `PUT /api/clients`). A
configuration that does not hold one of the two files reads it as empty, because an absent file
means every default. So `edit` opens empty text, and the first save that writes something adds
the file. `apply` adds it too. A zone file is refused while the server runs. Stop the server to
change it.

`edit` keeps your text when the save fails: the server refused the file, or the server did not
answer. The message gives the reason, then the way back, and then the copy on its last line. The
way back names the root flags that you gave, such as `--runtime-dir`, and quotes a path that
holds a space:

```
To send it again, fix the copy and run: tadoru config apply /run/tadoru/edit-4242-1761480000-0-clients.toml --as-file clients.toml
A new `tadoru config edit clients.toml` opens the text that runs, and not this copy
what you typed is at /run/tadoru/edit-4242-1761480000-0-clients.toml
```

Where a change landed while you typed, the server refuses the save. `apply` of the copy is not the
way back, because it replaces that change. The message says to run `tadoru config edit` again and to
carry your change over from the copy:

```
The configuration changed while you typed. Run `tadoru config edit clients.toml` again, and carry your change over from the copy
what you typed is at /run/tadoru/edit-4242-1761480000-0-clients.toml
```

A refused change is checked again when you send it again. So fix what refused it first. That can be
the text, or the machine, such as a port in use or a certificate file that is not there yet. A
change that landed is not applied twice: the same text sent again prints that the file is unchanged.

`rollback` writes the old content as a new revision rather than moving a pointer
backwards. The history keeps going forwards, so it loses nothing about which revision ran.
It is also the way out of a damaged generation, which
[Troubleshooting](troubleshooting.md) covers.

`recover-pending` moves the record of owed lists, `pending-lists.toml` in the state root, to
`pending-lists.toml.set-aside-<time>`, in UTC, and changes nothing else. Run it with the server
stopped, then start the server.

It is the way out of a record that does not read. A save of a list that is not text, with a change
of `blocking.toml` that takes its source away, is applied as two changes. The server records the
list in `pending-lists.toml` before the first, so a stop between the two does not lose it. Where
that record is damaged, larger than 4 MiB, or of another history, the server applies no edit of a
file and says so. After `recover-pending`, the list is a file that no source names. It enters once a
path source names it. The next change from the API or the command line writes the running list over
it and keeps its bytes in `overwritten/`. An edit of another file leaves it alone.

A rollback keeps the serial of each zone going forward, so that a secondary takes the zone that it
puts back. It counts from the last serial that the apex served under any zone id, which the serial
witness holds, and from each serial that the apex serves now, under any zone id.
The served serials are these:

- the serial of each zone at the apex in the running server, a stopped zone with the SOA of its
  files
- the serial of the files of each zone of the running revision at the apex
- for a dynamic zone, the serial after the last whole update in its journal. This applies where the
  running revision marks that journal and does not list the zone as unmarked

Take the case where one of them is ahead of the serial witness and the old `records.zone` of the
zone has a serial behind it. There the rollback writes the next serial by the `serial` scheme of the
zone into the SOA line of that file. It counts from the served serial that is ahead of the others.
Where the serial witness is ahead of each, or equal, the rollback keeps the serial of the old
revision. The revision then moves it past the serial witness as it serves the zone, once, with no
change of a record. A serial that is the same as the served one moves too, where the records differ.
The rest of the file stays as the old revision wrote it. Where an `$INCLUDE` line splits the file,
the rollback writes the whole zone into `records.zone`, and the log has a warning. The file that the
line named stays, and nothing reads it. A `records.zone` that ends in a backslash that escapes
nothing is written whole too, with the same records and without the backslash. A `records.zone` with
a backslash right before a CRLF line end keeps its layout. The rollback writes each such backslash
as `\013`, so the word keeps the CR and the warning goes.

A zone that the running revision does not hold, such as one deleted since, counts from the serial
witness of its apex. The witness still holds the serials that the zone served. A zone whose name
changed since counts from the name that the old revision gives it: the serials of the other name do
not count.

A serial never refuses a rollback. Where no serial can be chosen, the rollback lands, and the zone
stops. It answers SERVFAIL for every name with the reason `witness`, and the health report names it.
That happens where no serial is ahead of every serial that the apex served or serves now. It happens
also where the file with the new serial passes the size bound of one file or of the whole
configuration. It happens where the file cannot take the serial, too. A restart lifts the stop: the
start judges the zone against the serial witness alone, and moves its serial past it.

A rollback with the server stopped counts from what the zone serves now alone: from the files and
the marked journal of the running revision. Where it cannot choose a serial, it keeps the serial of
the old revision with a warning in the log. The zone does not stop. The next start judges the zone
against the serial witness, and moves its serial past it.

The start cannot move the serial of a zone that the rollback lists as unmarked, such as one whose
first dynamic updates came after the last revision. For such a zone the rollback reads the serial
witness, without a change of it, and moves the serial past it. A frozen zone waits for its thaw
instead. The rollback prints a line for each serial that it moves, such as `zone lab-test: the serial
in records.zone goes from 1 to 3, past the serials that the zone served`. A zone that is off at the
rollback is judged later, by the command that turns it on.

Where such a zone needs the serial witness and the witness does not read, the rollback is refused,
and nothing changes. The reason starts with `the serial witness does not read`, and names the way
out. For a witness of an older build or a damaged one:

1. Start the server once, which brings the witness forward or makes it again. It does so also where
   the server ends at that start because the running revision is damaged.
2. Stop the server.
3. Where the witness was damaged, the new one has a lost history and no row. If the running revision
   reads, give the zone its row now. If no secondary holds a serial ahead of the one that the zone
   serves, run `tadoru zone witness accept`. If one can, run `tadoru zone witness raise <APEX>
   <SERIAL>` with the highest serial that a secondary holds.
4. Run the rollback again.
5. If the running revision did not read at step 3, run the `raise` now, with the same serial. Then
   run `tadoru zone checkpoint <zone-id>`, and start the server.

With a lost history and no row for the zone, the rollback has nothing to judge its serial by, and
the next start stops the zone with `witness-history-lost`.

It reaches the ten revisions before the one running now. Their content stays on disk, and each
change deletes what is older than that. The history is longer than the content, because the audit
row for a change outlives its files. `GET /api/revisions` lists the history. `GET
/api/revisions/N/difference` says what a rollback to revision N changes. A rollback to a revision
whose content is gone is refused with the name of the missing directory.

A rollback that changes a stub zone which holds the journal of a primary zone, or turns it into a
primary, is refused. This holds whether or not that journal ends in a freeze. The refusal says `this
stub holds the journal of a primary zone, and this rollback changes it`. A rollback that removes the
stub, or leaves it as it is, goes through. Delete the stub with `tadoru zone delete` while the
server runs. Or, with the server stopped, roll back first to a revision that does not hold the stub.
Then roll back: the rollback makes the zone again.

A damaged `zone.toml` of the running revision does not stop such a rollback for a primary zone. The
rollback learns from the records of the kept revisions that the zone is a primary, and the journal
of the zone stays. Where nothing tells whether the zone is a primary or a stub, the rollback is
refused, and the refusal names the ways out, as [A rollback that is
refused](troubleshooting.md#a-rollback-that-is-refused) says.

A rollback that makes a primary zone again over a journal that ends in a freeze goes through, with
the server running or stopped, as a command that makes a zone does. The primary is published
frozen. Its files do not come back to the configuration root, so write them in `zones/<zone-id>/`,
then run `tadoru zone thaw <zone-id>`. Until that directory is there, every new zone directory
waits, and a command that makes a zone is refused, as [A zone that answers SERVFAIL, or takes no
update](troubleshooting.md#a-zone-that-answers-servfail-or-takes-no-update) says. That check looks
for the directory alone, so an empty `zones/<zone-id>/` ends the wait, and the thaw still needs the
files. The serial witness can hold such a zone back at the start. Where it waits for `tadoru zone
thaw <zone-id> --serial-bump`, the zone stays frozen, and its files still wait. Where its serial has
no room left, the zone is stopped with the way out, and its files come back to the configuration
root.

While the server runs, each run of `rollback` sends one random `Idempotency-Key` of its own, and no
message shows it. The command sends the same rollback again, with the same key, where the answer is
lost. It does so also where the server answers `503`, except `503 stopping`, and where it answers
`500`. It tries four times at most, a second apart. The server answers a try after one that landed
with the answer of that one, so one run makes one rollback at most. A try after one that was refused
gets the reason of the first, from a `409` with the type `/problems/already-refused`. Where no try
settles, the command says that the rollback can have landed, and `GET /api/revisions` shows whether
it did. It says the same, and stops at once, in two cases after a try whose answer was lost. The
server stops, or it names a change that it has not settled. That try can have landed. A new run has
a new key, so where the first run landed, a new run makes a second revision with the same content.

`apply` means "make this file the configuration", whatever is current, so a change that landed since
you read the file is replaced. `edit` is the stricter one. It sends the revision it started from,
and a change that arrived while you were typing is refused with the revision that moved. Your typing
is kept, and the message says where.

Nothing here writes a configuration file by itself. Every change goes through the same
write path the API uses, which is what keeps one writer, one audit log and one sequence of
revisions.

## `tadoru accounts`

An account is not configuration, so these are commands rather than settings in a file.
[Accounts](accounts.md) has the roles and the rules about names and passwords.
These commands work on a state root that a start of the server made. On a new data directory,
start the server once, then add accounts.

```bash
# Who has an account, with the role and the groups of each.
tadoru accounts list

# Make one. The password comes from a file, not an argument.
tadoru accounts add alice --role admin --password-file ./passphrase
tadoru accounts add bob --role viewer --display "Bob Smith"

# Change a role, set a password, remove an account.
tadoru accounts role alice operator
tadoru accounts password alice --password-file ./passphrase
tadoru accounts remove alice

# Turn an account off, and on again.
tadoru accounts disable bob
tadoru accounts enable bob

# Take the second factor of an account away, for a person whose phone is lost.
tadoru accounts totp-off bob
```

| Command              | Argument | Options                                              |
| -------------------- | -------- | ---------------------------------------------------- |
| `list`               |          |                                                      |
| `add <name>`         | A name   | `--role ROLE`, `--password-file PATH`, `--display S` |
| `role <name> <role>` | Both     |                                                      |
| `password <name>`    | A name   | `--password-file PATH`                               |
| `disable <name>`     | A name   |                                                      |
| `enable <name>`      | A name   |                                                      |
| `totp-off <name>`    | A name   |                                                      |
| `totp-off --all`     |          |                                                      |
| `remove <name>`      | A name   |                                                      |

`ROLE` is `admin`, `operator`, `viewer` or `limited`. The list shows the role of each account and, after `in`, each
group that it is in with the role of the group. It says `off` for an account that is off. A group can have rights too, which the list does not show:
`GET /api/accounts/{account}/rights` does. The API changes the groups and the rights, and these commands do not.

A password comes from a file rather than an argument, because an argument is in the process
list and in the shell's history. `add` without one makes an account that cannot log in
until somebody sets a password.

Each of them works while the server runs, except `totp-off --all`. The API does the same over HTTP, for a browser or a
script that has a token. In this build, `totp-off` has no route, so it works on the host alone.

`accounts password` sets a password without the one being replaced, which is what makes it
the recovery path. Over the API, changing your own password takes the current one. Either way,
the sessions and the API tokens of the account end, and the line of the command says how many
tokens ended.

`accounts disable` ends the sessions of the account, and its API tokens rest. `accounts enable` turns it
on again, and its tokens work again at once. The line of each command says how many sessions ended or
how many tokens work again. If these tokens wait for a login at a login provider, the line says that they work
while such a login counts. If the account already is off or on, the line says so, nothing changes, and
the exit code is 0. The last administrator who can log in cannot be turned off, and the exit code is then 1.
[Turn an account off](accounts.md#turn-an-account-off) says what to do after a leak.

`accounts totp-off <name>` takes the second factor and the recovery codes of the account away and ends its sessions.
Its API tokens stay. If the account has no second factor, the line says so, nothing changes, and the exit code is 0.
`accounts totp-off --all` does it for every account, and then removes the key that seals the second factors. It needs
the server stopped. Run it as the user of the server, as in `sudo -u tadoru tadoru accounts totp-off --all`. If
the user that runs it cannot remove the key, it refuses and changes nothing. That holds for root too. It first says how
many accounts have a second factor or a recovery code.

A backup that started with the server stopped holds the state root, so the command refuses at once. Run it again after
that backup. For a backup that started beside a running server, the command waits.

If a step fails, the exit code is 1, and the line says what is done and what stays. If the line names a fault, correct
that. Then run the command again, and it ends the work.
[Take a second factor away](accounts.md#take-a-second-factor-away) says when to use each.

## `tadoru audit`

The audit says who changed what, when and from where. This command prints it from a running server, the last
written entry first. After a change of the clock, two times can stand out of order. Run it as root or as the user of the server, as in `sudo -u tadoru tadoru audit`.

```bash
# The last seven days.
tadoru audit

# What one account did in the last 30 days.
tadoru audit --since 30d --actor alice

# Each entry as one line of JSON, for a script.
tadoru audit --since 12h --json
```

| Option         | Default | What it does                                                                        |
| -------------- | ------- | ----------------------------------------------------------------------------------- |
| `--since TIME` | `7d`    | How far back. A number and a unit: `s`, `m`, `h` or `d`                               |
| `--actor NAME` |         | The entries of one account: its name at the time of the entry, or its identifier     |
| `--json`       |         | Each entry as one line of JSON, with the fields of `GET /api/audit`                   |

A line gives the time in UTC, the account, its address, how it came in, the action, and what it touched:

```
2026-12-27 09:14:03 UTC  alice from 192.0.2.7 (session)  cache-flush all
```

An entry that failed ends with `[failed: ...]` and the reason. An override of the signing can end with `[unknown]`.
It ended, and nothing says how.

The command also shows the entries of the accounts and the sessions, which an administrator alone reads in the console.
It leaves out the changes of records and keys that the server made for a machine or for itself, such as a dynamic update. `GET /api/audit` gives those
with `machines=true`. It asks over the socket, and the two users that the socket takes can open the state file themselves.

## `tadoru blocklist`

Your own allowed and blocked names, as a plain file of names.
[Blocking](blocking.md) says what those names do and how a published list fits beside
them.

```bash
# Read a file of names into your own entries, as one change.
tadoru blocklist import allow ./allowlist.txt
tadoru blocklist import block ./blocklist.txt

# Read a blocker regex list into your pattern rules.
tadoru blocklist import regex ./regex.list

# Read from a pipe instead of a file.
grep -v '^#' ./old-allow-list.txt | tadoru blocklist import allow -

# Write your entries out, one name per line, sorted.
tadoru blocklist export allow > allowlist.txt
tadoru blocklist export block > blocklist.txt
```

| Command                 | Arguments                                      | Options          |
| ----------------------- | ---------------------------------------------- | ---------------- |
| `import <which> <file>` | `allow`, `block` or `regex`, and a path or `-` |                  |
| `export <which>`        | `allow` or `block`                             |                  |
| `blocklist status`      | A list id, or none for all of them             |                  |
| `blocklist refresh`     | A list id                                      |                  |
| `blocklist accept`      | A list id                                      | `--checksum HEX` |

The other three are about the published lists rather than your own entries:

```bash
# What every list is doing: what it serves, when it was read, and why a body was refused.
tadoru blocklist status
tadoru blocklist status hagezi-pro

# Read one list now, whatever its interval says.
tadoru blocklist refresh hagezi-pro

# Serve the body the continuity gate refused, named by the checksum status shows.
tadoru blocklist accept hagezi-pro --checksum 8f14e45fceea167a5a36dedd4bea2543474d7b1a5bfe6d3f6b2f1a3d7ba7f9c1
```

All three work while the server runs. They ask it over its socket, the same way `tadoru config
apply` does. They need no token on the machine itself. With the server stopped they take the state
root's lock and do the work themselves. For `status` that means reading what the server wrote last.
For the other two it means fetching the list here and now. A list with a `path` is read from the
running revision, as the server reads it, not from the config root. Where you edited the file or
`blocking.toml` by hand while the server was stopped, `refresh` says that the edit waits for the
next start. Before the first start no revision runs, so `refresh` of a list with a `path` is
refused: start the server once. With the server stopped, `refresh` fetches through the outbound
proxy of the running revision, with the password in `secrets/node/`, as the server does. It never
fetches direct where the proxy fails.

`status` prints a block per list. The block says where the list reads from, its action, what it is
serving, and when the body arrived. It also says what the last pass did, how often it is read, and
the problem where there is one. A refused body is printed with the command that accepts it, so you
can copy the line. The action is `block` or `allow`, and the count of rules beside `serving` counts
the rules of that action. So for a list that blocks, which is every list today, the `@@` lines of
the list are not in it.

`refresh` does not change when the list is next read on its own. It is an extra read, not a
new schedule. One pass runs at a time, so a refresh asked for while the server is reading its
lists is refused and says so.

`accept` passes the continuity gate and nothing else. [Blocking](blocking.md) says which
gate refuses what, and which setting changes it. The checksum is required: it names one body
rather than "whatever arrives next", so this cannot become a habit that turns the gate off. If
the list refused a different body while you were reading, the answer says which one it holds
now.

An import adds. It never takes a name away, so running the same file twice changes nothing
the second time and says so. To remove a name, edit `blocking.toml`.

An import is all or nothing. One line that is not a name refuses the whole file, and the
message names the line and says what is wrong with it. Half an allow list is worse than
none, because you would believe the file landed.

Three shapes of line are read: a bare name, `*.name`, and a hosts line whose address is
`0.0.0.0`, `127.0.0.1` or `::1`. A hosts line naming several names imports all of them. A
comment and a blank line are skipped. A hosts line to any other address is skipped, because
that is somebody's real mapping and not a rule. An Adblock Plus rule such as
`||ads.example.com^` is refused, because this build does not read that syntax yet.

Each list holds 10,000 entries, and one file of names holds 4 mebibytes. An import that would
pass either says so and writes nothing.

`import regex` reads a blocker regex list into your pattern rules instead. Each line becomes
one rule: the pattern, then the `;querytype=`, `;reply=` and `;invert` modifiers. A blank line
and a `#` comment are skipped. One revision carries 200 pattern rules.

`;reply=NXDOMAIN` and `;reply=NODATA` become that rule's answer. `;reply=IP` answers the
address `block_v4` or `block_v6` holds, and the import refuses the file where `blocking.toml`
names neither. A negated query type such as `;querytype=!A` is refused, because no rule here
says "every type except this one". Any other `;reply=` value is refused, and so is any other
modifier. A refusal names the line, and nothing is imported.

A query type this build does not name by word is refused as well. Write the number form, such
as `;querytype=TYPE18` for AFSDB. A common blocker's `;querytype=OTHER` has no form here, because it is
a class of query rather than a type.

An import adds a rule the file does not hold yet. The pattern, the action, the query types, the
groups, `invert` and the answer together decide whether two rules are one rule. So a rule you
wrote for one group stays, and the imported rule covers every group beside it.

With the server stopped, an import needs `blocking.toml` in the config root to be what the
configuration holds. They differ after an edit nobody applied, and the refusal names the revision
and says to run `tadoru config apply blocking.toml` first. Applying your edit and then importing is
two changes, and both are in the audit trail.

### An import while the server runs

Where a server answers on the socket of the runtime directory, the import goes to it, as `POST
/api/blocking/import`. The socket of `--runtime-dir` chooses the server, whatever `--config-dir` and
`--state-dir` say. Those two choose where an import with no server writes. The command reads the
file first, with the same reader, so a bad line is refused with the same words and nothing is sent.
The server reads `blocking.toml` of the revision that runs, not the file in the config root. The
change lands as one revision with the uid of the command in its audit row. On its socket the server
takes the word of root and of the user that it runs as, and of no other user.

Each run makes one random `Idempotency-Key`. Where an answer is lost, or is a 503 or a 500 that
settles nothing, the command sends the import again. It uses the same key and the same bytes. It
tries at most four times, the first included, a second or more apart. A wait past 40 seconds for an
answer counts as a lost answer. It waits what `Retry-After` asks for, up to 10 seconds, and stops
where the server asks for more. A try after one that landed gets the answer of that one, so one run
makes one revision. The line then says that a try whose answer was lost made it, and gives no count,
because the server keeps none. The server keeps the key in its [ledger](glossary.md#ledger), in its
state root. So this holds across a restart of the same server over the same roots. A server over
other roots at the same socket never saw the first try, and takes the import as a new one.

The key makes a record of each import. So a file that adds nothing still makes a revision of its
own, with the same `blocking.toml`, and the line says so:

```
revision 12 records this import: every one of the 3 names were already in the block list, so the entries did not change
```

Where no answer settles the run, the command says that the import can have landed. It then reads
what runs over the same socket. It says how many of the names of the file the running revision
holds, and names any command that an answer named. What runs now is not what the run did: another
change can have added or taken out the same names. The message ends with the command to run again.
The command has each root of this run, `--config-dir`, `--state-dir` and `--runtime-dir`, and the
file, each as an absolute path. So a run again works from any directory and reaches the same
installation. This holds also where the server stopped meanwhile and the run again takes the path
with no server. A run again is safe: an import only adds, and where nothing is missing it makes one
more revision. A refusal that the server keeps under the key, such as a bad line or a list past its
bound, says that nothing was imported.

An export writes your entries and nothing from a published source. The names in a source belong to
that source. A copy of two million of them is somebody else's list with the provenance stripped off.
A note beside an entry is written as a `#` comment above the name, so you keep it and read it. It
goes nowhere on the way back in, because a comment is a comment.

`export` reads the file in the config root, so it works while the server runs.

## `tadoru regex-test`

Say what a pattern does, before you write it or after it is running.

```bash
# Does this pattern block these names?
tadoru regex-test '^ad[sx]?[0-9]*\.' ads.example.com img.example.com

# The same pattern as an inverted rule, which blocks the names it does not match.
tadoru regex-test --invert '^school\.' school.example.com ads.example.com

# What do the rules of the running configuration say about a name?
tadoru regex-test --running www.example.com

# Ask as another query type. A rule that names types applies to those and no other.
tadoru regex-test --running --type AAAA www.example.com
```

| Argument or option | Means                                                            |
| ------------------ | ---------------------------------------------------------------- |
| `WORD ...`         | A pattern and then the names, or only the names with `--running` |
| `--running`        | Ask the pattern rules of the running revision                    |
| `--type TYPE`      | The query type to ask as, `A` by default                         |
| `--invert`         | Read the pattern as an inverted rule. Not with `--running`       |

Both forms are read-only. They write nothing, they take no lock, and neither is a change. A
server that is running changes none of that, so both answer at any time.

The first form reads no file at all, not even `bootstrap.toml`. It compiles the pattern as a
block rule. Each name then goes through the same matcher a query goes through. So a pattern
this refuses is a pattern `blocking.toml` refuses.

`--invert` shows the hazard. An inverted rule fires for every name the pattern does not match.
An inverted block rule therefore blocks the whole internet apart from what it matches. Nothing
refuses such a rule, and this is how you see what one does before it is running.

The second form reads the running revision and answers per group. A rule can name groups, and
a group can hold rules no other group holds. The answer names the rule that matches, the group,
and the answer that rule carries for the query type you asked as. A group that sets
`blocking = false` tests nothing, and the answer says so instead of naming a rule.

Right after you adopt a change, this reports the new revision. The server can answer a query from
the one before it for a moment longer, because this reads the pointer rather than the server.

The second form tests the pattern rules and no name rule, so it is not the whole decision. Your
block list and the published lists are read first, and a name one of them blocks keeps that
answer rather than the rule's. A name marked `no pattern rule matches` can still be blocked by
one of them. An allow rule that matches cancels a block from either. The kill switch and a
`bypass` client cancel a block as well, and this applies neither.

A query type is a word such as `A` or `AAAA`. For a type this build does not name by word, write
the number form, such as `TYPE18`. An unknown word is refused and the message names the number form.

[Blocking](blocking.md) says where a pattern sits in the order, and why an inverted rule is
the one to look at first.

## `tadoru zone`

Use `tadoru zone` to do these things:

- print a record that a tool computes;
- list the zones of the running server, and print the records of one;
- make a zone in the running server, delete one, or turn one on or off;
- make a catalog zone, and release the plan of a secondary catalog zone that waits for you;
- take a zone out of the configuration as one master file, and put one in;
- write the updates of a zone into its files;
- freeze a zone for a hand edit, and thaw it;
- make the journal of a zone again, and state whether a zone was frozen;
- read and write the serial witness;
- resume the zone clock.

`zone tlsa` prints the TLSA record that matches a certificate. A DANE client compares the
certificate that a TLS server shows with this record. A wrong hash makes it refuse the server. So
the command takes the hash from the certificate itself.

```bash
tadoru zone tlsa /etc/tadoru/certificate.pem --name dns.home.arpa
# _443._tcp.dns.home.arpa. IN TLSA 3 1 1 DD6D23ED338B24A325764C9639D762089DC276A9E83FEF2D74E9042BCADA9A77
tadoru zone tlsa certificate.pem --port 853
# _853._tcp IN TLSA 3 1 1 DD6D23ED...
```

| Command       | Argument                                         | Options                                                                  |
| ------------- | ------------------------------------------------ | ------------------------------------------------------------------------ |
| `zone tlsa`   | A PEM certificate file                           | `--usage`, `--selector`, `--matching`, `--port`, `--protocol`, `--name` |
| `zone list`   | none                                             | `--json`                                                                 |
| `zone records` | A zone, by its directory under `zones/`         | `--json`                                                                 |
| `zone change` | A zone, by its directory under `zones/`          | `--add`, `--remove`, `--off`, `--on`, `--ttl`, `--replace`, `--comment`, `--no-comment`, `--expires`, `--no-expires` |
| `zone create` | The id of the new zone, its directory under `zones/` | `--name`, `--kind`, `--name-server`, `--address`, `--primary`, `--primary-pin`, `--primary-client-certificate`, `--member-name` |
| `zone delete` | A zone, by its directory under `zones/`          | none                                                                     |
| `zone enable` | A zone, by its directory under `zones/`          | none                                                                     |
| `zone disable` | A zone, by its directory under `zones/`         | none                                                                     |
| `zone convert` | A zone, by its directory under `zones/`        | `--kind`, `--name-server`, `--address`, `--serial`, `--primary`, `--server`, `--id`, `--check` |
| `zone refresh` | A stub or secondary zone, by its directory under `zones/` | `--full`                                                  |
| `zone catalog release` | A secondary catalog zone, by its directory under `zones/` | `--digest`                                        |
| `zone export` | A zone, by its directory under `zones/`          | none                                                                     |
| `zone import` | A zone, and a master file or `-` for standard input | `--name`, `--serial`, `--replace`, `--merge`, `--replace-sets`        |
| `zone checkpoint` | A zone, by its directory under `zones/`      | none                                                                     |
| `zone freeze` | A zone, by its directory under `zones/`          | none                                                                     |
| `zone thaw`   | A zone, by its directory under `zones/`          | `--serial-bump`                                                          |
| `zone signing show` | A zone, by its directory under `zones/`    | `--json`                                                                 |
| `zone signing override` | An apex                                    | `--serve`, `--leave` or `--delete-zone`, and `--confirm`                 |
| `zone signing import` | A zone, by its directory under `zones/`  | `--key-file` and `--algorithm`                                           |
| `zone signing on` | A zone, by its directory under `zones/`      | `--new-key`, `--algorithm`, `--denial`, `--signature-days` and `--old-ds-is-gone` |
| `zone signing off` | A zone, by its directory under `zones/`     | none                                                                     |
| `zone signing rollover start` | A zone, by its directory under `zones/` | `--role`                                                      |
| `zone signing rollover finish` | A zone, by its directory under `zones/` | `--again`                                                    |
| `zone signing rollover cancel` | A zone, by its directory under `zones/` | `--again`                                                    |
| `zone signing rollover confirm` | A zone, by its directory under `zones/` | `--server` or `--parent`, and `--confirm`                   |
| `zone journal remake` | A zone, by its directory under `zones/`  | none                                                                     |
| `zone journal cut` | A zone, by its directory under `zones/`     | `--at`                                                                   |
| `zone journal settle-freeze` | A zone, by its directory under `zones/` | `--not-frozen` or `--frozen-at`                                  |
| `zone witness list` | none                                           | none                                                                     |
| `zone witness accept` | none                                         | `--max-expire`                                                           |
| `zone witness raise` | An apex, and a serial                         | `--max-expire`, `--old-serials`                                          |
| `zone witness reset` | An apex                                       | none                                                                     |
| `zone clock resume` | none                                           | none                                                                     |

| Option       | Default    | Values                                                     |
| ------------ | ---------- | ---------------------------------------------------------- |
| `--usage`    | `dane-ee`  | `pkix-ta`, `pkix-ee`, `dane-ta`, `dane-ee`                 |
| `--selector` | `spki`     | `cert`, the whole certificate, or `spki`, its public key   |
| `--matching` | `sha2-256` | `full`, `sha2-256`, `sha2-512`                             |
| `--port`     | `443`      | The port of the service                                    |
| `--protocol` | `tcp`      | `tcp`, `udp`, `sctp`                                       |
| `--name`     | none       | The host name. Without it the line starts with `_443._tcp` |

The command reads the first certificate of the file and prints one line. Paste it into the
`records.zone` of the zone that holds the name. Without `--name`, the owner is the two labels of the
port, which the zone file completes with its own name. The defaults, `3 1 1`, name the public key of
the server's own certificate. A certificate that renews with the same key keeps the record valid.
One that renews with a new key needs a new record beside the old one. The new certificate serves
only after a client's cached TLSA set has expired. Wait the lifetime of the set before you switch,
then delete the old record (RFC 7671 section 8.1). The command hashes the first certificate of the
file. For `dane-ta` or `pkix-ta`, give the file of the issuing certificate. The command takes no
lock and reads no root, so it works with or without a server.

`zone export` prints a zone as one master file. BIND reads the text, and so does `zone import`. A
record with a refresh time ends its line with its `;refreshed=` mark, which another server reads as
a comment. Each record keeps its comment at the end of its line ([The comment of a
record](zones.md#the-comment-of-a-record)). A zone with ANAME records prints them too, and the
command names them on standard error, because this server alone reads those lines.

Run `zone export` as the user of the server or as root. It asks the server over its socket, or it
takes the lock of the state root and reads `state.sqlite`. Each of them is the server's alone:

```
sudo -u tadoru tadoru zone export home-arpa > home.arpa.zone
```

With the server stopped, the command takes the lock of the state root and prints the zone at its
head. That is the files with the updates of its journal applied, as the server serves them after a
start. It reads every file of the running revision, each checked against what was recorded for it,
as the start reads them. So a damaged file of any zone stops it as it stops the start. It writes no
page of a database. Its read of `state.sqlite` can leave the `-shm` beside it, the index of its
log, and an empty `state.sqlite-wal`. A `state.sqlite` that is missing is refused and stays
missing. A log that only a writer recovers is refused with the advice to start the server once, and
a log that a reader can read is read with the file. A `-wal` or a `-shm` with a second name is
refused, and so is a `state.sqlite` that the check of a start refuses. So are an older schema, a
command that the last run did not finish, and a thaw that waits for its append. A zone that the start would stop, for
its journal or for the checks across the files, is refused with the reason. A journal that ends in a
torn append is read up to it, and the command says so on standard error. A frozen zone prints the
zone at its freeze. An edit of its files in the config root is not in it until the thaw.

While the export holds the lock, a start of the server fails with the lock refusal. The command says
on standard error that it holds the lock. Start the server again once the export ends.

While the server runs, the command asks it over its socket for the zone at its head. It asks for the
zone as the server serves it, with every update that it accepted. A refusal of the server is the
refusal of the command, with what the server said. A zone that it does not hold answers 404. A zone
that it stops for its journal answers 503. The command then reads nothing else. Where another
command line holds the state root, such as a restore, and no server answers, the export refuses. So
does a state root that a restore did not finish.

`zone import` makes a zone from a master file, or replaces the records of a zone, in one revision.
`--name` makes a new zone that answers for that name, with its `zone.toml` and its `records.zone`.
`--serial SCHEME` goes with `--name`, and writes `serial = "SCHEME"` into the `zone.toml` of the new
zone. The scheme is `increment`, `unixtime` or `date`, the values of `serial` in a `zone.toml`.
Without it, the zone takes `zones.serial` of `server.toml`. The SOA of the file keeps its serial,
and the scheme moves it at the next change.
`--replace` replaces the records of a zone that exists, and takes out the other master files of
that zone. The file must hold all the records of the zone, so an `$INCLUDE` in it is refused. The
command keeps the text of the file as it is, with its comments. The file is up to 16 MiB, the bound
of one master file.

While the server runs, the import goes to it over the socket, as the user of the server or as root.
The server checks the file and applies it. `--replace` reads the zone first, and sends the entity
tag of that read, so a change that lands between the two is not written over. Each run sends one key
of its own with the import. Where an answer is lost, or the server says that it has not settled, the
command sends the same import again, with the same key. It tries up to four times. The server
answers a try after one that landed with the answer of that one. So a retry never writes over a
change that landed after it, and a zone that exists for `--name` is never one this run made. With
the key, the same file again is a revision of its own, with the same files. The command waits 40
seconds for each answer, past the 35 seconds that the server gives a request.

A zone that takes updates takes no import, in any state. The server refuses a hand edit of it, and
a frozen zone takes its records from the configuration root alone. Run `tadoru zone freeze`, copy
the file to `zones/<id>/records.zone` in the configuration root, then run `tadoru zone thaw`. The
refusal says so.

With the server stopped, the import takes the lock of the state root. Where the files of the zone in
the config root differ from the running configuration, it refuses. The root holds an edit that the
server has not applied, or misses a revision that the server has not written into it. Start the
server, which settles the two, and import again.

```bash
tadoru zone export home-arpa > home.arpa.zone
tadoru zone import home-arpa --replace home.arpa.zone
tadoru zone import lab --name lab.example.org lab.zone
tadoru zone import lab --name lab.example.org --serial date lab.zone
```

The export can be larger than the files of the zone, because it writes every name in full. An
export of more than 16 MiB, which is what one master file holds, does not import.

`--merge` adds the records of a file to a zone that exists, and keeps the other records of the zone.
It goes into the journal of the zone as one change of records, as `zone change` does, and moves the
serial at most once. The names of the file are relative to the name of the zone. Each record of the
file is an add, with the lifetime that the file gives it. The file is up to 1 MiB, with 10,000
records at most, and an `$INCLUDE` line is refused. The SOA records of the file and its `;off` lines
are skipped and counted, because the zone keeps its own SOA. A record that the zone does not serve
takes the comment and the expiry time that the file gives it. A record that the zone serves keeps
its own.

`--merge --replace-sets` also replaces each set that the file names. The records of such a set that
the file does not hold leave the zone. Each record of the set takes the notes of the file, so a note
that the file does not give is cleared. The sets that the file does not name stay as they are.

```bash
tadoru zone import lab --merge more.zone
tadoru zone import lab --merge --replace-sets more.zone
```

```
$ tadoru zone import lab --merge more.zone
zone lab: 2 added, 0 removed, 3 in effect already, 1 skipped. The serial is 9
$ tadoru zone import lab --merge more.zone
zone lab: every record of more.zone is in effect already, 1 skipped. The serial stays 9
```

A merge needs the server running, as the user of the server or as root. Only the running server
writes the journal of the zone. With the server stopped, the command refuses before it reads the
file, and names `--replace` for a file that holds every record of the zone. The command reads the
version of the records first. It sends the merge against it with a key of its own, with the tries of
`zone change`. So a merge whose answer was lost is never applied twice. If the records moved in
between, the server refuses the merge with `409`, and nothing of the run landed. A refusal at a
record of the file names the line of the file where the record starts. The name reads like `line 3
of more.zone`, and the text of the line follows.

`zone list` prints one line for each zone of the running server. The line holds its id, its name,
its kind and its state. It holds its serial and its count of records, with how many of them `;off`
lines turn off. The kind is `primary`, `secondary` for a zone that copies its records from a primary
by zone transfer, or `stub` for a stub zone where the server lists those, with no serial and no
count. A catalog zone is `catalog`, a secondary catalog zone is `secondary_catalog`, and the local
root is `local_root`, the words of the API. The state is `dynamic` for a zone with an update policy, `frozen` with the
time of the freeze in UTC, or `static`. A secondary zone that holds no copy yet is `unloaded`, and one whose
copy expired is `expired`. An unloaded zone has no serial and no count. An expired one keeps the serial of its copy and has no count. The line of each ends with the reason that
the server gives. The state of the copy of a secondary zone that serves, `fresh`, `due` or
`retrying`, is not in the list: `GET /api/zones/{id}` shows it, as `secondary.state`. Where a zone does not answer as usual, the line ends with
what it answers and why: `off` for a zone turned off, `stopped` for one that the server stops for
its journal, `at_files` and `unsettled`. [A zone that answers SERVFAIL, or takes no
update](troubleshooting.md#a-zone-that-answers-servfail-or-takes-no-update) says what each means.
`--json` prints the answer of the server, one object for each zone.

```
$ tadoru zone list
home-arpa  home.arpa.     primary  dynamic                               serial 2026101901  12 records
lab        lab.test.      primary  frozen since 2026-10-19 08:12:40 UTC  serial 7           4 records, 1 off
old        old.test.      primary  static                                serial 3           2 records         off: zone.toml turns the zone off, so it answers no name and takes no update
corp       corp.example.  stub     static
```

A list with a secondary zone:

```
$ tadoru zone list
ns1-copy  ns1.example.  secondary  static    serial 41  9 records
new-copy  new.example.  secondary  unloaded                        the secondary zone holds no copy yet, so it answers SERVFAIL for every name until a copy from its primaries loads
old-copy  old.example.  secondary  expired   serial 7              the copy of the secondary zone passed its deadline with no check of its primaries that worked, so it answers SERVFAIL for every name until a check works or a new copy loads
```

Where a zone is in a catalog, the list has one more column, after the count of records. It says
`in catalog X` where the catalog zone `X` of this server lists the zone, and `made by Y` where the
secondary catalog zone `Y` made it. A zone can have both. A list where no zone is in a catalog has
no such column. `--json` gives the two as `member_of` and `made_by`.

```
$ tadoru zone list
catalog      catalog.invalid.          catalog            static  serial 3   3 records
lab-test     lab.test.                 primary            static  serial 1   2 records  in catalog catalog
partner      catalog.partner.example.  secondary_catalog  static  serial 41  5 records
www-partner  www.partner.example.      secondary          static  serial 9   3 records  made by partner
```

For the local root, that column says whether the walk reads its copy now: `in use`, or `not in
use:` and the reason of the server, such as `unloaded`. [The local root is not in
use](troubleshooting.md#the-local-root-is-not-in-use) says what each reason means. A local root
that is turned off says `not in use: off`, and the line ends with the words of a zone turned off.
`--json` gives the kind, and `in_use` and `reason` in `local_root`.

```
$ tadoru zone list
lab-test  lab.test.  primary     static  serial 1           2 records      in catalog catalog
root      .          local_root  static  serial 2026121801  22540 records  in use
```

`zone records` prints the records of a zone of the running server, one line of a master file each.
They are as the server serves them, with every update applied. A record that an `;off` line turns
off prints as that line. `--json` prints the answer of the server, with the records of every page in
one list. The server gives the records in pages of up to a thousand, in the order of their owners
and types. Where the version of the records of the zone moves between two pages, the command reads
the records again from the first page. An update, a checkpoint and an edit of a file of the zone
move it. So does an edit that changes no record, such as a comment. A change of another zone does
not. Where that happens at each of three reads, the command says so. Run it again. A page that does
not read is refused, and the command prints nothing of the zone. It needs the server running, as the
user of the server or as root. A stub zone holds no records of its own. The command says that its
servers are in the files of its directory under `zones/` in the configuration root.

```
$ tadoru zone records lab
lab.test. 300 IN NS ns.lab.test.
lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 7 3600 600 604800 300
ns.lab.test. 300 IN A 192.0.2.53 ; changed 2026-11-01T10:00:00Z
;off www.lab.test. 300 IN A 192.0.2.9 ; changed 2026-11-01T10:01:01Z
```

A record whose last change this server saw ends its line with a comment, `; changed <time>`, in UTC.
A master file reads it as a comment, so the output still reads as a master file. If you import the
output into a zone, each such text becomes the comment of its record, as `changed <time>`. Delete
the comments first where you do not want them. A record with no known time has no comment. That
holds for a record from before the server kept times, and for every record after a restore of a
backup. It holds for every record of a zone changed while the server was stopped. It holds also for
a zone where the server could not keep a time exact ([Change times of records that are not
known](troubleshooting.md#change-times-of-records-that-are-not-known)). Each machine keeps its own
times. `--json` gives the time of each record as `modified_at`, in seconds since 1970, and leaves
the field out where there is no time.

`zone change` changes the records of a zone of the running server in one step, and moves its serial
once. `--add` adds a record, `--remove` removes one, `--off` turns one off and `--on` turns one
back on. Each takes one record as a master file line with every name absolute, in the form that
`zone records` prints. A line with no lifetime takes the lifetime of its set. `--ttl OWNER TYPE
SECONDS` sets the lifetime of a whole set, from 0 to 2147483647. You can give each option more than
once, and you must give at least one.

`--replace OWNER TYPE` replaces a whole set. Each record of the set that no `--add`, `--remove`,
`--off` or `--on` of the run names leaves the zone. So `--replace` with the `--add` lines of the new
set leaves the set with those records alone. A record of the set that is turned off stays off.

Four options change the notes of a record. Each one takes the record as a master file line:
- `--comment RECORD TEXT` sets the comment of the record. A comment that starts with `-` cannot be
  set from the command line, because the command reads it as an option. Set it in the console or
  through the API.
- `--no-comment RECORD` clears the comment.
- `--expires RECORD TIME` sets the time that the record expires. The time is seconds since 1970,
  such as `4070908800`, or a time in UTC with whole seconds, such as `2099-01-01T00:00:00Z`. Only a
  zone with `record_expiry = true` takes an expiry time.
- `--no-expires RECORD` clears the expiry time, so the record stays.

The options of one record go to the server as one note. So a comment and an expiry time of one
record are one line of the report. Two options that set one field of one record, such as `--comment`
and `--no-comment`, are refused before the command sends anything. The command matches a record by
its text. Two spellings of one record, such as with and without the lifetime, make two notes, and
the server refuses them as `named-twice`. A note changes no record, so a change of notes alone keeps
the serial.

```bash
tadoru zone change lab --add "www.lab.test. IN A 192.0.2.9" --remove "old.lab.test. IN A 192.0.2.8"
tadoru zone change lab --off "www.lab.test. IN A 192.0.2.9"
tadoru zone change lab --ttl www.lab.test. A 600
tadoru zone change lab --replace www.lab.test. A --add "www.lab.test. IN A 192.0.2.10"
tadoru zone change lab --comment "www.lab.test. IN A 192.0.2.10" "the web" --expires "www.lab.test. IN A 192.0.2.10" 2099-01-01T00:00:00Z
tadoru zone change lab --no-comment "www.lab.test. IN A 192.0.2.10" --no-expires "www.lab.test. IN A 192.0.2.10"
```

```
$ tadoru zone change lab --add "a.lab.test. IN A 192.0.2.1" --add "www.lab.test. IN A 192.0.2.9"
zone lab: 1 line acted, 1 in effect already. The serial is 8
in effect already: --add www.lab.test. IN A 192.0.2.9
```

A line acts where the zone is not as the line says. It is in effect already where the zone is. So
the same command again changes nothing, and the command lists the lines that were in effect
already. A removal with a typo in its data reads as in effect, so check that list.

The command reads the version of the records first, as `zone records` does, and sends the change
against it. If the records of the zone moved in between, the server refuses the change with `409`.
The command then says that nothing of the run landed. Run it again, which reads the version again.
A change of another zone does not move the version.

Each run sends a random `Idempotency-Key` of its own, and no message shows it. The command sends the
same change again, with the same key and the same version, in these cases:
- The answer is lost.
- The server answers `503`.
- The server answers `500` with a problem that keeps no record, such as `internal`.

It tries four times at most. It waits the seconds that `Retry-After` names, and at least one second.
If the server asks for more than ten seconds, the command stops and prints the wait. A try that
landed is never applied twice, because the server answers a repeat of the key with the answer of the
first try. The route asks for a new try after a `429` too. The command does not send it again,
because the wait of a `429` is usually long. It prints the wait that the server names.

A `500` never means that nothing landed. The command says that the change can have landed, and
`zone records` shows what the zone serves. It says the same where no try settled after a lost
answer. Run the command again then. It is safe, because a line acts only where the zone differs.
A new run makes a new key, so a refusal that the server kept for an earlier run never blocks it.

A refusal of a rule names the rule, the option and the number of the line, such as `line 2 of
--off`. A refusal at a note names the record of the note, such as `the note of www.lab.test. IN A
192.0.2.10`. The command needs the server running, as the user of the server or as root. The server
refuses a frozen zone and a zone that is turned off. It refuses a stub zone, and a zone that is not
a primary in one file (`kind`).

`zone create` makes a primary zone in the running server, in one revision. The revision holds its
`zone.toml` and a `records.zone`. That file holds the defaults, with the SOA record and the NS
record of one name server. `--name-server` names that server, and without it the command takes
`zones.name_server` of `server.toml`. Give `--address` once for each address of the name server,
where the name server is inside the zone. `zone delete` deletes the directory of a zone, in one
revision. It refuses a frozen zone, so thaw it first. A frozen zone that is stopped takes no thaw, so
`zone delete` deletes it, and says at which serial the freeze was that went with it. A removal of the
directory by hand does not delete such a zone. `zone enable` and `zone disable` set `enabled`
in the `zone.toml` of a zone. A zone turned off answers no name, and its names go to the next route.
The two commands read the zone, and send the change with the revision that they read. A zone that is
on or off already changes nothing, and the command says so. `zone delete` deletes a stub zone too,
with its files, and `zone enable` and `zone disable` turn a stub zone on and off. A stub that holds
the journal of a primary zone refuses them, and the command gives the words of the server. `zone
create` and `zone change` do not make or change a stub zone.

`zone create --kind secondary --primary ADDRESS` makes a secondary zone, which copies its records
from its primaries by zone transfer. `--kind` is `primary`, the default, or `secondary`. Give
`--primary` once for each primary, an address with a port after it or none for 53, one to eight.
The command sends the id, the name, the kind and the primaries, and the server writes a `zone.toml`
and no `records.zone`. A secondary zone takes no `--name-server` and no `--address`, and a primary
takes no `--primary`: the command refuses those before it sends anything. The zone serves nothing
until its first transfer ends, so `zone list` shows it as `unloaded` until then. Where the server
refuses the zone, such as for a ninth primary or an address that it cannot read, the command prints
its words.

A secondary zone can copy over TLS or QUIC ([Zones](zones.md)). Give `--primary` once for each
primary in the form `tls://NAME (ADDRESS)` or `quic://NAME (ADDRESS)`, with a port after the name
or none for 853. `--primary-pin PIN` gives the pin of the key of a primary: the SHA-256 of its
SubjectPublicKeyInfo, in 44 characters of padded standard base64, as `openssl dgst -sha256 -binary
| base64` prints it. Give it once for each pin, one to eight, and a primary is then trusted by its
key alone. `--primary-client-certificate` makes the zone show the client identity of this node to
its primaries, for mutual TLS: the command prints a line that says so, and `tadoru transfer
identity` prints the key that each primary must allow. The command sends `primary_pins` and
`primary_client_certificate: true` only where the options are given.

Both options are for a secondary zone and need every `--primary` to be a `tls://` or `quic://`
entry. The command refuses anything else before it sends a request, and where a pin does not read
it says so without repeating it. The server checks the rest, such as a list that mixes plain and
encrypted primaries, and the command prints its words.

`zone create --kind catalog` makes a [catalog zone](zones.md#catalog-zones), and takes `--name`
alone. The command sends the id, the name and the kind, and the server writes a `zone.toml`
alone. A zone joins the catalog with `catalog` in its own `zone.toml`.

`zone create --kind secondary-catalog --primary ADDRESS --member-name NAME` makes a [secondary
catalog zone](zones.md#a-secondary-catalog-zone), which copies the catalog zone of its primaries.
Its sync makes a member zone for each zone that the catalog lists under a member name. Give
`--member-name` once for each name, one to 64, or `.` for every name. It takes `--primary` as a
secondary zone does, and no `--name-server` and no `--address`. The command sends the id, the name,
the kind `secondary_catalog`, the primaries and the member names. It makes at most 50 members:
`max_members` of its `zone.toml` changes that. Only a secondary catalog zone takes `--member-name`,
and the command refuses it on another kind before it sends anything.

`zone create --kind local-root` makes the [local root](zones.md#a-local-copy-of-the-root), a copy of
the root zone that the walk reads in place of the root servers. Its name is `.`, so it takes no
`--name`, or `--name .`. Every other kind needs `--name`. Give `--primary` once for each source of
the root zone, one to 16, or leave it out for the list of the servers that offer the root zone to
anybody, which ships in the build. It takes no `--name-server`, `--address` or `--member-name`. The
command sends the id, the name `.`, the kind `local_root`, and the primaries where you give them.
A server holds one local root.

```bash
tadoru zone create lab --name lab.test --name-server ns.lab.test --address 192.0.2.53
tadoru zone create corp --name corp.example --kind secondary --primary 10.0.0.53 --primary 10.0.0.54:5353
tadoru zone create lab --name lab.example --kind secondary --primary 'tls://ns1.lab.example (10.0.0.53)' --primary-client-certificate
tadoru zone create catalog --name catalog.invalid --kind catalog
tadoru zone create partner --name catalog.partner.example --kind secondary-catalog --primary 192.0.2.53 --member-name partner.example
tadoru zone create root --kind local-root
tadoru zone disable lab
tadoru zone enable lab
tadoru zone delete lab
```

The five commands need the server running, and go to it over the socket, as the user of the server
or as root. With no server, each says so and changes nothing. Start the server, then run the command
again. Each change is one revision. The server refuses what it refuses for the same edit of the
files, such as a change of a frozen zone. Where the answer of a change is lost, such as when the
command is stopped, run it again:

- A create of a zone that exists is refused. The refusal says that the create sent before can have
  landed, and `zone list` shows the zone. The id can also name a stub zone, and the refusal says
  that too.
- A delete of a zone that is not there is refused, and the refusal says that the delete sent before
  can have landed. `zone delete` deletes a stub zone too, so the refusal names no stub. An older
  server that does not delete a stub answers with a refusal that names it. The command then says
  that the id names a stub zone.
- `zone enable` and `zone disable` read the zone again. Where the change sent before landed, the
  server finds that the change changes nothing. The command says that the zone is on or off already.
  Where the configuration moved between the read and the change, the server refuses the change, and
  the command says so. Run it again, which reads the zone again.
- A change that the server has not settled when it answers can have landed. The refusal says so,
  and `zone list` shows whether it did. These commands send no `Idempotency-Key`, so the advice of
  the server to send the same key again does not apply to them.

`zone convert` changes the kind of a zone of the running server in one revision: a primary becomes a
stub or a secondary, a stub becomes a primary or a secondary, a secondary becomes a primary or a
stub, and a stub changes between its servers and its primaries. The zone keeps its apex. `--kind` is
`primary`, `stub` or `secondary`, and a stub that changes its source names `stub` again. The options
are the keys of `POST /api/zones/{id}/convert`. A primary takes `--name-server`, `--address` and
`--serial`. A stub takes `--primary` once for each primary, an address with a port or without one,
or `--server` once for each server of a static stub, as `NAME` or `NAME=ADDRESS,ADDRESS`. A
secondary takes `--primary` alone, once for each primary to copy the zone from, and the command
refuses before it sends where there is none, or where `--name-server`, `--address`, `--serial` or
`--server` is given. A secondary made a primary keeps the records of its copy, so `--name-server`
and `--address` are refused by the server, and a secondary that holds no copy yet is refused (the
answer is a 409, and the command says to run it again after the first transfer). A zone that is a
secondary already is refused too: change its primaries with `PATCH /api/zones/{id}`. `--id` moves
the zone to a new id in the same revision. For a primary or a stub, the command sends the keys that
you gave, and the server refuses a key that the new kind does not take. It reads the zone first and
sends the convert against the entity tag of that read, so a change that landed in between is
refused. It sends an `Idempotency-Key` of its own run. A 503, a lost answer and a 500 that the
server keeps no row of go again with the same key, up to four tries, so a try after one that landed
gets its answer. It prints the revision, the command that the server recorded, and the keys of the
old `zone.toml` that went over (`carried`) and that were dropped (`dropped`). `--check` asks the
server to check the convert as its save would, with no read and no key, prints the same lists, and
changes nothing. It also says where the convert would change nothing because it landed already, and
where the answer is provisional because a zone owes a result. A zone that holds the journal of a
primary, a frozen primary, and a zone that is of the kind already are refused with the words of the
server. Where the answer of a convert is lost, `zone list` shows whether the zone is a primary, a
stub or a secondary, and `GET /api/zones/{id}` shows the source of a stub, static or learned, as
`stub.source`. A run again that finds the kind already is refused with that note.

`zone refresh` asks a stub zone that learns its servers from primaries, or a secondary zone, to ask
its primaries now, before its timers do. The server starts a refresh at most once a minute for a
zone, counted from the start of the last try. The command prints whether the ask started a refresh
(`started`), whether one runs (`running`), whether the zone waits for a free place (`queued`), and
the time from which an ask can start one (`next refresh at`). `GET /api/zones/{id}` shows the
result, as `stub.last_try` or `secondary.last_try`. A primary holds its own records and needs no
refresh, so it is refused. A static stub, a stub that is turned off and a secondary zone that is
turned off are refused too. A task that is busy or that does not follow the zone yet is refused
too, and nothing starts, so run the command again. The command sends no key.

`zone refresh --full` is for a secondary zone. It asks for the whole zone by transfer, with no
check of the serial first, and the first line of the answer says so. A check that finds an equal
serial keeps the copy, so `--full` is the way to find a primary that kept its serial and changed
its records. A copy that the transfer does not accept is refused as any other, and the zone keeps
the copy that served. A stub zone refuses `--full`.

```bash
tadoru zone convert lab --kind stub --primary 192.0.2.1 --check
tadoru zone convert lab --kind stub --primary 192.0.2.1
tadoru zone convert corp --kind secondary --primary 192.0.2.1
tadoru zone refresh lab
tadoru zone refresh corp --full
```

`zone catalog release` releases the plan of a secondary catalog zone that waits for you. A plan
waits where it removes at least 3 members and more than half of them, or where the members changed
by another way, such as a rollback. [What holds a sync back](zones.md#a-secondary-catalog-zone) has
the rules. The command reads the zone and prints the plan: why it waits, its serial, its counts and
its digest. Then it asks, on standard error. `y` or `yes` sends the release with the digest of that
plan, and any other answer sends nothing and fails. Where standard input is not a terminal, the
command asks nothing, sends nothing and fails, and it prints the command to run with `--digest`.
Where no plan waits, the command prints the state of the catalog and sends nothing. Where the zone
is not a secondary catalog zone, it says so and sends nothing.

```
$ tadoru zone catalog release partner
catalog zone partner holds a plan that waits for you, because it removes at least 3 of its members and more than half of them
serial 2026113002: 0 to add, 12 to remove, 1 to change, of 20 members in force
digest ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12
release this plan of catalog zone partner? [y/N] y
released the plan of catalog zone partner as revision 412: 0 added, 12 removed, 1 changed
```

`--digest HEX` sends the release of that digest at once, with no read and no question, for a script.
The digest is 64 hex digits, and the command refuses another text before it sends anything. The
server applies the plan of that digest alone. Where the plan changed after the read, the server
refuses the release and gives the plan of now, and the command prints it. Read it, and run the
command again where you want it. Where a daily bound of the syncs holds the catalog, or the task is
busy, the command prints the words of the server and the wait that it names. Where the outcome is
not known, or no answer comes, the command says so. A release names one digest, so a release sent
again never applies a second plan: run the command again, and it shows whether a plan still waits.

```bash
tadoru zone catalog release partner --digest ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12
```

`zone signing show` prints how far the DNSSEC signing of a zone is: its state, the public part of
each key, and the DS records for the parent zone. It changes nothing, and it prints no private key
and no name of a key file.

```bash
tadoru zone signing show home-arpa
```

While a DS record has the state `wait`, do not add it to the parent zone. Each server of the zone
must have the signed zone first, and old answers must leave each cache. That second wait is always 7
days. If you add the record too early, resolvers that check signatures refuse the zone.

The line `missing` says what the record waits for:

| Code             | What is missing | What to do |
| ---------------- | --------------- | ---------- |
| `servers`        | The last look did not show that each server of the zone has the signed zone. If the wait is begun, the line gives the time that is over, and that time stands still | Make sure that each name server of the zone answers this host and has the newest version |
| `caches`         | The last look showed the signed zone on each server, and old answers must leave each cache. The line gives the time that is over and the whole wait | Wait. The time counts only while each server shows the signed zone |
| `server_list`    | The server does not know the address of each name server that the parent zone names | Make sure that each name there has an address. This can last 7 days more |
| `parent_routed`  | A `[[forward]]` or a stub zone covers the parent zone, so the server does not ask the parent zone. It cannot say when the record can go | This is not a fault. For a private name, nobody has to do anything at a parent |
| `not_served`     | The zone gives no signed answer now, for example because the server is stopped | Read the state of the zone, and correct that first |
| `other_key_file` | The key file is not the one that signed the zone last | Put that key file back |
| `key_change`     | A change of a key of the zone runs | Read the lines on that change. They alone say what to do at the parent zone |
| `other_key`      | What was proved is about another key of the zone | Wait. The wait for this key did not begin yet |
| `facts_unknown`  | The server cannot read how far the record is | Read the log of the server |

With `servers` and `server_list`, the command also shows the last look at the servers of the zone. Each
line names a server that did not confirm, what names that server, and what it answered. After a start of
the server, the lines come with the first look. If each server confirmed at that look, one line says so,
and the next look decides. If the look could not judge each server, a line says that too. One cause is a
clock of this host that was not confirmed. Then a server in the list can have no fault. Not each account
sees each address. An address that only a `notify` list names is there if the `zone.toml` of the zone has
it. If only the `[zones]` table of `server.toml` has it, the account must also have the right to view
`resolver`. In each other case, a line says how many servers are left out.

A name that no parent zone delegates, such as `corp.lan`, keeps the reason `servers`. The server cannot
know all servers of such a zone.

When the state is `add now`, add the record to the parent zone, for example at your registrar. The state
stays after the parent zone has the record. If a server of the zone shows an older copy of the zone
later, the state goes back to `wait`, and the whole wait begins again. Leave the record in the parent
zone then, and correct that server.

The server does not know the TTLs that the zone had before it was signed. If you lowered a TTL of more
than 4 days right before that, wait until that TTL is over before you add the record.

A private name has no public parent zone, so nobody has to do anything at a parent. Such names are those
at or below `internal`, `home.arpa`, `test` and `local`, and the reverse zones of private and link-local
addresses. The state still says when each server and each cache has the signed zone. When it is `add now`,
give the record to the resolvers that check the zone, as a trust anchor.

While the server runs and the zone serves its signed version, the command also prints when the first
signature ends and when new signatures are due. If the last try gave none, it prints why.
Right after a change of the zone, these lines can be absent for a moment.

While the server runs, the command asks it over the socket, as `GET /api/zones/{id}/signing`. With
the server stopped, it takes the lock of the state root and reads the files, so run it as the user
of the server or as root. It changes no record, no key and no revision that the server did not
finish. Its read of `state.sqlite` can leave the `-shm` and an empty `-wal` beside the file, and it can
narrow the permissions of the file. If a command of the last run did not end, or if an older version
wrote the state, the command refuses and says what to do. `--json` prints the answer as JSON, in the
form that [API Reference](api.md) describes.

A secondary zone and a catalog zone are `not_signed`, because this server does not sign them. If the
name of such a zone is held, the state is `held`. If the signing stops such a zone, for example
because its name was served signed before, the state is `stopped`, and the code says why.

A zone that gives no signed answer has a code that says why:

| Code                  | Why                                                        | What to do |
| --------------------- | ---------------------------------------------------------- | ---------- |
| `not_served`          | No server serves the zone now, because the server is stopped | Start the server |
| `waits_for_signature` | The zone asks for a signature, and none was made yet       | Wait, then read the log |
| `signing_held`        | Nothing says which key the parent zone names               | See `signing-held:` in [Troubleshooting](troubleshooting.md) |
| `signing_lost`        | The server lost the facts of the signing                   | See `signing-lost:` in [Troubleshooting](troubleshooting.md) |
| `signed_before`       | The zone was served signed, and is not signed now          | Bring the `[signing]` table of the zone back |
| `signing_owed`        | A step of the signing did not end                          | Read the log for the fault. The server tries the step again by itself. If the step stays, start the server again |
| `signing_files`       | A file of a signed version is in the way                   | Read the reason with `tadoru zone list` |
| `other`               | Something else stops the zone                              | Read the reason with `tadoru zone list` |

A later version can add a code, a state or a warning. The command prints a code that it does not know
as it is, but it prints an unknown state of a DS record as `wait`. `--json` keeps each word of the
server. A script must accept such a value in each field that holds a code. It must treat an unknown
state of a DS record as `wait`. In the JSON, the state `add now` is `add_now`.

`zone signing override` ends the hold of a signed name, or its signing. The server holds a name where
nothing says which key the parent zone names, and the name then answers nothing. A person decides,
except in one case: where the parent shows DS records of the key file that signed the name last, the
server ends the hold by itself, as [Configuration](configuration.md) says.

```bash
tadoru zone signing override example.org --serve
```

The command prints what stands at the name: the hold, the zone, the last serial and the DS records of
the key file. Then it prints the risk of the way. Compare the DS records with the ones of the parent
zone first. If none of them fits, resolvers that check signatures refuse the zone.

To go on, type the name. Any other text changes nothing. Without a terminal, for example in a
script, the command needs the name in `--confirm`. If the lines do not print, for example because
the program that reads them ended, the command stops and changes nothing. The audit keeps what you
saw: `GET /api/audit?ledger=overrides` lists each answer, and `GET /api/audit/overrides/{row}` has
the lines of one.

Through the API, an account can make 200 choices about the hold and the end of the signing of one name in
24 hours. The word that an old DS record is gone counts too. The refusal of the next choice says when it is
possible. The command on the host of the server has no such limit.

| Option          | What it does |
| --------------- | ------------ |
| `--serve`       | It ends the hold. The zone serves its last signed version, where that one is whole and in its time. If not, the server signs the zone again with the key file |
| `--leave`       | It ends the signing. The zone then serves with no signature, and its `zone.toml` has `enabled = false` in `[signing]`. This needs a running server. Where no zone at the held name asks for a signature, it ends the hold and changes no zone. The name then answers with what stands there: a zone with no signature, or nothing. If no zone that is turned on stands at the name and a wider zone of this server is above it, that zone answers for the name |
| `--delete-zone` | It is for a signed zone whose records do not read. It ends the signing and deletes the zone, with each of its files, as a new revision. This needs a running server. Copy the files of the zone first. The server no longer uses the changes in the journal of the zone. If the file of the journal is there, it stays in the state root. If you make the zone again, give it a new ID. A zone with the old ID stops with `freeze-uncertain`, also after a restart and also if the journal is lost. It is not known if such a zone was frozen, so edits that a person made in its files during a freeze are deleted too |

Before you take `--leave`, remove the DS record from the parent zone, and wait until each cache dropped
it. While a resolver that checks signatures still has that record, it refuses the zone. `zone signing off`,
and each other change that sets `enabled = false` in `[signing]`, ends a signing only after the server saw for
the whole wait that the parent has no DS record. The refusal of an earlier change says what is missing.

The key file of a signing that ended signs nothing again, so `--serve` refuses it and says how to
give the zone a new key.

While the server runs, the command asks it over the socket, so run it as the user of the server or as
root. If something moved between the preview and the answer, nothing changes, and you run the command
again. If the answer of the server is lost, the command asks for it again and does not act twice.

With the server stopped, the command takes the lock of the state root until it ends. A server that
you start in that time does not start. As each command that opens the state does, it brings the
state up to the version of its build, also where you then type no name. The command makes no
signature then, so `--serve` can only serve the last signed version. If the zone needs a new one,
start the server and run the command there. Do the same for `--leave` of a zone that asks for a
signature, because that changes the zone. `--serve` also reads the [zone clock](glossary.md#zone-clock).
If that clock is in doubt, or steps while the command runs, the command refuses. Look at the clock
of the host, then run `tadoru zone clock resume`. The name answers from the next start of the
server.

`zone signing import` gives a zone a private key of your own. This version cannot sign zones yet, so
it refuses each import and each `zone signing on`, and says so. Nothing is read or changed then. The
rest of this section is for a build that can sign zones.

```bash
tadoru zone signing import home-arpa --key-file key.pem
tadoru zone signing import home-arpa --key-file - < key.pem
```

The command works with the server running and with it stopped.

While the server runs, the command sends the key to the server over the socket, and the server puts it in its
place. Run it as the user of the server or as root. It reads the key after the server showed the signing of the
zone. If the answer of the server is lost, the command sends the same request again, and the key comes into its
place once. Keep your key file until the import is done. If the command says that it is not known if the key came
into its place, run `tadoru zone signing show <zone-id>`.

The command asks who answers on the socket before it reads the key. That process must run as the owner of the
state root, and it must hold the lock of that state root. Otherwise the command sends nothing to it.

The server does not begin an import after the time of its request, which is 20 seconds. An answer that
follows a lost one is the result of that run, and not the state of now. Before a new run of the import, run
`tadoru zone signing show <zone-id>` and read the audit. A new run is a new change, and it can take the
place of a key that another person imported in between.

With the server stopped, run the command as the user that owns the state root, as in `sudo -u tadoru tadoru
zone signing import`. For each other user, also for root, it refuses, because the server cannot open a key file
of another user. It takes the lock of the state root before it reads the key, and it refuses while a restore is
not finished. After such a refusal, each octet of the input is still there.

The key is one PKCS #8 key with no encryption, in PEM or DER, of at most 8 KiB. `openssl genpkey`
writes this form. No option takes the text of a key, because the process list and the history of the
shell show it. A terminal is refused, because the key would show there. No output, no log and no row of
the server has a part of the key.

| Input | What to do |
| ----- | ---------- |
| `ENCRYPTED PRIVATE KEY` | Take the encryption off: `openssl pkcs8 -in old.pem -out key.pem` |
| `EC PRIVATE KEY` or `RSA PRIVATE KEY` | Change its form: `openssl pkcs8 -topk8 -nocrypt -in old.pem -out key.pem` |
| A P-256 key with no public part | Put it in: `openssl ec -in old.pem \| openssl pkcs8 -topk8 -nocrypt -out key.pem` |
| A key file of BIND | BIND writes another form, and this server does not read it |

`--algorithm` is `ecdsap256sha256`, `ed25519` or `rsasha256`. Without it, the command takes the
algorithm that `[signing]` of the zone asks for, or ECDSA P-256 where the zone has no such table.

Delete your copy of the key after the import. If other users of the host can have access to an ordinary
file that you give, or if the file belongs to another user, the command prints one line that says so.

What the import does depends on the zone:

| The zone | What the import does |
| -------- | -------------------- |
| It asks for no signing | The key comes into its place, and signs nothing |
| Its name is held | Its `zone.toml` must have `[signing]` with `enabled = true`, and the algorithm there must be the one of the key. The key comes into its place, and the hold stays. Then do the steps for a held name below |
| It asks for signing, and was never signed | With the server running, the server makes the first signature with the key. With the server stopped it is refused. Start the server, or do the steps for the first signature below |
| It asks for signing with `split_keys = true` | Refused, because an import brings one key. To import a key, take `split_keys` out of its `zone.toml` first, and `zsk_days` too where the table has it. To keep two keys, run `tadoru zone signing on`, which makes both. A held name needs `--new-key` there. The server makes no RSA key, so a zone with RSA has one key |
| It is signed | Refused, because a new key at once would make the zone wrong for each resolver that checks signatures |
| It is frozen | Refused. Start the server, run `tadoru zone thaw`, then import the key. This is also the order for a held name |

For a held name, the parent zone decides when resolvers accept the zone again:

1. If the zone is frozen, start the server and run `tadoru zone thaw`.
2. Import the key. The command prints the DS record of the key.
3. Compare that record with the DS records of the parent zone. If the parent zone had the DS record of
   this key alone for the whole time that step 4 names, go to step 5. If it has a DS record of another key,
   delete that record there.
4. From the moment when each server of the parent zone no longer has the old record, wait 7 days. If the TTL
   of that record and 3 days are longer than that, wait that time. Use the largest TTL that the old record
   had, because a resolver can still have it from before a lower one. If a server of the parent zone shows
   the old record again, begin the wait again. Do this also where the parent zone shows
   no DS record now, and an old one went less than that time ago.
5. If the server is stopped, start it. Then run `tadoru zone signing override <apex> --serve`.
6. If the parent zone has no DS record of this key, wait until each server of the zone serves the new
   signed version. Wait 7 days from then. Only then add the DS record at the parent zone.

The waits are this long because a resolver that cannot reach the servers can serve an old answer for up to
three days past its TTL. If you add the DS record too early, a resolver that checks signatures refuses each
answer of the zone that has no signature of the new key.

For a zone that asks for signing and was never signed, the import with the server running is one step. To import
with the server stopped, turn the signing off before the import:

1. While the server runs, run `tadoru zone signing off <zone-id>`. It writes `enabled = false` into `[signing]`,
   and keeps the other settings. A change of the file alone does not count, because the import reads the running
   revision.
2. Stop the server, and import the key. For a key of Ed25519 or RSA, give `--algorithm`, because the zone asks
   for no signing now.
3. Start the server.
4. Run `tadoru zone signing on <zone-id> --algorithm <word>`, with the algorithm of the key.

A key file that is in its place already is not deleted. It gets the name
`keys.retired-<number>.toml` beside the new one, and the command prints it. Keep that file, because the
parent zone can name its key. The same key again changes nothing. After the import the command prints the
same lines as `zone signing show`.

If an import with the server stopped says that it is not known if the key came into its place, start the server.
The start ends the change. Until then, each later import into the zone is refused. A rollback with the server stopped is
refused too where it changes the files of this zone.

`zone signing off` turns the signing of a zone off.

```bash
tadoru zone signing off home-arpa
```

The server must run, because only the running server knows what it saw of the parent zone. The command asks it
over the socket, so run it as the user of the server or as root. It writes `enabled = false` into `[signing]`
of the `zone.toml` of the zone, as a new revision. A zone that was served signed or is held is refused until the
server can end its signing, and the refusal says what is missing. It then ends with exit code 1. Remove each DS
record at the parent zone first, as [Signing](signing.md#turn-signing-off) says. After the change the command
prints the lines of `zone signing show`. Where `[signing]` has `enabled = false` already, it says so and changes
nothing. If it says that it is not known
if the signing is off, run `tadoru zone signing show <zone-id>`.

`zone signing on` turns the signing of a zone on. The server must run, because it makes the signatures. The
command asks it over the socket, so run it as the user of the server or as root. It writes `[signing]` with
`enabled = true` into the `zone.toml` of the zone, as a new revision. A setting that you leave out stays as
the file has it. If the zone has no key file, the server makes an ECDSA P-256 or an Ed25519 key. With
`split_keys = true` in `[signing]`, it makes two: one that the DS record names, and one that signs the records.
It makes no RSA key. If a key file is in its place, the zone uses that file. A file with one key does not fit a
zone that asks for two, and the other way round, so the command is then refused. The command ends once the server serves the
signed version, and then it prints the lines of `zone signing show`.

```bash
tadoru zone signing on home-arpa
tadoru zone signing on home-arpa --algorithm ed25519 --signature-days 40
```

With `--new-key` the server makes another key, or two for `split_keys = true`, also where a key file is in its
place. The old file gets the
name `keys.retired-<number>.toml`. A zone that is served signed is refused, because a new key at once would
make it wrong for each resolver that checks signatures.

If the answer of the server is lost, or the change has not settled yet, the command sends the same request
again, and the server makes no second key for it. If the command says that it is not known if the change came,
run `zone signing show`. Do not run `zone signing on` again before that. A new run is another change, and with
`--new-key` it can make one more key.

`zone signing on` and `zone signing import` end with exit code 0 only if all of the change came. If the new key
is in its place and a later part failed, such as the first signed version, the exit code is 1. The text then
says which key is in its place and what did not come. A refusal and an outcome that is not known also give 1.

If the signing of the name ended before with `zone signing override`, the parent zone or a cache can still have
the DS record of an old key. With such a record, resolvers that check signatures refuse a zone with a new key.
The server cannot see what a cache has, so `zone signing on` is refused at first. The refusal lists the
first ten ends of the signing, each with its date and its command, and it counts the rest. It gives a mark
for all of them. Do these steps:

1. Make sure that no server of the parent zone has the DS record of an old key.
2. From the moment when the last server dropped it, wait 7 days. If the TTL of that record and 3 days are
   longer, wait that time.
3. Run the command again with the mark of the refusal.

```bash
tadoru zone signing on home-arpa --old-ds-is-gone 0123456789abcdef0123456789abcdef
```

If the settings and the key were in their place already, the command ends before the zone is signed. The server
signs the zone at its next renewal, and the last line of the command says if the zone is signed now. Do not add
a DS record to the parent zone while `zone signing show` gives it the state `wait`.

The mark is for these ends alone. If the signing ended once more in between, the command gives a
new list and a new mark. Only an admin, root and the user of the server can give this answer, and the audit
keeps it.

A held name takes a new key with `--new-key`, with the server running or stopped. With the server stopped,
run the command as the user that owns the state root, as the import. The table `[signing]` must be in the
`zone.toml` of the zone, with `enabled = true` and the settings that you ask for. The hold stays. A new key
needs a new DS record in the parent zone, so use it only where no copy of the old key is left. Do the six
steps for a held name above, with this command in place of the import. The new DS record comes last. The
command refuses a held zone whose key file is the one that signed it last. For that zone, use `--serve` of
`zone signing override`.

```bash
tadoru zone signing on home-arpa --new-key
```

For each name that is not held, the command is refused with the server stopped, and says to start it.

`zone signing rollover` changes a key of a signed zone. The server must run, because it makes the signatures and
asks the other servers. With the server stopped, each of these commands changes nothing and says so. Run them as
the user of the server or as root. [Signed zones](signing.md#change-the-key-of-a-zone) has the steps in order.

```bash
tadoru zone signing rollover start home-arpa --role csk
tadoru zone signing rollover finish home-arpa
tadoru zone signing rollover cancel home-arpa
tadoru zone signing rollover confirm home-arpa --server 192.0.2.53:53
tadoru zone signing rollover confirm home-arpa --parent
```

| Command   | What it does |
| --------- | ------------ |
| `start`   | The server makes a new key beside the old one. The new key stays, if nobody cancels the change. `--role` is `csk` for a zone with one key. For a zone with `split_keys = true`, it is `ksk` or `zsk` |
| `finish`  | You choose that the new key stays |
| `cancel`  | You choose that the old key stays, and that the new key goes |
| `confirm` | You say what the server cannot see. `--server` says that a server with no answer has the zone of this step. `--parent` says that the parent zone has the DS record of the key that stays, and none of the other key |

`start` asks nothing, so a script can run it. It prints the DS record of the new key. Do not give that record to
the parent zone before `zone signing show` says so. If the key is in its place and the first version with it did not
come, the exit code is 1, and the text says why.

`finish` and `cancel` change nothing if that choice is there already. With `--again`, each wait of the step then
starts again from zero, and what you said about the step goes. Use it before you change the parent zone again. If
you change your choice, each wait starts again too.

`confirm` works only for what `zone signing show` offers. It prints what you say and what to look at first. To go on,
type the name of the zone. Without a terminal, give the name in `--confirm`. The name is the apex, such as
`example.org`. A wrong word can make the zone fail for each resolver that checks signatures. The audit keeps each
choice and each word: `GET /api/audit?ledger=overrides` lists them.

If the answer of the server is lost, the command sends the same request again, and the server does it once. If the
command says that it is not known if the change came, run `zone signing show`.

While a key changes, `zone signing show` also prints how far the change is:

- `choice` says which key stays, and `next` says what comes now.
- Each line `wait` says how much of a wait is over, and if its time counts now. A time that stands still waits for a
  server that did not confirm.
- The lines below `did not confirm at the last look` name these servers and what each one answered.
- The steps below `to do at the parent zone` say which DS record to add and which to take out. Do them in that
  order, and obey the condition of each step. In another order, resolvers can refuse the zone. Run the command again
  right before you change the parent zone.

These lines come from the last look of the server. The last line says when it ended. The command prints the steps
only from a look that is 2 hours old at most. If there is no such look, it prints no step. Do not change the parent
zone then.

`zone checkpoint` writes the updates of the journal of a zone into its `records.zone`, as a new
revision. The server makes such a checkpoint on its own once the journal of a zone passes its
limits. It makes none for a zone that the configuration lists as unmarked. Nothing binds the
journal of such a zone to its files, for example after a rollback. Such a zone takes no update, and
it counts one whole master file in the room of the set. This command binds its journal to its files
again, where its journal is whole. A zone whose files hold every update gets no new revision, and
the command says so.

The new `records.zone` keeps the comments and the layout of the old one where that text fits. It
must fit what the other zones leave of the room of the set. Otherwise the command writes the export
of the zone, as `zone export` prints it, and says so. The export keeps the comment of each record
and drops the other comments and the layout. The revisions before it keep the old text. To count
that room, the command first reads the running revision with the journal of each zone. It reads them
as the next start does, and writes nothing while it reads. The start repairs some journals first,
such as a torn append that it cuts. Such a zone counts one whole master file. Where that read fails,
the command says why, and a checkpoint that it makes writes the export.

The audit records the checkpoint with the origin `api` and the name of the user who ran it. While
the server runs, the command goes to it over the socket as `POST /api/zones/{id}/checkpoint`. The
server makes the checkpoint at once, and does not give way to the updates that wait, as its own
checkpoints do. The audit then names the uid, such as `uid:998`. The command sends a key of its own
run. The answer can be lost, or say that the checkpoint has not settled yet. The command then asks
again with the same key, so it gets what the first try did and makes no second checkpoint. The
server answers `409` for a frozen zone, a stopped zone, and a zone whose last update did not
settle, and says what settles it.

With the server stopped, the command takes the state root itself. It writes nothing where it
refuses. It refuses these states, which a start settles first. Start the server once, stop it, and
run the command again:
- a restore of the state root that did not finish
- a command that the last run left unfinished, which the checkpoint overtakes
- an edit in the configuration root that the running revision does not hold yet, which the
  checkpoint writes over
- an `updates.jnl.new` of the zone that a writer left
- a journal of the zone that ends in a torn append

It also refuses a running revision that fails the checks of this machine, such as a listener that
cannot bind. The next start refuses it too. It refuses these zones, and names the way out where
there is one:
- a zone that the running revision does not hold, and a zone with no journal
- a frozen zone, whose thaw writes its files
- a zone that the server stops, for example for a damaged journal. Where the ledger anchors the
  journal, `zone journal cut` keeps the whole frames before the damage. Otherwise `zone journal
  remake` makes it again.
- a journal of another zone, and a zone that serves its files and is not listed as unmarked.
  `zone journal remake` makes its journal again, and drops the updates past its files.
- a listed zone whose journal is not whole

```bash
tadoru zone checkpoint home-arpa
# checkpointed zone home-arpa as revision 13. Its files hold the updates of its journal. Start the server
tadoru zone checkpoint home-arpa
# zone home-arpa is at its files already in revision 13, and this run wrote nothing
```

`zone freeze` makes a hand edit of a dynamic zone safe. Where updates sit in the journal past the
files of the zone, it first writes them into `records.zone`, as a new revision. It then appends a
freeze to the journal. A zone whose files hold every update gets no new revision. The freeze records
the serial of the zone. The zone then answers as before, but it takes no update and no checkpoint
until its thaw. A zone with no journal gets one that holds the freeze alone. A second run on a
frozen zone writes nothing and says so. The command refuses a zone that the server stops, or whose
last update did not settle. It refuses a zone that the configuration does not hold, or that its
configuration turns off. It refuses a zone that serves its files, because nothing says which updates
its files hold. The refusal names the way out for its reason. Where the reason is `the journal is
missing, and the next update makes it again`, make one update of the zone first. Make a change of
its records through `POST /api/zones/{id}/records`, or an RFC 2136 update that its update policy
allows. A zone that `$INCLUDE` splits over more than one file takes no change through the records
route, so only the RFC 2136 update works there. The update makes the journal again, and then the
freeze works. [Troubleshooting](troubleshooting.md) lists the other reasons. The freeze puts the
files of the running revision of the zone into the configuration root, because the thaw reads them
there. Edit the files after the freeze, not before. An edit from before the freeze goes to the
directory `overwritten` of the state root, and the log names the copy. Where the disk does not take
the files, the command refuses the freeze. Correct the disk, then freeze the zone again. It also
refuses while a command waits that the next start settles. While the server runs, the command goes
to it over the socket. The server first waits for the updates of the zone that it already took, at
most for the deadline of a query. So they apply before the freeze. There a second run on a frozen
zone is refused, because a freeze whose answer was lost can have landed. With the server stopped,
the command takes the state root itself. The exception is a zone that is or was served signed, which
takes a freeze only from a running server. While the zone is frozen, `config edit`, `config apply` and
`zone import --replace` refuse to change its files. Edit them in the configuration root with an
editor instead.

`zone clock resume` ends a hold of the zone clock, the clock that the expiry sweep of a record
reads. A step of the wall clock and a start after a crash hold that clock. So do a lost or damaged
`aging.clock` and a failed write of it. No record expires while it holds. The resume trusts the wall
clock as it is, so set the clock of the host first. A wall clock that reads earlier than this build
is refused. The resume also ends the outage of a stopped server. So the clock holds back no record
whose expiry time fell while the server was stopped. While the server runs, the command goes to it
over the socket. With the server stopped, the command takes the state root and writes `aging.clock`
itself. A damaged `aging.clock` goes to `aging.clock.damaged` first. A resume makes no command in
the ledger: its record is a line of the log. On a host where no time client sets the clock, run the
command again once the server runs. Each start opens a new outage there, and only a resume ends it.
With the server stopped, the command prints a second line that says so.

```bash
tadoru zone clock resume
# resumed the zone clock: it trusts the wall clock now, and holds no record back
```

```bash
tadoru zone freeze home-arpa
# froze zone home-arpa at serial 7. Edit its files, then thaw it with `tadoru zone thaw home-arpa`. Until then it takes no change that does not come from its files. Start the server
```

`zone thaw` ends the freeze. It reads every file of the directory of the zone in the configuration
root, and checks the zone that they make. It makes that the zone in a new revision, and appends the
thaw to the journal. The zone then takes updates again.
Where the records changed, the serial in the SOA record must be ahead of the serial of the freeze,
so a secondary takes the change. The command refuses a change at the serial of the freeze, and names
both serials. With `--serial-bump`, it moves the serial for you instead. The SOA line of
`records.zone` takes the next serial by the `serial` scheme of the zone. The rest of the file stays
as you wrote it. A `records.zone` with an `$INCLUDE` line takes no bump, so raise its serial by
hand.

The thaw refuses a file that holds an older text of the server itself. A freeze of an older build can
leave one, and the thaw would take the changes since then away. Do what the refusal says, which is to
copy the file of the running revision there or to remove the older one, and thaw the zone again. If
you want the older text, change it in one place, and thaw the zone again. If a file is not there and
you want it gone, copy it there, thaw the zone, and then remove it.

For a zone that has no signing policy and is not held, the thaw keeps the serial ahead of the serial
witness too. The
witness holds the last serial that the apex of the zone served. An update or a move of the zone
while it was frozen can put that serial ahead of the serial of the freeze. So can an earlier zone at
that apex. A thaw with no `--serial-bump` whose serial is not ahead of it is refused, and the
refusal names the serial that `--serial-bump` writes. With `--serial-bump`, the serial moves past
the serial witness, with no change of a record needed. Where no serial inside 2^31 from the first
serial of the apex lies one step ahead of the serial of the freeze and ahead of the serial witness,
no thaw can move past it. The refusal names the way out for its case. Where a thaw from the serial
of the freeze can reach past the witness, the way out is a reset. Stop the server, run
`tadoru zone witness reset <apex>`, start the server, and thaw again. Where the apex served the last
serial inside that bound, the way out is a reset and a bump. Stop the server, run the reset, then
run `tadoru zone thaw --serial-bump` with the server stopped. Where the zone is frozen out of reach
of the witness, the way out is a bump. Stop the server, and run `tadoru zone thaw --serial-bump`
with the server stopped. In both of the last two cases, the next start moves the serial past the
witness in more than one step. These rules and ways out are not for a signed or a held zone. There the
witness holds the serial of the signed version, and the serial of `records.zone` counts from the serial
of the freeze alone. A `records.zone` that ends in a backslash that escapes nothing takes no bump
either, and the command names its line. A thaw refuses a `.zone` file of the zone that you changed
and that holds a backslash right before a CRLF line end. It does so with the bump and without it,
and names its line. It refuses a file that does not read, and names the line. It refuses a zone that
is not frozen, an edit that turns the zone off, and a directory without a `zone.toml` or a
`records.zone`. It refuses what the freeze refuses too. A refused thaw leaves the zone frozen and
its edit in the configuration root, so you can correct the edit and run it again. Where the new
revision is made and the thaw cannot be written to the journal, the command says so and fails. The
zone does not serve. No other change of the configuration is taken until the next start, which
writes the thaw. For a signed zone, the command says that the change is not settled, and the zone
keeps the answers that it had. The server then tries the thaw again before each new command, and at
the next start. With the server stopped, the thaw of a signed zone or a held zone is refused. While the
server runs, the command goes to it over the socket, and prints the revision that thaws the zone. A thaw of
a zone that is not frozen is refused there, because a thaw whose answer was lost can have landed. A
held zone answers SERVFAIL after its thaw too. With the server stopped, the command takes the state
root itself.

```bash
# Edit the records and raise the serial, then:
tadoru zone thaw home-arpa
# Or let the thaw raise the serial:
tadoru zone thaw home-arpa --serial-bump
# thawed zone home-arpa as revision 12
```

`zone journal remake` makes the journal of dynamic updates of a zone again, empty. Run it where the
server stops a zone for its journal, for example a lost or damaged journal, and the file cannot come
back. It also runs on a zone that serves its files and takes no update, because nothing says which
updates its files hold. The updates that the old journal held past the files of the zone are gone,
and the command says how many the server knew of. It names each update that waits for the zone, and
leaves it to the next start. It moves the old file to `updates.jnl.replaced`, and records the remake
in the audit. It needs the server stopped. Any other zone is refused, for example one whose missing
journal the next update makes again on its own. A journal that ends in a freeze is refused too,
because the new journal would drop the freeze. The exception is where the running revision thaws the
zone, the journal lacks the thaw, and the freeze is the one that the thaw follows. For a frozen zone
with a damaged tail, `zone journal cut` at the freeze is the way back. Where a run stops partway,
the next run finishes it and makes no other. Where the write of the new journal fails, the run
records nothing and says so, and the next run decides afresh. Where the record in the ledger fails,
the ledger may hold the remake or not, and the next run finishes it or decides afresh. Where a move
of a journal fails after that, the error says what the remake drops. The next run finishes it and
names the new journal alone. Where the record in place fails, the new journal is in place. The error
says what the remake drops. A run again or a start of the server records it in place where the
ledger did not. A run again that finds it recorded is refused, because the zone then replays. A new
remake is also refused where the zones that the next start serves after it break a rule. The rule
can be one of a set of zones, or a check across the files. The refusal names the rule, and [A target
that is an alias](troubleshooting.md#a-target-that-is-an-alias) says what to change.

```bash
tadoru zone journal remake home-arpa
# 3 updates of zone home-arpa that the server knew past its files are gone
# made the journal of zone home-arpa again as journal 5f0c…. Start the server
```

`zone journal cut` keeps the whole frames of a damaged journal up to a point, and drops the rest.
Run it where the server stops a zone because its journal is damaged or ends short. The default
point is the last good frame. `--at` names an earlier update to keep.

The command refuses a point past the last good frame. It refuses a point below the files of the
zone too. The updates past the point are gone, and the command says how many the server knew of.
It names each update that waits for the zone, and leaves it to the next start.

It moves the old file to `updates.jnl.replaced`, and records the cut in the audit. It needs the
server stopped. It refuses a zone whose journal the server can use. Where the good frames end in a
freeze, it cuts at the freeze and keeps it. The next start finds the zone frozen, and `zone thaw`
ends the freeze as usual. That is the way back for a frozen zone with a damaged tail. It refuses any
other point of such a journal, because the zone would thaw with no thaw. It refuses a cut that keeps
a freeze whose thaw waits for the start: start the server, which appends the thaw first. For a
journal that has no good frame, `zone journal remake` makes a new, empty journal. Where a run stops
partway, the next run finishes it and makes no other. Where the write of the new journal fails, the
run records nothing and says so, and the next run decides afresh. Where the record in the ledger
fails, the ledger may hold the cut or not, and the next run finishes it or decides afresh. Where a
move of a journal fails after that, the error says what the cut drops. The next run finishes it and
names the new journal and the point alone. Where the record in place fails, the new journal is in
place. The error says what the cut drops. A run again or a start of the server records it in place
where the ledger did not. A run again that finds it recorded is refused, because the zone then
replays. A new cut is also refused where the zones that the next start serves after it break a rule.
The rule can be one of a set of zones, or a check across the files, as for a remake.

`zone journal remake` and `zone journal cut` refuse a zone where the serial witness does not say
whether this server signs it. Start the server once, stop it, and run the command again.

```bash
# Keep up to the last good frame
tadoru zone journal cut home-arpa
# 1 updates of zone home-arpa past update 2 are gone
# cut the journal of zone home-arpa at update 2 as journal 5f0c…. Start the server

# Keep up to update 1
tadoru zone journal cut home-arpa --at 1
# 2 updates of zone home-arpa past update 1 are gone
# cut the journal of zone home-arpa at update 1 as journal 5f0c…. Start the server
```

A cut or a remake can fail to read the journal that it replaces, such as a damaged one. Then it
cannot say whether the zone was frozen. It prints a last line that says so, and the next start stops
the zone as `freeze-uncertain` until you state it:

```text
the freeze state of zone home-arpa is not certain after this cut, so the next start stops the zone with freeze-uncertain. Before that start, state it with `tadoru zone journal settle-freeze --not-frozen home-arpa`, or with `tadoru zone journal settle-freeze --frozen-at <serial> home-arpa` and the serial at the head of its journal where the zone was frozen
```

`zone journal settle-freeze` states whether a zone that the server stops as `freeze-uncertain` was
frozen, so that the next start serves it. It takes exactly one of two flags, and refuses neither
and both with `state one of --not-frozen or --frozen-at <serial>`, before it reads anything:

- `--not-frozen` states that no freeze stands. It writes no frame into the journal. Where an edit of
  the files of the zone waits in the configuration root, the command says so. The next start takes
  it in as an edit of a zone that is not frozen.
- `--frozen-at <SERIAL>` states that the zone is frozen at the serial at the head of its journal. It
  appends one freeze frame there, as `zone freeze` writes one. Where the journal ends in that freeze
  already, it writes no frame and records the statement alone. The serial is the check that you
  froze the version that the zone holds now. A thaw then compares your edit with it.

The server cannot check what you state. A zone that you froze and did not thaw is frozen; one that
you never froze, or thawed, is not. [The freeze state of a zone is not
certain](troubleshooting.md#the-freeze-state-of-a-zone-is-not-certain) says how to tell. The command
needs the server stopped, and records the statement in the audit with the uid of the process, as
`uid:1000`. It refuses a zone whose freeze state is certain. It refuses a journal that does not
read, with either flag, so cut or remake it first. It refuses `--not-frozen` on a journal that ends
in a freeze that stands. It refuses `--frozen-at` on a journal that is gone or on a zone that serves
its files. It refuses it on a journal that holds updates past its files. It refuses it at a serial
that is not the serial at the head of the journal. It refuses it where no thaw from that serial can
move past the serial witness. It refuses while an update, another command or a thaw of the zone
waits for the next start.

Where the journal ends in no freeze, `--frozen-at` writes one, and then it also refuses a file of the
zone in the configuration root that holds an older text of the server itself. Do what the refusal
says, which is to copy the file of the running revision there or to remove the older one, and run the
command again. Where a freeze stands already, or where the files do not read, the statement does not
look for such a file. The thaw does, and refuses it.

If a crash stops the command after its freeze frame, the next start ends the statement from the
journal. If you run the command again first, that run ends it, and says so. If a start cannot end
it, its log names the zone and this command, and the zone stays stopped. Until the statement ends,
`zone witness accept`, `raise`, `reset` and the export of a zone with the server stopped are
refused, and the refusal names the zone and this command.

A zone that this server signs with DNSSEC takes both flags, whatever serial the serial witness has
for it, because its thaw moves the serial of its files alone. The command refuses while a step of
the signing did not end, or where the serial witness does not say whether one did. After a restore
that lost the facts of the signing, the command reads the key files, as the next start does. Its
report then names the stop that this start gives the zone.

```bash
tadoru zone journal settle-freeze home-arpa --not-frozen
# stated that zone home-arpa is not frozen as command zone-journal-settle-freeze:home-arpa:1761480000.123456789
# the statement binds journal 5f0c… at update 2, with serial 9 at its head
# zone home-arpa serves again at the next start
```

### The serial witness

A secondary server follows a zone by its serial, and takes a serial only where it is ahead of the
one it holds. So a serial that goes back splits a secondary from this server with no word in a log.
So does one serial with two sets of records. The server keeps the part `serials` of `state.sqlite` to
prevent that. It holds, for the apex of each zone, the first and the last serial that the zone
served, and a digest of its records. Every change of a zone counts from it. Where it cannot say
which serials a zone served, the zone stops. It answers SERVFAIL for every name until a command of
`zone witness` names it, as [A zone that the serial witness
stops](troubleshooting.md#a-zone-that-the-serial-witness-stops) says.

The four commands of `zone witness` need the server stopped. They take the lock of the state root,
and refuse while the mark of a restore that did not finish stands. `accept`, `raise` and `reset`
write the audit row of their command first and settle it last, with the uid of the process, as
`uid:1000`. A command that did not finish is settled by the next start or command, which prints a
line for it. A command of `zone witness` never makes the witness. Where the witness is lost,
`accept`, `raise` and `reset` refuse with `the serial witness is lost` and its cause, and change
nothing, and `list` says so: start the server once, which makes it again with the mark of a lost
history. Where no start of this build made the witness yet, `accept`, `raise` and `reset` refuse,
and `list` says so: start the server once first. `list` changes no row and no page. Where the
state file needs a writer to read, such as a journal that a crash left, each command says to start
the server.

`zone witness list` prints each row. A row says the apex, the first and the last serial, and whether
it holds a digest. It says its state and the id of its zone. It says the time and the largest SOA
EXPIRE that it served. Then the command prints each row at or past 2^31 from its first serial, with
its way out. It prints also the end of the whole-zone time of each apex that has one, with the
serials that its zone must serve past. It writes nothing, not even the log beside the file, which
the next start or command folds in. So it lists no row while one waits.

```bash
tadoru zone witness list
# the serial witness was made at 2026-11-02 09:14:05 UTC, lineage 3c9e…
# home.arpa.: first 7, serial 12, served, digest, zone home-arpa, at 2026-11-02 10:01:44 UTC, max-expire 604800
```

`zone witness accept` writes a row for each zone of the running revision that the witness stops as
fenced or with a lost history. It writes the row from the serial and the records of the zone now,
and lifts those stops. Run it where no secondary holds a serial ahead of the one each zone serves
now. It keeps the first serial of a row that exists. It leaves a zone out, with its reason and its
way out, in three cases. Its serial is behind its row or too far ahead of it. Its serial equals its
row with other records. Or a frozen zone lies too far behind its row for a thaw to pass it. It
writes the others in one command, and then exits 1. It changes nothing, and exits 0, where no zone
is stopped so. On a zone that is frozen or `freeze-uncertain`, it writes the serial at the head of
the journal.

`accept` writes no row of a zone that this server signs, or that it served signed before. The files
of such a zone hold the serial of its source, and the zone served another one. So `accept` leaves
the zone out, prints its `raise`, and exits 1. No build signs a zone yet, so no zone is left out for
this cause now. The `raise` has a serial where the witness has a row: 10,000 past the last serial of
the row, or the last serial with room where that is nearer. This serial is an estimate. Where the
witness has no row, the command has `<serial>` in the place of the serial. To find the serial, ask
each secondary for the SOA of the zone. Give a serial ahead of the serial of each secondary. After
the raise and a start, ask the server for the SOA of the zone, and compare its serial with the one
of each secondary. If no serial is ahead of all of them, a secondary needs a fresh transfer.

In two cases the witness does not know which zones this server signed: after a restore of an archive
whose witness did not read, and after a start that could not read each key file. Then `accept` and
`raise` also read the key files in `secrets/dnssec` of the state root. A zone whose name has a key
file there counts as one that this server served signed. If a key file does not say its zone,
`accept` leaves each stopped primary zone out and names each such file with its way out. It still
accepts secondary zones. Before you move such a file away, run `tadoru zone witness raise` for its
zone, with a serial past the one of each secondary.

`zone witness raise <APEX> <SERIAL>` writes the row of one apex at a serial ahead of its row, with
no digest. Run it with the serial that the secondaries of the apex hold. Read it from a secondary,
as with `dig soa @secondary home.arpa`. The server cannot check it. The next start moves the zone at
the apex past it. For an apex with no row, the serial is its first and its last serial. For an apex
with a row, the first serial stays, and the serial must leave one more serial inside 2^31 from it.
From a first serial of 0, the highest that it takes is 2^31 - 2. On a zone that is frozen or
`freeze-uncertain`, the serial must also stay less than 2^31 - 1 ahead of the head of its journal.
The refusal names the thaw first. This last rule does not hold for a signed zone, because the journal
has the serials of its source. `raise` refuses a row at or past 2^31 from its first serial, and names
`reset`.

`raise`, `reset` and `accept` change no row of an apex while a step of its signing is open. They say
that the server must run first, which ends the step.

`zone witness reset <APEX>` starts the history of one apex again on purpose. The first serial of its
row becomes its last serial, which lifts a stop at the end of its history. Where no zone of the
running revision holds the apex, the row goes. A secondary that holds a serial of the history before
the reset can take the next serials for older ones. So the command prints what it needs: a fresh
transfer of the whole zone, or a wait until its copy expires.

A secondary zone serves the serial of its primary, so no start moves its serial past a row. The
commands read its copy as the next start reads it: `secondary.zone` in the directory of the zone
under the state root, with the ZONEMD check of the start. They move no file of it. `accept` writes
the row of a copy from its serial and its records. It leaves a secondary out where the start serves
no copy of it: no file, a file that does not read, or a copy that fails a ZONEMD check that its load
passed. It also leaves out a copy behind its row, or one at the serial of its row with other
records. The way out names a move of the serial of the primary, or a `reset`. A secondary with no
copy needs a `raise` with `--max-expire`. Give it the serial that the primary serves now, read with
`dig soa @<primary> <apex>`. `zone witness list` adds to the row of a secondary the serial of its
copy, or why it has none.

`reset` of the apex of a secondary deletes its row and keeps its whole-zone time. Then it deletes
`secondary.zone` and `secondary.checked` of the zone, and keeps `secondary.zone.damaged`. The next
start serves no copy, and the zone transfers again from its primaries. Its next copy starts a new
history at the serial that the primary serves. Where the delete fails, the command exits 1. Run
`reset` again before you start the server, as its line says. Do the same after a crash of `reset`.
Else the next start serves the old copy and writes its row again. A `reset` that finds no row and a
copy deletes the copy alone, with no audit row. Where the witness was lost, the line of a `reset`
also names the `raise` with `--max-expire` that lets the next copy load.

```bash
tadoru zone witness raise home.arpa 2026110204
# home.arpa.: first 2026110204, serial 2026110204, served, a new row
# home.arpa.: its whole-zone time ends at 2026-11-30 10:01:44 UTC (max-expire 2419200) and once `tadoru zone witness raise` with `--old-serials` names the serials that its secondaries can hold and it serves past them, since the serials of its old history are not known: until then, no IXFR answer of this node sends differences of the apex
# raise landed as command 7d1e…
```

`--max-expire <SECONDS>` of `accept` and `raise` is the largest SOA EXPIRE that a secondary of the
zone can hold. Each of the three commands writes the time until which this node answers every
incremental transfer of the apex with the whole zone. That time is the time of the command plus that
EXPIRE, or the largest EXPIRE that the row served, whichever is later. Left out, `accept` and
`raise` take the EXPIRE of the SOA of the zone at the apex in the running revision. At a secondary
with a copy, they take the expire that its load counted. That is the longest of three: the EXPIRE of
its SOA, the refresh plus the retry of the zone, and the time from its transfer to its deadline. A
`raise` of an
apex that no zone holds needs the flag, and is refused without it. So does a `raise` of the apex of
a secondary zone that holds no copy yet, which has no EXPIRE of its own. After a lost witness, no row says
what EXPIRE this node gave out, so give the largest that any copy of the zone carried. The server
cannot check it.

The whole-zone time also waits for a serial. A secondary that can reach this node finds a serial
equal to its own or behind it, and keeps its old copy. So does one that comes back before the
deadline. So the apex also sends the whole zone until two things are true. First, the zone before a
change serves a serial ahead of every serial that a secondary can still hold of the old history.
Second, the zone after the change does too. `reset` counts the first and the last serial of the
history that it ends, with the serials of an earlier whole-zone time of the apex. Some commands
cannot know them: `accept`, `raise` with no `--old-serials`, and a `reset` of a fenced row. A
`reset` of a row from a restore or from a build before this one cannot know them either. So they
count every serial. The apex then sends whole zones until `raise` names them. The line of each
command, and `zone witness list`, say what ends the wait.

`--old-serials <A..B>` of `raise` names them. It names every serial that a secondary of the apex can
still hold of its old history, reachable or cut off. The range runs from A forward to B, such as
`--old-serials 2026110100..2026110204`. Read each secondary for it, as for the serial of `raise`,
and give the range that holds them all: the server cannot check it. The range takes the place of the
one that stands. It is refused where it spans 2^31 - 1 serials or more, since no serial is ahead of
it. It is refused where it leaves out the serial that the row of the apex holds before the command.
It is refused where it leaves out an end of a range that stands and that a serial can pass, which
the server knows already. Run it after `accept`, once for each apex, and after a `reset` that
counted every serial.

```bash
tadoru zone witness raise home.arpa 2026110205 --old-serials 2026110100..2026110204
```

## `tadoru blocking`

Turn blocking off for a while, or on again, on a server that is running.
[Blocking](blocking.md) says what the switch is and why an untimed disable is safe.

```bash
# Off for ten minutes, then on again with no further command.
tadoru blocking disable 10m

# Off until you say otherwise.
tadoru blocking disable

# On again now.
tadoru blocking enable

# The switch, the setting and blocking in force, one line each.
tadoru blocking status
```

| Command            | Arguments                                 | Options |
| ------------------ | ----------------------------------------- | ------- |
| `blocking disable` | A duration, or none for until an `enable` |         |
| `blocking enable`  |                                           |         |
| `blocking status`  |                                           |         |

A duration is a number and a unit: `10m` for minutes, `2h` for hours, `600s` for seconds. A
timed disable longer than a day is refused, with the bound in the message.

Each of the three prints three lines: the switch, the setting `enabled` of `blocking.toml`, and
whether blocking is in force. Blocking is in force where the switch is on and the setting is true.
Where it is not, the third line says what keeps it off. So an `enable` while the setting is false
turns the switch on and then prints that the setting keeps blocking off. A server of an older build
reports the switch alone, until its restart after an upgrade, and the second line says so. A part of
the answer that the command does not understand comes after the lines that it can read, as a
refusal. The command exits non-zero. After `disable` or `enable`, the refusal says that the server
took the change of the switch, so the command need not be sent again.

None of these three has an offline form. The switch lives in the memory of a running server
and nothing else. A server that is not running has no switch for a command to reach.

## `tadoru cache`

Show what the cache holds at a name, or flush it, on a server that is running. Both go through the
socket as your own user, so on the machine they need no token.

```bash
# What the cache holds at a name, and the labels below it that hold something.
tadoru cache show example.com

# The next page of labels, after the one the last page ended on.
tadoru cache show com --limit 100 --after example

# The server's own answer, for a script.
tadoru cache show example.com --json

# Flush one name, or a name and every name below it.
tadoru cache flush www.example.com
tadoru cache flush example.com --below

# Flush everything.
tadoru cache flush --all
```

| Command       | Argument                         | Options                                |
| ------------- | -------------------------------- | -------------------------------------- |
| `cache show`  | A name, or none for the root `.` | `--limit N`, `--after LABEL`, `--json` |
| `cache flush` | A name, or none with `--all`     | `--below`, `--all`                     |

`--limit` takes 1 to 1000 labels, and it is 100 where it is left out. A longer list goes on over
more pages, and each page ends with the `--after` of the next one.

A flush also removes what answers the name from above. That is a denial of a name above it, and the
closest zone cut above it, unless that cut is the root's. So a domain that moved to a new provider
is asked about again at its new name servers. The command prints how many names, tailored answers
and zone cuts went.

With no server running, `cache show` and `cache flush NAME` are refused, because no cache is in
memory. `cache flush --all` then takes the state root's lock and deletes the snapshot on disk, so
the next start begins with an empty cache.

## `tadoru acme`

Replace the key of the ACME account with a new one. The server makes the account key at its first
order and keeps it. Rotate it where you think somebody copied it, for example from an old backup
that was not encrypted.

```bash
sudo systemctl stop tadoru
sudo -u tadoru tadoru acme rotate-account-key
sudo systemctl start tadoru
```

| Command                   | Argument | Options |
| ------------------------- | -------- | ------- |
| `acme rotate-account-key` | None     | None    |

The command asks the authority that `acme_directory` names in the configuration that is running. It
needs the server stopped, and it refuses where `node.toml` names no `acme_names`, or where the
server has made no account yet. Its requests take the outbound proxy of the configuration that is
running, not of the config root. They take the password in `secrets/node/`, as the requests of the
server do. A password that does not read, or that the proxy cannot carry, fails the command, and no
request goes direct. The authority checks the new key with the old one, so after it answers, the old
key signs nothing for the account.

The new key is written to the disk before the authority is asked. A refusal of the authority
deletes it, and the old key keeps signing. If the command stops in the middle, or the authority
answers with a server error, the new key stays beside the old one. Then run the command again
before you start the server. It first asks the authority whether the new key holds the account.
Where it does, the new key becomes the account key and the command ends. Where it does not, the
command deletes it and rotates again with the old key.

## `tadoru secret`

Write, clear or list the secrets of the server. A secret of the node is a file under
`secrets/node/` of the state root, such as the password of a PKCS #12 file. A secret that all nodes
share is a file under `secrets/shared/`. While the server runs,
the commands ask it over the socket, and the server makes the change. With the server stopped,
`secret set` and `secret clear` write the file themselves. That is the way out where the server
does not start because of a secret, for example after a restore of an older backup.

```bash
sudo -u tadoru tadoru secret set tls_pkcs12_password
sudo -u tadoru tadoru secret list
```

| Command        | Argument               | Options |
| -------------- | ---------------------- | ------- |
| `secret set`   | The name of the secret | None    |
| `secret clear` | The name of the secret | None    |
| `secret list`  | None                   | None    |

The names that `set` and `clear` take are:

- `tls_pkcs12_password`, the password of a PKCS #12 file. This node alone has it.
- `outbound_proxy_password`, the password of the user of the outbound proxy. This node alone has it.
- `oidc_client_secret`, the secret of this server as a client of an OpenID Connect provider. All
  nodes share it. The server stores it and does not try it.

`secret set` reads the value from standard input, never from the command line. From a file or a
pipe it reads to the end, as in `tadoru secret set tls_pkcs12_password < password.txt`. It removes
one final line break, `\n` or `\r\n`. The value is 1 to 1024 bytes of UTF-8, with no NUL and no
other line break. An `oidc_client_secret` is 1 to 1024 bytes of printable ASCII. No output of the
command holds the value.

On a terminal, `secret set` asks for the value. It turns the echo off before the question shows, so
the value is not shown, and it reads one line. Ctrl-C cancels: nothing is written, and the command
ends with exit code 130. Ctrl-Z stops the command with the echo back on, and `fg` asks again, with
nothing kept of what was typed before. A `kill -9` of the command leaves the terminal with its echo
off. Then `stty echo` puts it back.

`secret clear` removes the secret. A secret that is not set is no error: the command ends with exit
code 0.

### The provider of the client secret

The server stores `oidc_client_secret` for one provider. A write stores three settings of `[oidc]`
in [`sign-in.toml`](configuration.md#sign-intoml-how-people-sign-in) beside the value: `issuer`,
`client_id` and `metadata_url`, as the configuration in force has them. The three are compared byte
for byte, so `https://id.example` and `https://id.example/` are two providers. After a change of one
of the three, write the secret again. This version offers no login at a provider yet, so it sends
the secret nowhere.

If `issuer` or `client_id` is empty at the time of the write, the value is stored with no provider.
`tadoru secret set` says so, and `PUT /api/secrets/{name}` answers `"bound": false` with a `note`.
Set the two, then write the secret again. A secret that an older version wrote has no provider too,
so write it again. Where the value is stored with a provider, the command and the answer name the
issuer and the client id.

A write reads the settings of the configuration in force. While the server runs, the write is
refused where the configuration on the disk is not the one that serves. With the server stopped,
the command compares the three settings of `sign-in.toml` in the config root with those of the
active configuration. Where they differ, or where the file of the config root does not read, the
command refuses. Start the server once, so that it takes your edit, then run the command again.

The file of a secret with a provider has four lines: the value, the issuer, the client id and the
address of the metadata, which can be empty. The server never shows the value. So before you go back
to an older version, have a copy of the value, or make a new secret at the provider, and then clear
the secret. Write it again with the older version. An older version reads a file with a provider as
unreadable, with the reason `bad_character`, or `too_large` for a long file. Its backup with a
passphrase is refused while such a file is there, and it refuses a backup that holds such a file.

### While the server runs

The commands go over the socket, as root or as the user of the server, and need no account. The
server takes the word of the operating system for these two users on the socket, as for an admin
on these routes alone ([Accounts](accounts.md)). Another user is refused by the server.

- The command finds a running server in two ways. Run as the user that owns the state root, it takes
  the lock of the state root first. It asks the socket only where a server holds the lock. Run as
  another user, such as root, it takes no lock and asks the socket.
- Before anything goes out, it checks the process that answers on the socket. Its user must be the
  owner of the state root, and it must be the process that holds the lock of the state root. So a
  process on the socket beside a stopped server, or a server of another state root, gets nothing,
  for root too. Each request after goes over that one connection.
- The command reads that proof from the kernel: one open file of the process on the socket is the
  `owner.lock` of this state root, and `/proc/<pid>/fdinfo` lists its `flock` with the inode of that
  file. A server that is not dumpable keeps its open files from its own user, as one whose binary
  has file capabilities does: the container image, and a checkout after `setcap`. The command then
  reads `/proc/locks` for the `flock` of that process, with the device and the inode of the file.
  The `/proc` must be of the pid namespace of the command. The command refuses while the server
  runs where `/proc` does not show the process, as with `hidepid`, where it reads `/proc/locks` and
  the kernel lists the lock on another device than `stat` gives, as on btrfs, and on a system with
  no such `/proc`, as macOS. Run it with the server stopped there.
- `secret set` asks for the list first. So a server that refuses this user, or knows no secret of
  that name, refuses before the value is asked. Then the server tries the value on a certificate
  source that reads it, writes it, and reloads. An older server that has no shared secret gets no
  value of one.
- Once the command has asked the server, it never writes the file itself, whatever the answer.

Each change prints what the server did with it:

| The line says                                            | Means                                                                  |
| -------------------------------------------------------- | ---------------------------------------------------------------------- |
| `The certificate opened with it, and serves the next handshake` | The certificate of `tls_pkcs12_file` serves with the new value  |
| `The next request through the outbound proxy takes the change`  | A user of the outbound proxy is set, and the next request reads it |
| `No source of the running configuration reads it`        | Nothing reads the secret now. The next source that does reads it         |
| `The server stored it and did not try it`                | A shared secret is in place                                             |
| `and that stays, but the reload after it failed`         | The value is in place, and the old certificate keeps serving. The command ends with 1 |

### The list

`secret list` prints one line for each kind of secret that no account holds, set or not:

```
tls_pkcs12_password (node): set, changed 2026-11-18 10:00:00 UTC
outbound_proxy_password (node): not set
oidc_client_secret (cluster): set, unreadable (wrong_mode)
```

The word after the name says which nodes have the secret: `node` for this node alone, and `cluster`
for a secret that all nodes share. The other lines are the keys that the server keeps: `tsig_keys`,
`acme_account_key`, `acme_certificate_key`, `self_signed_key`, `transfer_identity_key`,
`zone_signing_keys` and `setup_token`. For these, the time is that of the newest file. No line holds
a value or a path.

A secret that does not read says `unreadable`, with a word for the reason. [A secret of the node that
is unreadable](troubleshooting.md#a-secret-of-the-node-that-is-unreadable) gives each word. A line
`not known (unfinished)` says that the look did not end in time, or that another one ran. Run the
command again.

With the server stopped, `secret list` reads the files itself, under the lock of the state root. It
says what the next start finds, and changes nothing. While a server starts or stops, it holds the
lock and does not answer yet, so the command refuses. Run it again then.

### The answers of a change

A change that the server refuses, or never gets, says `nothing changed` and why, in the words of the
command. It never prints the words of the server, which could hold what it was sent. A change whose
answer did not come says `it is not known whether` it changed. Then run it again: the same command
ends in the same state, also over a change that another admin made in between. `secret list` shows
whether the secret is set and readable, but not which value is in place.

### With the server stopped

```bash
sudo systemctl stop tadoru
sudo -u tadoru tadoru secret set tls_pkcs12_password
sudo systemctl start tadoru
```

No request tries the value, and the next start reads it. A write of `outbound_proxy_password` is
held to the kind of the proxy of the active configuration, as the server holds it. A password that
the proxy cannot carry is refused, and nothing is written. The configuration is read in the state
root that the command locked. A write of `oidc_client_secret` reads `sign-in.toml` there and in the
config root ([The provider of the client secret](#the-provider-of-the-client-secret)). Every other
value meets only the rule of a value above. Both commands need the state root to themselves:

- They run as the account that owns the state root, usually `tadoru`. Run as root, or as another
  user, over a state root of `tadoru`, they refuse. A file of another owner stops the next start
  again.
- They take the lock of the state root before they read the value, and hold it until they end. So a
  start of the server while `secret set` waits for the value is refused.
- They refuse a state root with no `owner.lock`. A start of the server makes the state root and
  that file, also a start that fails, such as one that a password stops. So on a new installation,
  start the server once first.
- They refuse while the mark of a restore that did not finish stands.
- They use the state root that they found when they started. If the path names another directory
  while they run, they write nothing there.

### Exit codes

Each command ends with exit code 0 where the change is in place and synced. It ends with exit code 0
where a clear finds nothing to clear, and where the list came. It ends with exit code 1 where a
change failed, was refused, or is not certain, and where the reload after a change failed. Run it
again then: the same change again ends in the same state. A cancel at the question ends with 130,
and a name that is not a secret with 2.

## `tadoru tsig`

Add, remove or list the TSIG keys of the server. A TSIG key is a name, an algorithm and a secret
that this server shares with a peer, to sign zone transfers, updates and NOTIFY messages. The keys
are in one file, `secrets/tsig/keys.toml` under the state root, of mode 0600 in directories of mode
0700. While the server runs, the commands ask it over the socket, and the server makes the change.
With the server stopped, they read and write that file themselves. That is the way to see and
change the keys where the server does not start.

```bash
sudo -u tadoru tadoru tsig add xfr.example.com
sudo -u tadoru tadoru tsig add old.example.com --algorithm hmac-sha1 --secret-file old.key
sudo -u tadoru tadoru tsig list
sudo -u tadoru tadoru tsig remove xfr.example.com
```

| Command       | Argument            | Options                                              |
| ------------- | ------------------- | ---------------------------------------------------- |
| `tsig list`   | None                | None                                                 |
| `tsig add`    | The name of the key | `--algorithm`, `--secret-file`, `--secret-text-file` |
| `tsig remove` | The name of the key | None                                                 |

The name of a key is a domain name, with or without its last dot. It is not the root, and it is at
most 128 octets in wire format. It is kept and shown in lower case, and a name that is in place in
any case is refused. `remove` takes the name in any case.

`--algorithm` is one of `hmac-sha1`, `hmac-sha1-96`, `hmac-sha224`, `hmac-sha256`,
`hmac-sha256-128`, `hmac-sha384`, `hmac-sha384-192`, `hmac-sha512` and `hmac-sha512-256`, in any
case. It is `hmac-sha256` where it is not given. A name with a number after the hash, such as
`hmac-sha256-128`, sends a MAC cut to that many bits.

### The secret

With neither secret flag, `add` makes a secret as long as the output of the hash, 32 octets for
`hmac-sha256`, from the random generator of the system. It prints it once, on standard output
alone, as a `key` clause that BIND and many other servers read:

```
key "xfr.example.com" {
    algorithm hmac-sha256;
    secret "<base64>";
};
```

Give that clause to the peer, as in `tadoru tsig add xfr.example.com > xfr.key`, and an
`include "xfr.key";` on the side of BIND. No command shows the secret again. `add` makes no secret
for `hmac-sha1` or `hmac-sha1-96`, which exist for an old peer: give the secret of that peer.

`--secret-file PATH` reads the secret as base64 with its padding, as most key files write it.
`--secret-text-file PATH` reads it as text, whose octets are its UTF-8, with no NUL and no line
break. Give one of the two at most. Either one removes one final line break, `\n` or `\r\n`. The
secret is 16 to 512 octets. `-` reads standard input, from a pipe or a file, as in `tadoru tsig add
old.example.com --algorithm hmac-sha1 --secret-file - < old.key`. A terminal there is refused,
because a secret typed there would show. A secret never goes on the command line, where `ps` and
the history of the shell show it. The file is read before anything else, so a secret that breaks a
rule changes nothing.

With a secret given, `add` prints one line, such as `the key old.example.com is added: hmac-sha1, 20
octets`. No output of the command holds a secret that was given, and no output but the clause holds
one that was made.

### The list

`list` prints one line for each key, in the order of the names, with no secret:

```
old.example.com: hmac-sha1, 20 octets, given, added 2026-12-04 10:05:00 UTC
xfr.example.com: hmac-sha256, 32 octets, made by the server, added 2026-12-04 10:00:00 UTC
```

A line also names each setting of the running configuration that names the key, such as `, used
by zone example-com at transfer.allow[0].key` or `, used by server.toml at
zones.transfer.allow[0].key`. With the server stopped, the command reads the active configuration
of the state root, which the next start runs. Where that configuration does not read, the list
prints the words of the fault and the keys with no setting, and ends with exit code 1.

`remove` of a key that the running configuration names is refused, with the server running or
stopped, and the words name each setting. With the server stopped they read `nothing changed: the
active configuration names the key xfr.example.com, at zone example-com at transfer.allow[0].key`.
With the server running they read `nothing changed: the revision in force names the key
xfr.example.com, at zone example-com at transfer.allow[0].key`. Take the key out of each setting,
then remove it. A name that a setting names is refused this way also where the server holds no key
of it, as the API answers it. With the server stopped, a configuration that does not read refuses
the remove, because a key in use must not go unseen.

It prints `no TSIG key` where there is none. Where the key file does not read, it says `the key
file does not read`, with the word of the health report, and ends with exit code 1. Then `add` and
`remove` refuse too, because a change would replace keys that they cannot see, and the file stays as
it is. Fix the file, by the rule of a secret of the node, and run the command again: a regular file
of the account that runs the server, of mode 0600.

### While the server runs

The commands find the running server, check it and talk to it as the commands of [`tadoru
secret`](#tadoru-secret) do. They go over the socket as root or as the user of the server, and need
no account. Run as the user that owns the state root, a command takes the lock first, and asks the
socket only where a server holds it. Run as another user, such as root, it takes no lock and asks
the socket. Before anything goes out, it checks that the process on the socket is of the owner of
the state root and holds its lock. Once a command has asked the server, it never writes the file
itself, whatever the answer.

The command prints no free text of the server, such as the `detail` of a refusal, which could hold
what the server was sent. It prints its own words for each answer: `nothing changed` and why for a
refusal, and `it is not known whether` for a change whose answer did not come or does not say. From
an answer, it prints a key name only where the name reads as a domain name, a zone only where it is
a zone id, and a setting only where it is a setting that names a key, such as
`transfer.allow[0].key`. An answer with other text there does not read, and the command says so. A
change is done only where its answer names the key that was asked, and for `add`, its algorithm and
the length of its secret too. A secret that the server made goes from its answer to the clause on
standard output, and nowhere else. `remove` of a key that the running configuration names is
refused, and the words name each setting.

### The rules of the state root

With the server stopped, the commands follow the rules of `secret set` and `secret clear`:

- They run as the account that owns the state root, usually `tadoru`. Run as root, or as another
  user, over a state root of `tadoru` with no server running, they refuse. A key file of another
  owner gives the server no key at its next start.
- They take the lock of the state root and hold it until they end. A lock that another command
  holds, with no server on the socket, is refused, with what was seen.
- They refuse a state root with no `owner.lock`, and the mark of a restore that did not finish.
- They use the state root that they found when they started. If the path names another directory
  while they run, they write nothing there.

### Exit codes

Each command ends with exit code 0 where the change is in place and synced, and where the list
came. It ends with 1 where a change was refused, failed or is not certain:

- A key whose sync after the rename failed is in place, and a crash can still lose it. A made
  secret is still printed, because no later command can give it. After a crash, `tadoru tsig list`
  shows whether the key is there. Where it is gone, add it again.
- A change whose result is not known says `it is not known whether`. `tadoru tsig list` shows
  whether the key is there. A secret that was made for that change is lost: where the list shows
  the key, remove it and make it again.
- A made secret that did not reach standard output, as through a closed pipe, is lost with it: the
  key is in place, so remove it and make it again.

## `tadoru transfer`

The client identity of zone transfers is the key and the certificate that this node shows to a
primary that asks for mutual TLS, when a secondary zone names `primary_client_certificate = true`
([Zones](zones.md)). A primary allows this node by the pin of the key. `tadoru transfer identity`
prints that pin, and makes the identity where the node has none.

```bash
sudo -u tadoru tadoru transfer identity
sudo -u tadoru tadoru transfer identity --make
sudo -u tadoru tadoru transfer identity --replace --pin mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=
```

| Command             | Argument | Options                            |
| ------------------- | -------- | ---------------------------------- |
| `transfer identity` | None     | `--make`, `--replace`, `--pin PIN` |

Without an option, the command prints two lines. The first is the pin of the key and the fingerprint
of the certificate:

```text
key SHA-256 mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=, certificate SHA-256 3F:9A:...:C1
valid from 2026-11-30 00:53:20 UTC until 2036-11-27 00:53:20 UTC
```

Give the key SHA-256 to each primary, as an entry of `client_certificate` of its transfer rule. The
certificate is valid for ten years, and nothing renews it: the pin stays until a replace.

- `--make` makes the identity where the node has none, and is refused where it has one. A zone that
  names `primary_client_certificate = true` makes it too.
- `--replace` makes a new identity, with a new pin, in place of the one in force, or makes the first
  one where none is. Each primary that pinned the old key then refuses this node until it gets the
  new pin, so run it on purpose. The two options are refused together, with exit code 2.
- `--pin PIN` goes with `--replace`, and is refused without it, with exit code 2. It names the key
  SHA-256 that the command printed before, or `none` where it printed none. The server then replaces
  the identity only where that one is still in force. Where another admin replaced it first, the
  command says `nothing changed`, and the new key of that admin stays. Without `--pin`, a replace
  takes the place of whatever is in force.

Both ask the server, which makes the identity. The key never leaves the server and is not printed.

### While the server runs

The command goes over the socket, as root or as the user of the server, and needs no account. The
server takes the word of the operating system for these two users on the socket, as for an admin on
these routes alone ([Accounts](accounts.md)). The command finds the server, and checks the process
that answers, as [`tadoru secret`](#while-the-server-runs) does. Once the command has asked the
server, it never reads or writes the files itself.

A read asks once and never tries again. Where the server answers that a backup or a change of the
identity holds its store, the command says so, shows no pin, and ends with exit code 1: the server
never shows the old pin while a change is not settled. Run it again in a few seconds. If it stays
busy, an earlier change did not settle: the next change of the identity tries the put-back that it
owes first, and a restart of the server loads the store again.
[A client identity that the API will not show or make](troubleshooting.md#a-client-identity-that-the-api-will-not-show-or-make)
gives each answer.

A make is never sent twice. A refusal says `nothing changed` only where the server made nothing. An
answer that does not come, or that the command does not know, such as a request that outlasted its
bound, says `it is not known whether the client identity changed`. Then run `tadoru transfer
identity` and compare the key with the one you had, before you run the make again.

The reason that the server gives for an identity that does not read, or a store that does not open,
is printed after the words of the command, with each character outside printable ASCII written as
`\u{..}` and at most 512 characters.

### With the server stopped

With no option, the command reads `pki/transfer-client/` and writes nothing: it removes no directory,
syncs nothing and takes no lock of the store. It runs as the account that owns the state root,
usually `tadoru`, and holds the lock of the state root until it ends, as `tadoru secret` does, with
the same refusals. It judges the files as the server does at its start, so an identity that the
server calls unreadable is unreadable here too. A third line says that the files were read. `--make`
and `--replace` are refused with `nothing changed`: start the server first.

### Exit codes

Exit code 0 where the command printed an identity, or made or replaced one. Exit code 1 for every
refusal, failure or answer that is not known: no identity yet, an identity that does not read, a
store that does not open, a busy store, an identity that exists, one that is not the one of `--pin`,
a `--pin` that does not read, a server that refused the user, an older server, and a make whose
result is not known. Exit code 2 for options that cannot go together.

## `tadoru health`

Say whether the server on this runtime directory is serving. A supervisor reads the exit
code, and you read the line.

```bash
# One line, and exit zero where the server is serving.
tadoru health --data-dir ./data --runtime-dir ./data/run

# What the endpoint said, for a script.
tadoru health --data-dir ./data --runtime-dir ./data/run --json
```

```
ok, revision 12, 3 of 3 blocklists serving, query log ready
```

Zero means the socket answered. That is the whole of it, and it is the only thing a server can
honestly report about itself. A server that cannot answer this does not answer a query either.
Anything else is non-zero, which is no server answering or a socket that is not there.

It says nothing about whether a client can reach your DNS port. A published port that is wrong,
or a listener on an address nobody routes to, both leave this answering zero. Use `dig` against
the address a client uses for that.

A `bootstrap.toml` this command cannot read does not stop it. That file names the runtime
directory, and a refusal here restarts a server that was answering. So the command writes two
lines about the file and asks a socket under the flags and the built-in defaults instead. The
second line names that directory. Read it where you run two servers on one machine: the socket
it names belongs to whichever server put it there.

Some things in the answer do not make it fail. A change that was refused in the past stays in
the answer after the server recovers. A check that failed on it calls a server unhealthy for
ever, because of one bad edit. A blocklist serving no rules does not either, because the server
keeps answering and the list keeps whatever it held. The line says each where it is there, so you
read them without the exit code changing.

The line names the state of the query log after the blocklists, and the `query_log` field of
`--json` holds the same word. `opening` means the server is still opening the log: it checks the
place of the log and opens its files. The rows of those queries wait in memory. `ready` means the
log is open and the routes of the log answer. A later write that fails does not change this
field: where the log then takes no row until a restart, `telemetry.writes_stopped` of `--json`
says so, and the line adds `query log writes stopped`. `off` means the log did not open, so
nothing is written until the next start, and the log routes answer 503. The exit code stays zero in
all three, because DNS answers without the log. [While the log opens](query-log.md#while-the-log-opens) says more.

A query log in memory says so, and a log that is off says why, in the word of
`telemetry.off.reason` of `--json`:

```
ok, revision 12, 3 of 3 blocklists serving, query log ready in memory
ok, revision 12, 3 of 3 blocklists serving, query log off: not_memory
```

In every state, the line then names what the flow of the log reports. A log that is `ready` can
still drop questions or refuse reads, and these words say why:

- `query log full` while the log lacks room: for its input, for its start, or for a seal or the
  daily lists of its counts. Questions drop while its input is refused or a seal waits.
- `query log writes stopped` while the log takes no row until a restart.
- `query log damaged` where a start or a read of the log found damage, which `telemetry.damaged` of
  `--json` names file by file.
- `query log counts wait` while a seal of the counts waits, and every question drops.
  `query log counts stopped` where the counts write nothing in this run. `query log counts from` a
  month, in memory, where a delete for room left the counts no older than that month.
- `query log redaction waits` while the job of a redaction waits and goes on by itself, and
  `query log redaction stopped` where it stopped or stalled: the routes of the log answer 503 until
  a restart. `query log redaction restarted 5 times` where the starts went on with one job more
  than 3 times.

The line adds `an old copy of the query log at` its directory while a change of
`telemetry_storage` left one. A word that this build does not know, from a later server, reads as
`other`. The `telemetry` object of `--json` holds the whole report: the place that `node.toml` asks
for, the place where the log runs, and each reason. None of them changes the exit code.

The line also names the clock, where no time client set it yet or where it reads earlier than this
build:

```
ok, revision 12, 3 of 3 blocklists serving, query log ready, clock unconfirmed: time servers answer unvalidated
```

The names of the time servers then answer without DNSSEC validation, so a time client can reach
them and set the clock. With `clock wrong`, other signed names fail until the clock is right. The
exit code stays zero in both cases, because a restart does not set a clock. The `clock` object of
`--json` holds the whole report.

The line also counts each zone turned off, and each zone that takes no dynamic update as its
journal says:

```
ok, revision 12, 3 of 3 blocklists serving, query log ready, 1 zone stopped
```

A zone turned off answers no name, because its `zone.toml` sets `enabled = false`. A stopped zone
answers SERVFAIL for every name in it. A zone that the line names as serving files answers from its
files. The answers of an unsettled zone can hold an update that did not finish. A frozen zone
answers as before until its thaw. The line says how many frozen zones have been frozen for more than
a day. A freeze that was forgotten refuses every update of a DHCP server with no other sign. None of
them takes a dynamic update. The `zones` list of `--json` names each zone and the reason. A zone
frozen for more than a day also carries a `note`. The note is in its own entry or in the entry of
another state that it is in too. `tadoru zone list` gives the time of the freeze. The exit code
stays zero, because the rest of the server answers. [A zone that answers SERVFAIL, or takes no
update](troubleshooting.md#a-zone-that-answers-servfail-or-takes-no-update) says what each state
means.

The line also counts each zone that this server signs and whose signatures need a look, such as `1
zone late with new signatures`. It counts the names that the server holds back with no zone turned on there,
and it says where the signing waits for a proof of the time:

```
ok, revision 12, query log ready, 1 zone late with new signatures, the signing waits for a proof of the time
```

The `zones`, `withheld_names` and `signing_clock` fields of `--json` give the reason and what to do.
The exit code stays zero, because the server answers.

The line also counts each listener with a device whose sockets do not hold the device of its name,
as the server last read them. The server reads them every 10 seconds:

```
ok, revision 12, 1 listener with sockets on a device index that no device has now
ok, revision 12, 1 listener whose device has another name now
```

The first is a device that is gone. It can also be a device that was deleted and made again under
its name, such as by `wg-quick down` and `wg-quick up`. Those sockets take no query. Where the
device is gone, restart the server once it is back. Where it was made again, a restart binds the
sockets to the device that has the name now. The second is a device that was renamed, whose sockets
take its queries under its new name. A restart binds the device that `node.toml` names, so it fails
until a device has that name. A listener with sockets in both states counts in both parts, and a
state from a later server counts as `in another device state`. The `listener_devices` list of
`--json` names each listener, its list, each state with its sockets, and the entry that a restart
binds. The exit code stays zero, because the command says whether the server answers on its socket,
and it does. Whether to restart is a separate choice: a start while the device is still missing
fails, and every other listener stops with it. [A listener on a device that answers
nothing](troubleshooting.md#a-listener-on-a-device-that-answers-nothing) says what to do for each
state.

The line also says what holds a record past its expiry time in a zone with `record_expiry`. It names
the zone clock and the [clock gate](glossary.md#clock-gate). It gives the count of the zones whose
last removal a check refused or that failed. A failed write of `aging.clock` comes with what to
change before the resume:

```
ok, revision 12, zone clock held until the resume, aging.clock not written (directory-sync): put the state root on a file system that syncs a directory, then run `tadoru zone clock resume`, 1 zone with a refused expiry sweep
```

The `expiry` object of `--json` holds the whole report, with `way_out` in the words of the server.
The exit code stays zero, because DNS answers all the same.
[A record past its expiry time is still there](troubleshooting.md#a-record-past-its-expiry-time-is-still-there)
says what to do for each reason.

With `tls_self_signed = true`, the line gives the state of the certificate that the server made and
its two fingerprints. You compare them with what a browser or a client shows. Before its first
certificate serves, the line gives the state alone:

```
ok, revision 12, self-signed certificate ok, SHA-256 3F:9A:...:C1, key SHA-256 mN2v...Ps8=
ok, revision 12, self-signed certificate renewal_failing, and none serves yet
```

The `certificates` list of `--json` holds the `problem` and the `fingerprints`. The exit code stays
zero. [A certificate that the server makes](encrypted-dns.md#a-certificate-that-the-server-makes)
says what to compare.

So this answers "is it running", and the endpoint answers "is it doing its job". Read
`blocking.ok` from `--json`, or the health route over the API, for the second question. A
supervisor that restarts a server over an empty blocklist restarts it for ever. The list comes
back from a fetch rather than from a restart.

It needs no credential, because the health endpoint needs none. It is also what a container
health check runs, since there is no `curl` in the image.

## `tadoru debug-bundle`

Write one small archive for a report of a bug. It says what the server runs on and what it is
configured to do, and it names nothing of yours.

```bash
# Write the archive as the user of the server, in a folder that this user can write.
# Then take a copy that you can read and attach.
sudo -u tadoru tadoru debug-bundle --output /tmp/report.tar.gz &&
  sudo install -m 600 -o "$USER" /tmp/report.tar.gz ~/report.tar.gz
```

```
wrote /tmp/report.tar.gz
  README.txt, 2001 bytes
  manifest.json, 688 bytes
  versions.json, 283 bytes
  config.json, 9328 bytes
the user 998 owns the file, and its mode is 0600
read it before you share it
```

Read the archive before you share it. Each file in it is text. The command sends nothing
anywhere, and it opens no network socket. Without `--output`, the archive goes to the current
directory, under a name with the time.

| File            | Holds                                                                     |
| --------------- | ------------------------------------------------------------------------- |
| `README.txt`    | What each file is, and how to read it                                     |
| `manifest.json` | The files, whether a connect to the socket of the server worked, and each missing part with the reason |
| `versions.json` | The versions of the command and of the server, the system, the kernel, the memory and the free room of each root |
| `config.json`   | The settings of the saved revision, and the check of each file of the config root |
| `health.json`   | The health of the server, with no words of a problem                      |
| `counters.txt`  | The metrics, in the text form of Prometheus                               |
| `log-places.json` | Each place in the source that logged a warning or an error, with a count and two times |
| `log-lines.txt` | Only with `--include-log-text`: the text of the newest warnings and errors of the log |
| `revisions.json` | The newest 50 changes of the configuration: the files and the settings of each, and no value |

A stand-in, such as `zone-1` or `private4-2`, replaces each name and each address. One name has one
stand-in in the whole archive, so a reader sees that two settings name the same zone. The end of a
certificate shows as its day alone, because the exact second finds it in public logs. The label
says what it is: `private4` is a private IPv4 address. Passwords, keys, notes, paths and the names
of your own block and allow entries are not in the archive. A text that the command does not know
shows as `other`.

`--include-log-text` adds `log-lines.txt`, which is raw text with no stand-ins. It holds the warnings
and errors that the server still has in memory, at most 1 MiB of the newest, and no line of another
level. It can hold names of accounts, names and addresses of clients and of other servers, such as a
forwarder, names of zones and of their records, names that clients asked for, paths, and a secret that
stands in a wrong setting. The command prints this before it reads or writes anything. The other files
keep their stand-ins, and `log_text` in the manifest says that the flag was there. Without the flag, no
text of the log leaves the server. Do not share an archive that you wrote with the flag.
[Report a bug](troubleshooting.md#report-a-bug) says what to share in its place.

`server` in the manifest is `connected` where a connect to the socket worked and `not_connected`
where nothing listens there. It is `unknown` where the command cannot tell, for example because
`bootstrap.toml` does not read and no flag names the runtime directory. The command asks a server
only where the process on the socket holds the lock of the state root, as `tadoru secret` does. So
the archive never holds the configuration of one server and the health of another.

`config.json` holds the saved revision, which is the one that the pointer in the state root names.
`same_revision` in the manifest says whether the server ran that revision, and it is `null` where
one of the two is not known. During a change they can differ. A zone whose name differs between them
can then have two stand-ins. Some settings act only after a restart. Where there is no saved
revision, or where it does not read, `settings` holds the files of the config root, and `from` says
so. An absent file shows its defaults. A file that the command did not reach is `not_seen` and shows
no settings.

For each file of the config root, `config.json` says what the check refuses in it, and
`same_as_saved` says whether the saved revision holds the same bytes. It is `null` where the two
were not compared, for example because one of them did not read. The check reads one file at a time,
so it misses a conflict between two files.

The entries of the settings take at most 384 KiB and those of the checks at most 128 KiB. The
manifest counts the entries that did not fit.

The command works with the server running or stopped, and takes no lock. It reads the files of the
configuration and opens no file of a secret. It opens no file of the config root that is not
configuration, and says how many it left. That number leaves out the hidden and temporary names that
the server skips, and the stray files under `zones/`, which have their own entries. Run the command
as the user of the server or as root. Another user is refused.

The command reads both sources again where a change of the configuration comes in the middle. The
manifest says `changed` where another change follows. It looks at 20,000 names of each source at
most, and says `too_many_names` where there are more.

The files after `config.json` and the version of the server come from a running server, through its API
socket. `counters.txt` needs `metrics_listen`, because the server counts nothing without it. A
metric, a label or a field of the health that the command does not know stays out, and
`unlisted` counts it. A part that does not come never stops the others. The command prints it as
missing, and the manifest holds the same word:

| The word       | Why the part is missing                                                    |
| -------------- | -------------------------------------------------------------------------- |
| `no_server`    | Nothing listens on the socket                                              |
| `other_server` | The process on the socket does not hold the state root that the command reads. Name both with `--data-dir`, or with `--state-dir` and `--runtime-dir` |
| `unproven`     | The command could not see whether the process on the socket holds the state root, or there is no state root. Run it on Linux, as the user of the server or as root, in the container of the server where it has one |
| `no_answer`    | The server did not answer in 40 seconds. The command then asks nothing more |
| `broken_off`   | The connection ended before the whole answer came. The command still asks for the other parts |
| `not_asked`    | `bootstrap.toml` does not read, so the socket can be that of another server. Name the runtime directory with `--runtime-dir` |
| `refused`      | The server refused the request. A server of an older version has no such route, and another report can run now |
| `damaged`      | The answer is not one that this command reads                              |
| `not_measured` | The server keeps no counters, because `metrics_listen` is off or did not bind |
| `too_large`    | The part is past its bound. `left_out` counts the entries that stayed out. It is absent where the server cut the counters itself, and where the whole part stayed out: the health past 256 KiB, or an answer past 4 MiB |

The output is a new file with mode 0600, and the account that runs the command owns it. The command
refuses a path that exists, a link too, and a path in the config root or the state root. It does
not see a bind mount of a folder inside one of these roots, so name no path in such a mount. A
write that fails leaves no file. A command that is killed in the middle of the write leaves a part
of the archive at the path.

A `bootstrap.toml` that does not read does not stop the command, because it can be the bug. The
command then prints the roots that it uses instead, and the manifest names the file as unreadable.
The messages of the command in the terminal can name paths. They are no part of the archive, so
read them too before you share them.

The exit code is 0 where the archive is written, 1 where it is not, and 2 for a wrong argument.

## `tadoru dig`

Ask one DNS server one question, from this process, over UDP, TCP, DoT, DoH on HTTP/2 or HTTP/3, or
DoQ. It asks what `POST /api/dns-client` asks ([The DNS client](dns-client.md)), with the same
checks of each field. Where the route names a field in a refusal, the command names its flag, such
as `--payload-size`. It needs no running server, no account and no socket.

```bash
# The server of this machine: the first address of listen in node.toml that names no device.
tadoru dig www.example.com AAAA

# A server over DoT, with the name its certificate must hold and its address.
tadoru dig --server 'tls://dns.quad9.net (9.9.9.9)' example.com MX --dnssec

# The same server written after @, as other DNS tools write it.
tadoru dig @192.168.1.1 router.home.arpa

# Plain DNS over TCP alone, to a server named by its host name.
tadoru dig @tcp://dns.home.example router.home.arpa

# DoH on HTTP/3, at the address that the resolver of this machine gives for the name.
tadoru dig @h3://dns.google/dns-query example.com

# The same at an address you name. A transport you name must agree with the scheme.
tadoru dig --server 'h3://dns.google/dns-query (8.8.8.8)' --transport h3 example.com

# Plain DNS over TCP to an address.
tadoru dig --server 192.168.1.1 --transport tcp router.home.arpa

# The answer of the route, for a script.
tadoru dig --json www.example.com
```

| Option                 | What it does                                                                  |
| ---------------------- | ----------------------------------------------------------------------------- |
| `NAME`                 | The name to ask about, in ASCII. Write an internationalized name as its A-label |
| `TYPE`                 | The type, by name or number. `A` without it                                   |
| `--server SERVER`      | The server, as the `server` field of the route. `@SERVER` among the words says the same |
| `--transport WORD`     | `udp`, `tcp`, `tls`, `https`, `quic` or `h3`. Without it, `udp` or the scheme  |
| `--class CLASS`        | `IN`, the default, or `CH`                                                    |
| `--no-recursion`       | Clear the RD bit, which is set without it                                     |
| `--checking-disabled`  | Set the CD bit                                                                |
| `--dnssec`             | Set the DO bit. It needs the OPT record                                       |
| `--no-edns`            | Send no OPT record                                                            |
| `--payload-size OCTETS`| The payload size of the OPT record, 512 to 4096. 1232 without it              |
| `--no-tcp-retry`       | Keep a UDP reply that is cut short (TC), and do not ask again over TCP        |
| `--timeout MS`         | The time of one attempt in milliseconds, 100 to 5000. 3000 without it         |
| `--json`               | Print the answer as `POST /api/dns-client` gives it                           |

A transport that you name must agree with the server. An address takes `udp` or `tcp`. A server with
a scheme takes the transport of its scheme alone.

A server is an address with a port or without one, or an address after `tcp://`. It is an entry in
the form of `forwarders` after `tls://`, `https://`, `quic://` or `h3://`. It is also a host name,
alone or after a scheme. A host name is looked up through the resolver of this machine, as any
program here looks a name up. The query goes to the first address that it gives. Every attempt, the
retry over TCP too, goes to that address. A lookup that gives no address is `unresolved`, and one
that does not end in the time of one attempt is `timeout`. Neither sends a query. The route answers
a name under `.local` or `home.arpa` as `unresolved` where no zone of yours holds it. This command
finds it where the machine does. A name under `.onion` is refused. The DNS client never goes through
the outbound proxy.

Without a server, it asks the first address of `listen` in `node.toml` of the config root that names
no device. An entry with `@` and a device is skipped, because that listener answers only what comes
in on its device. `--config-dir` and `--data-dir` say where the config root is, and `bootstrap.toml`
is not read. Without a `node.toml` there, it asks `127.0.0.1:53`. A `node.toml` that does not read,
a `listen` that is empty, and a `listen` whose every entry names a device are refused. The message
says to name the server with `--server`.

It reads the trust store of this machine only for `tls`, `https`, `quic` and `h3`, after the options
pass their checks. So a plain query never reads it. The read takes only regular files, up to a cap.
Standard error names each file it refuses, one line each before the rest, as
[Troubleshooting](troubleshooting.md) says.

It speaks for the person who runs it, as any DNS tool on the machine does. So the limits of the
route do not apply: it asks any address, loopback and link-local included, and as often as it is
run. It checks each certificate against the trust store of this machine and the name of the server,
and nothing turns that off. A certificate for another name is `tls`.

The output names the server, and each attempt with its outcome and its time. It names the outcome of
the query and the header of the message. It names its OPT record with each Extended DNS Error and
its text. Then it names each section with a record on a line:

```
;; server 9.9.9.9 port 853 over tls, certificate dns.quad9.net
;; attempt 1 over tls: answered in 41.207 ms, handshake 30.114 ms, 89 octets
;; outcome answered
;; id 0, opcode QUERY, rcode NOERROR, flags qr rd ra
;; counts: question 1, answer 1, authority 0, additional 1
;; edns version 0, payload size 1232, flags do

;; question
example.com. IN MX

;; answer
example.com. 86400 IN MX 0 .
```

A server can write anything in a text, such as the text of an Extended DNS Error. So each control
character in the output, such as an escape or a line end, is written as `\x` and two hex digits:
`\x1b` and `\x0a`. Each format character, which changes how the text around it looks, such as
U+202E, which turns its direction, is written as `\u{202e}`. These are the Unicode categories Cf, Zl
and Zp. The text of an error, of a problem and of a content type stands in quotes. It has `\\` and
`\"` for a backslash and a quote in it. Names and data are in their presentation form, as a zone
file writes them.

`--json` writes the answer as JSON writes it: `\n`, `\t`, `\r`, `\b` and `\f` for those five control
characters, and a `\u` escape for each other C0 character. It also writes DEL, each C1 character and
each format character as a `\u` escape, which JSON does not need. So the value is the same as the
answer of the route.

The path of a DoH server is in the output as you wrote it, and it can hold a token. So keep the
output as you keep the command. While the command runs, its command line shows to the other users of
this machine, such as in the list of processes. This includes a token in `--server`.

The exit code is 0 where the outcome is `answered`, whatever the response code. So the exit code of
an `NXDOMAIN` is 0. It is 1 for every other outcome, such as `timeout`, `tls`, `too-large` or
`unresolved`, and a missing trust store of this machine gives `tls`. Standard error then says the
outcome and its problem. It is 1 too where the reply could not be converted. It is 2 where the
command refused to run. That happens for a flag that does not parse, an option that the checks
refuse, or a default server that does not read. Standard error says why.

## `tadoru backup` and `tadoru restore`

[Backup and restore](backup.md) says what the archive holds and what a restore replaces.

```bash
# Write an archive. The passphrase encrypts the secrets and is not stored.
tadoru backup --data-dir ./data --runtime-dir ./data/run --output tadoru-backup.tar.gz \
  --passphrase-file ./passphrase

# Say what a restore will replace and delete, and replace nothing.
tadoru restore tadoru-backup.tar.gz --data-dir ./data --runtime-dir ./data/run \
  --passphrase-file ./passphrase

# Do it.
tadoru restore tadoru-backup.tar.gz --data-dir ./data --runtime-dir ./data/run \
  --passphrase-file ./passphrase --yes
```

| Command             | Argument   | Options                                                                                                           |
| ------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------- |
| `backup`            |            | `--output PATH`, `--include-telemetry`, `--passphrase-file PATH`                                                  |
| `restore <archive>` | An archive | `--passphrase-file PATH`, `--yes`, `--without-mac`, `--leave-out-clashing-revisions`, `--replace-pkcs12-password`, `--restore-needs-pkcs12-password`, `--replace-unfinished` |

`backup` without `--output` writes a name with the date in the current directory. It works with the
server running and says so in its output. It refuses a state root with no `state.sqlite` until the
server starts once. Such an archive carries the revisions it
checked, rather than every one on disk. [Backup and restore](backup.md) has the difference.

A `restore` ends with a list, and so does its preview: when the archive was finished, and which parts
come from the archive. [What to do again](backup.md#what-to-do-again) explains it.

Keep the archive and the passphrase file of a `restore` outside the state root and the config root,
and move neither into them while it runs. The restore refuses a file of either root, as [Where to
keep the archive](backup.md#where-to-keep-the-archive) says.

Run `restore` as the user of the server. Run as root, it refuses a state root that another user
owns, before it makes a root or takes the lock. The files it writes would be root's, and the server
could not open them.

`backup` ends with exit code 3 where it wrote the archive without the keys of the signed zones, as
[The keys of signed zones](backup.md#the-keys-of-signed-zones) says.

`backup` carries a copy of the serial witness, the part `serials` of `state.sqlite`, as
`parts/serials.sqlite`, and `restore` merges it into the witness of the node, as [The serial
witness](backup.md#the-serial-witness) says. A restore of an archive with no copy keeps the witness
of the node as it is.

`restore --passphrase-file` refuses an archive that carries no MAC, before it unpacks anything. Such
an archive is one written without a passphrase, one that a version before the MAC wrote, or one
whose MAC somebody removed. `--without-mac` restores such an archive. Use it only for an archive
whose origin you know. A MAC that the archive carries is checked all the same, and [The
passphrase](backup.md#the-passphrase) says what the MAC proves.

`--leave-out-clashing-revisions` leaves out each older revision of the archive in which two names
differ in ASCII case alone at one part of their paths, or a name is a file and a directory in two
cases. A restore refuses such an archive without it, on every volume, and its refusal names the
flag. With it, the restore writes no file of such a revision, says on a line which revision it
leaves out, and removes that revision here. A rollback to it is refused after the restore. It
takes no pair in the revision that the archive restores: no restore takes that archive. A backup of
this build leaves such a revision out by itself.

`--replace-pkcs12-password` lets a restore replace the password `tls_pkcs12_password` here where
the password may be the only one that opens the PKCS #12 file of the restored revision. Without
it, such a restore refuses, or asks for the flag where it cannot tell what the next start reads.
Save a copy of the password and of the file first. It does not let a restore go on where the
password that it leaves is proven not to open that file: `--restore-needs-pkcs12-password` does,
and then the next start stops until the password is set with `tadoru secret set
tls_pkcs12_password`. [The PKCS #12 file and its password](backup.md#the-pkcs-12-file-and-its-password)
says what the restore checks and what to do after a run with either flag.

`--replace-unfinished` replaces a restore of another archive that started here and cannot finish,
with this archive. It refuses where no restore stands unfinished, and where the restore that
stands is of this archive: run that one again without the flag. Run it first without `--yes`, to
see what it replaces. [Replace a restore that cannot finish](backup.md#replace-a-restore-that-cannot-finish)
says what it checks.

`restore` refuses a setup that it does not support before it changes anything: a root that another
user owns or can write, a mount point below the state root or the config root, two roots that
overlap, or a volume that folds case. [The supported setup](backup.md#the-supported-setup) has the
rules. A restore runs on Linux alone today. Elsewhere it refuses every root, since it cannot read
the access control list of an open root there.

`restore` without `--yes` lists the files it replaces and the files it deletes, and replaces
nothing. That is the preview, and reading it is the point of having one. It does make the three
roots and take the state root's lock before it prints. So a preview against a path that does not
exist creates it.

## `tadoru rewrite`

```bash
# Rewrite the state file, with the server stopped.
tadoru rewrite --data-dir ./data

# The same, with the store named.
tadoru rewrite --data-dir ./data --only state
```

| Option         | What it does                                                                     |
| -------------- | -------------------------------------------------------------------------------- |
| `--only STORE` | Rewrite this store alone. It repeats. Without it, the state file                 |

A store is one of these:

| `STORE`        | File                  |
| -------------- | --------------------- |
| `state`        | `state.sqlite`        |

The query log is a log of segments, which needs no rewrite. `--only telemetry` refuses before the
command opens anything, and nothing is rewritten. A `telemetry.sqlite` of an older build, its side
files, the copies that a rewrite of it left and a file that such a rewrite held aside stay as they
are: neither the rewrite nor the start of the server reads, deletes or changes them.

`state` is the whole state file: the accounts, the ledger, the serial witness and the times of
records, which are its parts. No other word is taken, and the command refuses the words `auth`,
`control` and `serials` of an older build, and names `state`, the one store that it takes. The command
never reads or changes a file of an older build that stands in the state root. An operator who
must rewrite such a file runs the older build, which still has those words.

SQLite leaves copies of old values inside the pages of a file that stay in use. Such copies sit in a
page that it rebuilds. They sit in a free page that comes back as part of the free list. They sit in
the end of a page that a new row reuses. The removal of an account zeroes what it frees. These copies
still stay ([Accounts](accounts.md) says which). A release before that fix left more. `rewrite` writes each
store again as a new file that holds its rows and nothing else. It checks it against the old file
row by row, and puts it in place. Every row stays, with its number, so a cursor of the history of
the accounts still works, and nobody is logged out. A store also gets incremental auto-vacuum, where
it had none.

Run it as the user of the server, with the server stopped. It takes the lock of the state root, and
refuses while the server or another command holds it. Where `state.sqlite` is
chosen, it also waits for an `accounts` command that is running, and says so. It never makes a root: with no state root,
it says so and ends.

The command trusts its own process and the folders of the state root and the folders above it. It
notices a folder that somebody moved by hand, or another `tadoru` command, and refuses. It does not
protect a store from a program that can write those folders and changes them on purpose while it
runs. Such a program can be another program of the user of the server or of root. Keep other
programs out of the state root while it runs.

Before it writes anything, it prints the figures of each store. They are the main file, its
write-ahead log, its free pages, and about how large it is after. Then it prints the room that the
largest store needs, which is about the size of that store after the rewrite. It prints the free
room of the state root. Where the room is short, it rewrites nothing. The figures are estimates.
While a large store is copied, standard error says how far the copy is every 5 seconds.

```
state.sqlite: main file 212.0 KiB, free pages 96.0 KiB; about 116.0 KiB after the rewrite
the rewrite needs about 116.0 KiB free at most in /var/lib/tadoru/state, and 41.2 GiB is free
rewrote state.sqlite: 212.0 KiB to 116.0 KiB, in 0.1 s
```

A store whose file is not there is skipped. A copy that an earlier rewrite left, such as
`state.sqlite.rewrite`, is deleted first, and the start of the server deletes one too. A rewrite that
stopped while it put its copy in place can leave a file under a name such as
`state.sqlite.rewrite-aside-...`. The next rewrite and the next start sort it out where they can
prove which file holds the rows. Where they cannot, both files stay, the rewrite refuses that store,
and the server does not start until you keep one of them. The refusal says whether the state file
is unchanged or holds the same rows, and two lines say what the run rewrote and which store
refused. A second run is safe, and rewrites the state file again. [`tadoru rewrite` refuses](troubleshooting.md#tadoru-rewrite-refuses) has each
refusal.

A store at an older schema is refused until a start of the server has brought it up. Stop the server
again, and run the rewrite. That start serves, so the state file can change meanwhile, and the
rewrite keeps each row.

What stays out of reach:

- the blocks of the disk that held the old file, which a file system, a snapshot or a solid-state disk can keep;
- an archive taken before, which a restore brings back, so run the rewrite after a restore too;
- what the server writes after the rewrite.

Run it when it matters, such as after an account was removed, and before a backup that leaves the
machine. A redaction of the query log needs no rewrite: it writes each file of the log again itself.
