# The Overview

The overview is the first page after you log in, if your account can read a part of it. It tells you
whether the server is healthy, and how many queries it answered. To open it, click "Overview" in the
sidebar.

From top to bottom, the page shows the title with the status icon, then the time range and the
poll bar on one row, then three grouped cards. On a narrow screen, such as a phone, the poll bar is under
the time range. Under the cards are the chart "Queries per hour, by answer" and the panel "Active
devices per hour", then the panel "Upstream servers". Under them are three top lists. At the bottom are four rings: "How answered",
"Record types", "Response codes" and "Transports". On a wide screen, they stand two to a row.

The page shows only the parts that your account can read. An administrator, an operator and a viewer see
all of them. An account with other rights sees these:

| Right                | What the page shows                                                                                 |
| -------------------- | --------------------------------------------------------------------------------------------------- |
| `view` on `queries`  | The time range, the cards "Query activity" and "Response time", the charts, the lists and the rings |
| `view` on `blocking` | The card "Blocklists"                                                                               |
| `view` on `node`     | The status icon, the problems, and the part about releases                                          |

The names of the top devices need `view` on `clients` too. Without it, the list shows addresses. With
none of the three rights, the page is not in the sidebar. [The
Console](the-console.md#what-you-see-with-other-rights) says which page opens then.

On a new server, or when no device asked it in the time range, a box above the cards says what to do
next: set the address of the server on your router, add a blocklist, and ask a name with the DNS client.
The step "Add a blocklist" shows only while the server has no list.

## Choose the time range

At the left of the poll bar are three buttons: "24 hours", "7 days" and "30 days". The page starts with
"24 hours". Click a button to count the queries of that time range. The button of the range that
is open is shaded.

The server counts whole hours. So the range starts at the start of an hour, and ends now.

The address of the page keeps the range, for example `/?range=7d`. A link or a bookmark to that
address opens the same range. If your session ended, a link or a bookmark first asks you to log in.
After the login, the page opens with the same range.

## The status icon

The icon beside the title "Overview" tells you the health of the server:

- A green check mark means that the server has no problem.
- An orange warning sign means that the server works, but a part needs your attention.
- A red cross means that a part of the server fails.

While the server has a problem, a box above the cards says it in words. Its title counts the
problems, for example "2 parts of the server fail". Under the title, each problem has a line with a
link to the page that fixes it. What fails comes first. The box shows at most four problems. Click
"Details" to read what each problem means and what to do. With more than four problems, the button
says "Show all" and their count. On a normal day, there is no box.

To read more, put the pointer on the icon. On a phone, tap the icon. With the keyboard, move to
the icon with the Tab key and press Enter. A small panel opens. Its title says "All systems
normal", "2 problems need your attention" or "1 part of the server fails". The last line says since
when the server runs, for example "Running since 2026-10-24 08:11". An older server does not give
this, and the line is not there. To close the panel, move the pointer away, tap outside it, or
press Escape.

The version of Tadoru is not on this page. It is the last line of the sidebar, under the user
menu, and it hides when you fold the sidebar ([Moving Around the Console](the-console.md)).

When the server has a problem, the panel names each problem on its own row. A problem that a
page of the console fixes is a link to that page. For example, "DNSSEC validation fails" is
failing, and "Blocking is off until 21:40" needs your attention.

| Problem                                                     | What it means                                                                                                                  |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| "2 of 3 blocklists serve no rules"                          | Some blocklists have no rules, so they block nothing                                                                           |
| "Blocking is off until 21:40"                               | Someone turned blocking off for a time                                                                                         |
| "Blocking is off"                                           | Someone turned blocking off, with no end time                                                                                  |
| "Blocking is off in blocking.toml"                          | The setting Blocking turns blocking off for every device, until it turns on again                                              |
| "Blocking is in the state paused"                           | A newer server reports a state that the console does not know. Blocking may not work                                           |
| "The certificate cert.pem expires in 6 days"                | Renew the TLS certificate soon                                                                                                 |
| "The certificate cert.pem has expired"                      | Encrypted DNS clients refuse the server now                                                                                    |
| "The certificate cert.pem could not be read"                | The last read was refused, or a new password waits. Any older certificate serves                                               |
| "The certificate cert.pem could not be renewed"             | The automatic renewal failed                                                                                                   |
| "The certificate cert.pem waits for its first ACME order"   | The server waits for its first certificate                                                                                     |
| "The certificate server.p12 waits for its first read"       | The server waits to read the PKCS #12 file, so no certificate serves yet                                                       |
| "The certificate cert.pem is in the state revoked"          | A newer server reports a state that the console does not know                                                                  |
| "DNSSEC validation fails"                                   | The server cannot check the signatures of DNS answers                                                                          |
| "The clock of the server is wrong"                          | Signatures and certificates cannot be checked                                                                                  |
| "Encrypted DNS is not advertised"                           | Devices cannot find the encrypted DNS of the server                                                                            |
| "The zone home.example takes no update: the file is wrong"  | The server refuses changes to this zone                                                                                        |
| "The resolver does not use its local copy of the root ..."  | The copy of the root zone is out of use for more than 15 minutes for a fault, so the resolver asks the root servers            |
| "The zone partner has no copy yet, so it cannot answer"     | A secondary zone waits for its first copy from its primaries                                                                   |
| "The copy of the zone partner expired, so it cannot answer" | No primary answered for too long, so the old copy no longer serves                                                             |
| "The signatures in the copy of the zone partner end soon"   | The zone answers, and its primary has to sign it again before the end                                                          |
| "Signatures in the copy of the zone partner ended"          | The zone answers, but a resolver that checks DNSSEC signatures refuses each answer that has no good signature left             |
| "A signature of the zone home ended"                        | The zone answers, but a resolver that checks DNSSEC signatures refuses each answer that has no good signature left             |
| "A signature of the zone home begins later than now"        | The clock of the server was wrong, so a resolver that checks signatures refuses the signature                                  |
| "The new signatures of the zone home are late"              | The zone answers, and its old signatures still hold. The server could not make new ones                                        |
| "Nothing makes new signatures for the zone home"            | The zone answers, but the part of the server that signs it stopped                                                             |
| "The EXPIRE of the zone home is too long ..."               | A secondary with no contact to this server can answer with signatures that ended                                               |
| "The server has no room to change the key of the zone home" | The zone answers, and there is no room for a change of its key                                                                 |
| "The key of the zone home waits for its change"             | The zone answers with valid signatures, and the key that signs its records is due for a change that does not go on             |
| "The key change of the zone home waits"                     | The zone answers with valid signatures, and the change of a key that the parent zone names needs somebody                      |
| "The zone home needs your attention: ..."                   | A newer server gives a state of the zone that the console does not know                                                        |
| "The name example.org gives no answer"                      | The server gives no answer for this name because of its signing, and no zone that is on has the name                           |
| "The signing of zones waits for somebody to confirm ..."    | The zones answer, but no DS record gets ready until the clock of the host is confirmed                                         |
| "The copy of the zone partner loaded with no check"         | The zone answers, but nothing checked the signed copy of this secondary zone                                                   |
| "The resolver answers every public address in 0.0.0.0/0"    | "Who can use the resolver" lets in every public address of that range, and the server listens at a public address              |
| "No rate limit holds any public address in ::/0"            | "No rate limit for" holds every public address of that range, so no limit holds those clients                                  |
| "Somebody has the password of bob and guesses codes: ..."   | Wrong codes of the second factor came with the right password of this account. Only an administrator sees this line            |
| "2 API tokens end within 14 days"                           | A script stops when its token ends, so make a new token before. The count is over all accounts                                 |
| "A change was refused"                                      | The server refused the last change of its settings                                                                             |
| "The query log is off: the runtime root is not on a tmpfs"  | The server answers DNS, but it records no query and no statistic                                                               |
| "The query log in memory records nothing now: ..."          | An earlier server: the query log in memory has no room for now, and drops each new row                                         |
| "The query log has no room now"                             | The query log is at its room, and drops new questions until there is room                                                      |
| "The query log records nothing until a restart ..."         | A step of the query log failed, and only a restart takes rows again                                                            |
| "2 files of the query log are damaged"                      | A part of these files does not read, so its rows are missing                                                                   |
| "A clear in the query log stopped until a restart ..."      | The query log page and the statistics answer that a clear runs, until a restart                                                |
| "The query log in memory started empty: ..."                | An earlier server: the rows and the statistics of before are gone                                                              |
| "An old copy of the query log stays at its old place"       | A change of place left the old files, which the server never deletes                                                           |
| "The query log moves to memory at the next restart ..."     | A change of "Where the query log lives" waits for a restart of the server                                                      |
| "The device of the listener 192.0.2.1:53@wg0 ... is gone"   | The sockets of the listener lost their device, so they take no query                                                           |
| "1 saved setting waits for a restart of the server"         | A change on the This node page or of the retention of the query log on the DNS page applies only after a restart of the server |

The problems of blocking follow the blocking switch in the top bar at once. For example, click
"Turn off for 5 minutes" in the top bar. The icon and its panel then say "Blocking is off until
21:40" at once, with no wait for the next read. Click "Turn on", and the problem goes away at once. When a timed
off ends, the problem goes away at its end time. These problems have no link, because the switch
is in the top bar of the same page.

"Blocking is off in blocking.toml" is the one problem of blocking with a link. The switch cannot
turn blocking on while the setting is off, so the link opens the Blocking settings page at the
setting Blocking. While the setting is off, the panel shows only this problem of
blocking, whatever the switch says.

If blocking ends on another day, the time has the date too, for example "Blocking is off until
2026-10-19 17:00".

Under each problem, a gray line says what it means for the devices of your network and what to
do. For example, under "DNSSEC validation fails", it says that DNSSEC is the check of the
signatures that prove that an answer is real, and that names with signatures can fail with
SERVFAIL. Under a zone that takes no update, the line follows the state of the zone: a stopped
zone answers SERVFAIL for every name in it. A zone that somebody turned off is not a problem, so it
does not show here. Under "The copy of the zone partner loaded with no check", the zone still
answers. The ZONEMD check was off when this signed copy loaded, so the line says where to turn the
check on. It goes away when a new copy passes the check. If no new copy passes, the zone stops
answering when its copy expires, so look at the page of the zone after the change. Under "The
signatures in the copy of the zone partner end soon", the line says that only the primary of the zone
can make new signatures. It goes away when a copy with new signatures loads. Under the local root, the
words of the server say why the resolver does not read the copy.

Eight of the lines are about a zone that this server signs itself. A signature proves to other resolvers
that an answer is real, and it works only from its start to its end. In each of the eight states, the zone
still answers. The words of the server stand in gray under the line, and say why and what to do. "A
signature of the zone home ended" and "A signature of the zone home begins later than now" are failing,
because a resolver that checks signatures refuses the answers. The other six need your attention. The
server manual lists each state in [A zone that answers SERVFAIL, or takes no
update](../server/troubleshooting.md#a-zone-that-answers-servfail-or-takes-no-update).

The server records the serials that each zone served, in its serial witness. A serial is the number
that tells other servers that a zone changed. When the witness stops a zone, numbered steps under
the gray line give the way out of that cause, in the order in which you do them. Read all the steps
before you start, because some commands drop updates or delete the copy of a secondary zone. The
console cannot run the commands of `tadoru zone witness` and `tadoru zone journal`, so run them on
the host of the server. If the zone is frozen too, run `tadoru zone thaw` there, because the page of
the zone offers no "Thaw" while the zone is stopped. The server manual lists each cause in [A zone
that the serial witness stops](../server/troubleshooting.md#a-zone-that-the-serial-witness-stops).

"The name example.org gives no answer" means that the server gives no answer for a name because of its
signing, and that no zone that is on has this name. The part fails. Two gray lines say why and what to do.
If a zone with this name is turned off, the link opens that zone. Turn the zone on. If no zone has the
name, an administrator brings the zone back or gives the name up. The link then opens the
[Zones](zones.md#held-names) page, which has the steps. An account that cannot see every zone does not get this problem.

"The signing of zones waits for somebody to confirm the clock" means that no
[time client](../server/install.md#the-time-client) set the clock of the host. The zones answer as before.
But the server counts the waits of the signing only with a clock that it trusts, so no DS record gets ready
for the parent zone. The wait before the signing of a zone can stop does not end either. The gray words of the
server give the command. Run it on the host of the server.

When the server says why a certificate failed, its words show in gray right under the problem,
with a line at their left, and the line that says what to do comes after them. For
example, the words can name the step of the renewal that the authority refused.

Under "2 of 3 blocklists serve no rules", the panel names each list that serves no rules. Under
the name, it says why, in the words of the row of the list on the [Blocklists](blocklists.md)
page. An example is the line that the list is at an address inside your network. An admin also
reads the words of the server, with a line at their left. These words name the
address. For a list that a check of the server refused, the panel shows the words of the check.
For a list that the server did not read yet, or that it read and that holds no rule to serve, the
panel shows the name alone. The Blocklists page says which. Right after a start, while the server
has read no list yet, the panel gives the count alone.

"Could not be read" means that the server refused the last read of the certificate files, or
that a new password of a PKCS #12 file waits for the next read. A PKCS #12 file holds the
certificate and its key in one file. If a certificate served before, it still serves. If none
served yet, devices that use encrypted DNS cannot connect until a read works. The gray words say
which case it is. A refusal names what to fix, such as a wrong password. A new password needs
nothing: the next read takes it. "Waits for its first read" comes
after a change of the password of a PKCS #12 file. The server reads the file again at once, and
no certificate serves until then.

The certificate that the server makes itself, with "Make a certificate" on the This node page, shows
as `pki/self-signed/current`. Under "has expired", "expires in" and "could not be renewed", its gray
line names the causes of that source, not ACME. "Has expired" and "could not be renewed" come most
often from a clock that the server does not trust yet. Then it cannot make a certificate that ends
later. Set up a time client on the machine, or wait for the end of "Clock wait after a start". Where
a new certificate waits, such as after a save while a backup held the store, the server tries again
every minute. For the other causes, it tries again at its check every hour. "Expires in" means that
no renewal ran, because the server renews 30 days before the end. Read the log of the server and the
output of `tadoru health`, make sure that `pki/self-signed/` of the [state root](../server/glossary.md#state-root) is in place, or
restart the server. The state root is the directory that holds the [revision](../server/glossary.md#revision)s, the databases and the
secrets of the server. The server manual lists each cause in
[A self-signed certificate that does not serve](../server/troubleshooting.md#a-self-signed-certificate-that-does-not-serve).

A secret of the server, such as a password, is a file in the state root of the server: under `secrets/node/`
for a secret of this node, and under `secrets/shared/` for one that all nodes share. The texts name the
right directory. When the server cannot read a secret, the panel names it and the reason, for example "The
server cannot read the secret tls_pkcs12_password: the mode of its file is not 0600". The problem needs your
attention. Its link opens the row of the password on the This node page, where an admin can write it again.
The gray line under it says what the reason means, and in most cases what to change on the machine of the
server. The console never shows the value of a secret. The problem of `oidc_client_secret`, the secret of
the server at a provider of logins, opens the page [The Secrets](secrets.md), which has the command that
changes it. For a person who is not an administrator, it is no link. That file is in `secrets/shared/`,
and it holds only printable ASCII.
[A secret of the node that is unreadable](../server/troubleshooting.md#a-secret-of-the-node-that-is-unreadable)
in the server manual lists each reason.

The shared keys of the server are in one key file in the state root. When the server cannot read
it, the panel says why, for example "The server cannot read its key file: the mode of the file is
not 0600." The problem needs your attention. The gray line under it says how to fix it on the
machine of the server, and that the server holds no key until then. While the file does not read,
every signed transfer, NOTIFY and update fails. The problem comes after the problems of the
secrets. Its link opens the [Shared Keys](shared-keys.md) page. A viewer cannot open that page, so
a viewer gets the problem with no link.

The client identity of zone transfers is the key that this node shows to a primary that asks for a
client certificate. When the identity in force does not read, the panel says "The client identity
of zone transfers does not read". When its store in the state root did not open, it says "The store
of the client identity of zone transfers did not open". Each secondary zone that shows the client
certificate fails its transfers until then, and every other answer still works. An admin reads the
reason in gray under the problem, with the paths under the state root. The gray line after it says
how to fix it. Its link opens the row "Transfer identity" on the This node page, where an admin can
replace the identity.

Two lists of the This node page can let in every public address by mistake: "Who can use the
resolver" and "No rate limit for". The panel names the ranges that are open, and the problem needs
your attention. `0.0.0.0/0` is every address of IPv4, and `::/0` is every address of IPv6. For the
resolver, the panel says so only where the server itself listens at a public address. It cannot see
a router that forwards port 53 to a private address of the server. For the resolver, the gray line
also names the public addresses where the server listens. The server still answers as the list says.
The link opens the list, where an admin can make it shorter. If you run a public resolver on
purpose, the problem stays, and you do not have to do anything. A private range, such as
`10.0.0.0/8`, is not a problem here. The server manual says more about these lists in [A listener at
a global address](../server/configuration.md#a-listener-at-a-global-address).

"Somebody has the password of bob and guesses codes: 10 wrong codes" needs your attention. The server looks at
a code only after the right password, so whoever sends them has the password of bob. The line shows from 10
wrong codes since the last good one, with one line for each such account. Ask the person first, because a phone with
a wrong clock also sends wrong codes. If the codes are not of the person, open the link to the
[Accounts](accounts.md) page and set a new password for the account. That ends its sessions and its API tokens,
and the line goes away. If the account is your own, its row links to [Your Account](your-account.md), where you
change your password. The server keeps the count in memory, so a restart forgets it.

"2 API tokens end within 14 days" counts the tokens of all accounts that are on. The problem needs your
attention, because a script gets an error when its token ends. Make a new token, and put it in the script
before that day. Then revoke the old token. The server counts a token until it ends or somebody revokes
it, so the line goes away when no such token is left. For an administrator, the link opens the tab
"Tokens" of the [Accounts](accounts.md) page. For another person, it opens the tab "Tokens" of [Your
Account](your-account.md). That tab shows only your own tokens, so a token that ends soon can be of
another account.

The query log and the statistics of the overview live on the disk of the state root, or in memory,
as "Where the query log lives" on the This node page chooses. When the query log cannot record,
the panel says why, and the problem needs your attention. The server answers DNS all the same. Each
problem of the query log links to the section "Query log store" of the tab Disk and API of the This
node page, except "The query log has no room now" and the problems of the flow of the log below.
Where the server gives its own words, such as the room that it measured, they show in gray under
the problem.

- "The query log is off" names one of 22 reasons. For a query log in memory, most reasons come from
  the [runtime root](../server/glossary.md#runtime-root), the directory of the server for files in
  memory, such as `/run/tadoru`. It needs a tmpfs, a file system in memory, with a size, and its
  free room must hold "Memory for the query log". The gray line says what to change, and then you
  restart the server. Where "Memory for the query log" is under 128 MiB, the gray line asks for
  128 MiB or more. An earlier server can also say that the hourly counts of "Keep the hourly counts
  for" do not fit the memory of the query log. The gray line then names the days that fit and the
  room that the days need.
- "The query log in memory records nothing now" comes from an earlier server only. It means that
  the store has no room for the next row. It drops each new row and counts it, and it records again
  by itself once there is room.
- "The query log has no room now" means that the query log is at its room: "Room for the query
  log" on the disk. In memory, it is half of "Memory for the query log", or "Room for the query log"
  where that is smaller. Where the server cannot delete old rows yet, it drops each new question
  and counts it, until there is room again. For a query log on the disk, its link opens "Room for
  the query log" on the DNS page. For a query log in memory, it opens "Memory for the query log".
- "The query log in memory started empty" comes from an earlier server only. It means that the
  rows and the statistics of before are gone, such as after an upgrade that did not fit the room.
- "An old copy of the query log stays at its old place" comes after a change of "Where the query
  log lives". The gray words name the directory. The server does not use the copy and never
  deletes it. Check the directory, and delete the files that the log of the server names. A copy
  whose place does not read, or that the server cannot know, has its own line.
- "The query log moves to memory at the next restart of the server" means that the saved place is
  not the place where the query log runs. A change of "Memory for the query log" waits for a restart
  too. Until then, the query log stays where it started. This line takes the place of these two
  settings in "saved settings wait for a restart of the server", so one change shows once.

The flow of the log, which writes the rows and the hourly counts, gives more problems. These
problems have no link, except the hourly counts in memory, because a fix on the machine of the
server or a restart ends them. The gray words name the step that failed and its error, or the
damaged files.

- "The query log records nothing until a restart of the server" means that a step of the query log
  failed, such as a sync on a failing disk. Fix what the gray words name, then restart the server.
- "2 files of the query log are damaged" means that a part of these files does not read. The query
  log page and the statistics pass over it. You do not have to do anything.
- "The hourly counts wait for a write" means that the query log drops each new question until a
  write of the counts works, such as when the disk has room again.
- "The hourly counts take no new hour in this run of the server" comes after a return to an
  older version of the server, which cannot read a file of the counts of the later version. A
  restart of the same version gives the same problem. Run the version that wrote the file.
- "The hourly counts in memory start at 2026-09" means that a query log in memory deleted the
  counts of its oldest months for room. Its link opens "Memory for the query log".
- "A clear in the query log waits" means that a clear, from "Clear names" or "Clear devices",
  goes on by itself later. "A clear in the query log stopped until a restart of the server" means
  that a step of the clear failed. Until a restart, the query log page and the statistics answer
  that the server still clears the rows. "A clear in the query log started again 5 times" means
  that more than 3 starts of the server went on with the same clear, and it does not end.

The server manual lists each case in
[The query log in memory](../server/troubleshooting.md#the-query-log-in-memory),
[The place file of the query log](../server/troubleshooting.md#the-place-file-of-the-query-log), and
the [troubleshooting page](../server/troubleshooting.md) under "The query log has no room", "The
query log writes nothing more until a restart", "A file of the query log is damaged" and "A
redaction does not end".

A listener with a device, such as `192.0.2.1:53@wg0`, answers only the queries that arrive on that
device. Every 10 seconds the server checks that the sockets of each such listener still hold their
device. A socket is a door of the listener on its address and port. When they do not, the panel
names the listener, its list, such as "DNS addresses", and its sockets in that state out of all its
sockets, for example "Sockets that take no query: 3 of 5". The link opens that list on the This node
page.

- "Is gone": the device is gone, and no device has its name, such as after `wg-quick down`. Those
  sockets take no query, so the part fails. Restart the server once the device is back.
- "Was made again": the device was deleted and made again under its name, such as by `wg-quick down`
  and `wg-quick up`. To the kernel, that is a new device. Those sockets take no query, so the part
  fails. Restart the server.
- "Is named wg9 now": the device has another name, and the sockets still take its queries. A restart
  binds the device of the name in the settings, so it fails until a device has that name.

A save of the settings does not bind a listener again: only a restart does. Where the saved
settings name another device for the address, the gray line names the entry that a restart binds,
such as `192.0.2.1:53@eth1`. The server manual says more in
[A listener on a device that answers nothing](../server/troubleshooting.md#a-listener-on-a-device-that-answers-nothing).

A problem with a link opens the page where you fix it. Click the words of the problem.

### What the update check found

"Check for updates" is a switch on the tab "Disk and API" of the This node page. While it is on, the
panel of the status icon has a part about releases. The part comes after the problems and before "Running
since", with a line above it. A newer release is not a problem, so the icon keeps its color. A failed
check does not change the icon either. Each person who sees the icon sees the part. While the check is
off, the part is not there.

The part says one of these things, for a server that runs 0.1.0:

| The part says                                                         | What it means                                                                                                                                                                              |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| "The first update check is still to come."                            | The first check comes 1 to 10 minutes after the check turns on or after the server starts.                                                                                                 |
| "Tadoru 1.2.0 is out. This server runs 0.1.0."                        | The last check found a newer release. "Release notes of 1.2.0" opens its page on GitHub in a new tab. The gray line gives the time of the check.                                           |
| "Tadoru 1.3.0-rc.1 is out, as a pre-release. This server runs 0.1.0." | The newer release is a pre-release, a test build before a release. It counts where "Count pre-releases" is on, or where this server runs a pre-release itself.                             |
| "No release of Tadoru is newer than 0.1.0."                           | The last check found no newer release.                                                                                                                                                     |
| "No release of Tadoru was newer than 0.1.0 at 2026-11-24 10:14."      | The check at that time found no newer release, and the last check failed. The gray lines give the time of the failure and its reason, such as "The last check failed at 2026-11-25 10:14." |
| "The update check failed at 2026-11-25 10:14."                        | No check worked yet. The gray line says why, and what to check. The check tries again later.                                                                                               |

After a check that worked, a failed check keeps what that check found. The part then names the
release and the time of the check that found it, such as "The check of 2026-11-24 10:14 found it.
The last check failed at 2026-11-25 10:14.", and the reason of the failure. A later release can be
out since. For now each check fails with the reason that GitHub does not give the list of releases
of Tadoru to a request with no login.

The server decides whether a release is a pre-release. It counts a release as one by its tag, such as
`1.3.0-rc.1`, or by the pre-release mark of GitHub, also for a plain version such as `1.3.0`. The
panel shows the words of a pre-release for each release that the server counts so. A server of an
older build does not say it. The panel then reads the version, and a version with a `-` shows as a
pre-release. The server never downloads or installs a release.

## Few recovery codes

If your account has a second factor and three recovery codes or fewer, the box "Your recovery codes run out" stands
above the cards. Each recovery code works once. The box is about your account alone, and no other person sees it. Click
"Open your account", and then [make new recovery codes](your-account.md#make-new-recovery-codes). The box goes
away with the new codes.

## The cards

Three cards group the information by meaning. Each card has its title at the top, then small
gray labels with a large number under each label. Under the numbers are gray lines with more
detail, and the link of the card is at the bottom, under a thin line. On a wide screen, the three
cards sit side by side, and the large numbers of all three are on one line.

"Query activity" shows "Queries", "Blocked" with its percent, and "Answered from cache" as a percent.
The figures cover the selected time range, and a gray line beside the title names it, for example
"Last 24 hours". "Open query log" opens the queries for that range.

"Response time" shows three times for all answers of the selected time range:

- "p50": half the answers took less than this time.
- "p95": 95 of 100 answers took less than this time.
- "p99": 99 of 100 answers took less than this time.

Click a label to read its meaning, with an example. For example, a p50 under 0.1 ms is common
where most answers come from the cache. Beside the title, a gray line names the range, for example
"Last 24 hours". A change of the time range changes the three times.

The server counts each answer in a band of time, such as from 1.33 ms to 1.78 ms. So each time
shows the upper end of its band after "<", rounded up, for example "<1.8 ms". The real time is
under that value. A time of 10 seconds or more shows "≥10 s". The chart "Queries per hour, by answer" under the cards shows each hour.

Some hours can have no times, for example hours that an older Tadoru release counted, because it
kept no times that add up over a range. A gray line under the three times then says so. "The times
count from 14:00 on. An older Tadoru release counted the hours before it, but kept no times that add
up over a range." means that the hours before 14:00 have no times. The ranges "7 days" and "30 days"
include the date. "Some hours of this range have no times." means that some later hours have no
times.

The times count every query, also where "Keep one query in" is above 1.

The newest hour of the range is still being counted, so the times can change at the next refresh.
In a very busy hour, or a short time after a restart of the server, the times can be a few minutes
behind the query log. A gray line under the three times then says "The times of the newest hours
can be a few minutes behind the query log." The query log can then show queries that the times do
not count yet. The line also shows under "No queries in this range" and under "No hour of this
range has times", because the newest queries can be missing from the times.

If the range has no queries, the card says "No queries in this range". If the range has queries but
no hour has times, the card says "No hour of this range has times". This happens when an older
Tadoru release, which kept no times that add up over a range, counted all hours of the range.

"Inspect slow queries" opens the query log for the same range, with the longest answers first.

"Blocklists" shows "Rules on lists" and "Current count". This count does not depend on the selected time range.
A rule that is in two lists counts twice. If the server keeps no blocklists, the card says "No blocklists".
"Open blocklists" opens the page of blocklists. The links stay available while the figures load or fail.

## The chart of queries

The chart "Queries per hour, by answer" has one bar for each hour of the time range. Each bar
stacks four parts. This list gives them from the bottom up.

- "Cached": the server answered from its cache. Dark gray in the light theme, light gray in the
  dark theme.
- "Answered": the server got the answer from another server, or from its own zones. A gray closer
  to the color of the page.
- "Blocked": a blocklist blocked the query. Pale red.
- "Failed": the server answered SERVFAIL, after a timeout or because no upstream answered. Full
  red.

The legend above the chart names the four parts. The height of the bar is the number of queries in
that hour. The axis on the left counts the queries. The axis at the bottom names every third hour
in the range "24 hours", and each day in the ranges "7 days" and "30 days". The hours are in the
time zone of your browser.

To see the numbers of one hour, put the pointer on its bar. A box then gives the date and the hour,
the number of queries, and the number of each part. A cached answer with an error counts in two
parts. So the parts can add up to more than the number of queries.

An hour with no query has no bar. If the whole range has no query, the chart says "No queries in
this range".

The newest hours are still being counted, so their bars can change at the next refresh. In a very
busy hour, or a short time after a restart of the server, the counts can be a few minutes behind
the query log. A gray line under the chart then names the first such hour, for example "The counts
from 14:00 on can be a few minutes behind the query log." Where the server has not counted such
an hour at all yet, the line names no hour: "The counts of the newest hours can be a few minutes
behind the query log." The line also shows under "No queries in this range". The card "Query
activity" counts the same hours, so its figures can be behind too.

A screen reader reads the hour with the most queries, for example "The most queries in one hour:
120, at 14:00.". It also reads the hours with the most blocked queries and the most failed
queries, if the range has such queries.

## Active devices per hour

The chart "Active devices per hour" has one dark gray bar for each hour of the time range. The
height of the bar is the number of devices that sent a query in that hour. The axis at the bottom
names the same hours as the chart of queries above it, so the bars of one hour line up. The
legend above the chart names the bars "Devices".

To see the number of one hour, put the pointer on its bar. A box then gives the date and the hour,
and the number of devices.

A device that the Devices page names counts once, whatever addresses it used. A device with no name
counts once for each address. So a phone that changes its IPv6 address can count more than once.

Some hours have queries, but no count of devices. Such an hour has no bar. A light gray band fills
its height, and the legend names the band "Not counted". Its box says "Not counted" too. An hour
with no queries has no bar and no band. A gray line under the chart then says "Some hours with
queries have no count of devices. An older Tadoru release did not record it, the privacy settings
left it out, no query of the hour names a device, or "Keep one query in" kept no row in the
hour.". An older release of Tadoru did not record the count of devices. The server also
counts no devices while "Store the clients" is off in the DNS settings. If no hour of the range has
a count, this line takes the place of the chart. If the range has no queries, the panel says "No
queries in this range".

A screen reader reads the busiest hour and its number of devices, for example "The most devices in
one hour: 7, at 14:00.", and how many hours were not counted.

## Upstream servers

An upstream server is a server that this one asks when it does not know an answer, such as one of the
"Forwarders" in the DNS settings. The panel "Upstream servers" shows how fast each one answered in the last
hour, and how often it failed. Use it to find the server that makes your network slow.

The time range of the page does not change this panel. The server counts these numbers in memory, so
they show with the query log off too. Each role sees them.

Each upstream server has one row, in the order of your settings. The columns are:

- "Server": the address and the port, or the name and the port.
- "Names": which names go to this server. "All other names" means each name that no entry of
  "Forwarding by name" holds. The column shows only if such an entry has a server.
- "Transport": how this server asks it, such as "UDP" or "DoT".
- "State": "In use", "Suspect" or "Resting". The text under this list says more.
- "p50": half the usable answers took less than this time.
- "p95": 95 of 100 usable answers took less than this time.
- "Asked": how many times the server asked. An answer from the cache asks nobody.
- "Answered": how many of those attempts brought a usable answer.
- "Failed": how many brought none. Examples are no reply in time, an error code such as SERVFAIL, and
  a connection that broke.
- "Dropped": how many the server stopped because another server answered first. The column shows only
  if there is such an attempt.

"Asked" is the sum of "Answered", "Failed" and "Dropped". Click a dotted word to read its meaning.

As on "Response time", a time is the upper end of a band, such as "<18 ms". A "–" in place of a time
means that no usable answer came. If "Answered" is a small number, such as 5, one slow answer can
change the times a lot.

Read these points before you compare two servers:

- A failed attempt has no time. So a server with good times can still fail often. Look at "Failed" too.
- A server that is "Suspect" gave no reply three times in a row. This server then checks it with a question of
  its own. If no reply comes, it is "Resting": this server asks it only if the others fail, until
  it replies again. These checks are not counted. So "Failed" can stay at 0 while a resting server is down.
- If all the servers for the same names rest, there is no other server to ask. This always happens when your only
  forwarder rests. Each question that the cache cannot answer then fails with SERVFAIL, and only the
  checks go out. After the server comes back, names can still fail for up to five minutes, until the next check.
- A connection that is refused before the question leaves is not always counted, and it does not make a server
  "Suspect". So a server that is "In use" with 0 in "Asked" can be down. An example is a forwarder over TCP
  whose port is closed.
- If "Forwarders asked at once" is above 1, the first good answer wins and the server drops the slower attempt. A
  server that finds answers itself also asks a second name server if the first is slow, as "Ask a second
  server when slow" says. A dropped attempt has no time. So a row with many dropped attempts is slower than its
  times say. A gray line under the table then says so.

If the server finds answers itself, the last row is "All name servers, from the root down". It adds up
every server that it asked, because there can be thousands of them. The row has no transport and no state. The
questions for the list of the root servers are not counted. So "Asked" can stay at 0 while no root server
replies.

Beside the title, a gray line says "Last hour". The counts are kept in steps of 5 minutes, so they
can cover up to 65 minutes. A restart of the server empties them, and the line then names the time of the
restart, for example "Since 14:05", for about an hour. If you add or change one upstream server, only
its counts start again. The column "Counts since" then gives the start of each row. If every row then covers
less than an hour, no line stands beside the title.

The page compares the start with the clock of your device. If that clock is more than two minutes behind the
clock of the server, the line can say "Since" with no restart.

If the server has no forwarders and does not ask from the root servers down, the panel says so in
place of the table.

On a phone, each server is a block: the address, then each value with its name before it.

## The top lists

Three panels side by side list what was busiest in the time range. On a phone, they show one
under the other.

- "Top names" lists the 10 names that devices asked for most.
- "Top devices" lists the 10 addresses that sent the most queries. Click a device to open the
  query log with the queries of its address only, in the same time range, including "30 days".
- "Top blocked names" lists the 10 names that a blocklist blocked most. A name that devices asked
  for less than the busiest names can be here, but not in "Top names".

"Top names" and "Top devices" have three columns:

- "Name" or "Device": the name, or the device. A device shows its IP address, or its name with its
  address under it in gray, as [Names of the top devices](#names-of-the-top-devices) says.
- "Queries": the number of queries.
- "Blocked": the percent of those queries that a blocklist blocked.

"Top blocked names" has two columns: "Name", and "Blocked queries", the number of queries for that
name that a blocklist blocked.

A long name ends with "…". To see the full name, put the pointer on it. If the range has no
queries, the list says "No queries in this range". If no query of the range was blocked, "Top
blocked names" says "No blocked queries in this range".

### Names of the top devices

The server counts the queries of each address on its own. If a device of the Devices page picks
an address with its "Addresses" or "Subnets", "Top devices" shows the name of that device, and the
address under it in gray. An address of "Addresses" wins over a subnet. Of two subnets that hold
the address, the narrower one wins. This is the order that the server uses to name a query.

- The list uses the devices of today. So a device that you add names the queries that its
  addresses sent before you added it.
- One device can have more than one row, one for each of its addresses.
- If you rename a device, the list shows the new name for the whole time range. If you remove a
  device, the list shows its addresses alone. The query log keeps the name that each query had.
- An address that no device picks shows the address alone. So does an address of a device that
  only "Listening addresses of this server" picks, because the list does not keep the address that
  a query arrived on.
- The list names an address by "Addresses" and "Subnets" alone. The server can also name a query
  by a client subnet that a trusted resolver sends, or by the client that a trusted proxy names. So
  behind such a resolver or proxy, the name in the list can differ from the name in the query log.
- The list shows the addresses first, and the names when the page has read the devices. If the
  first read fails, the list shows the addresses alone. If a later read fails, the list keeps the
  names of the last read.

The server keeps the names and the devices of each hour for a shorter time than the counts. When
the lists pass their share of the size of the query log, a quarter of it at most, the server
removes the lists of the oldest hours first. The server also keeps no list of names for an hour while "Store the names" is
off in the DNS settings, and no list of devices while "Store the clients" is off. "Clear names"
and "Clear devices" in the query log can clear the lists too. The cards still count the queries of
those hours.

When a list misses the queries of some hours, a gray line under the list says so:

- "The list counts from 10:00 on. Older hours lost their lists to the size of the query log, to
  the privacy settings, to a clear in the query log, or to "Keep one query in", which can keep no row of them." Some hours with queries before 10:00 have no list. The cards still count
  their queries. In the ranges "7 days" and "30 days", the line gives the date
  too, for example "2026-10-30 10:00".
- "This range has no list. Its hours lost their lists to the size of the query log, to the
  privacy settings, to a clear in the query log, or to "Keep one query in", which can keep no row
  of them." No hour of the range has a list. This line takes the place of the rows.
- "Some hours after 10:00 lost their lists to the privacy settings, to a clear in the query log,
  or to "Keep one query in", which can keep no row of them." The list starts at 10:00, but some
  later hours with queries have no list. For example, "Store the names" or "Store the clients"
  was off for a while. "Clear names" or "Clear devices" in the query log can also clear the lists
  of the newest hours. And with "Keep one query in" above 1, an hour can have counts and no kept
  row. The line does not say which
  hours they are. It can show under the line "The list counts from 10:00 on".

An hour with no query has no list either, so a quiet night gives no line.

For "Top blocked names", the lines look only at the hours with blocked queries. So a range that
blocked nothing in its first hours gives no line. The list has its own lines. The line "The list counts from 10:00
on" and the line "Some hours after 10:00 have no list" can show together, as on the other lists:

- "The list counts from 10:00 on. An older Tadoru release kept no list for the hours before it. The
  size of the query log, the privacy settings or a clear can also take a list, and so can "Keep one
  query in", which can keep no row of them." Some hours with
  blocked queries before 10:00 have no list of blocked names. Right after an upgrade, the older
  hours have no such list, because the older release kept none. "A clear" is "Clear names" in the
  query log.
- "This range has no list. An older Tadoru release kept none for its hours. The size of the query
  log, the privacy settings or a clear can also take a list, and so can "Keep one query in", which
  can keep no row of them." No hour of the range has a list of
  blocked names. This line takes the place of the rows.
- "Some hours after 10:00 have no list. An older Tadoru release kept none for them. The privacy
  settings or a clear can also take a list, and so can "Keep one query in", which can keep no row
  of them." The list starts at 10:00, but some later hours with blocked queries have no list of
  blocked names. For example, "Store the names" was off for a while, or "Clear names" cleared the
  lists of the newest hours, or "Keep one query in" was above 1 and kept no blocked row. The line does not say which hours they
  are.
- "Some hours of this range hold only part of their blocked names, or none." The list can miss
  some names, and no line above shows. An hour keeps its 1000 most blocked names, so an hour that
  blocked more names holds part of them. The hour that holds now can also hold part of its names
  while the server counts it. Until the page reads the hours, or when their read fails, this
  line can also stand for the first or the second line: an hour before 10:00, or a range with no
  list. An older Tadoru server that does not check the later hours gives this line in
  place of the third line.
  With "Keep one query in" above 1, this line does not show, because the line about the sample
  says that the list is an estimate. The one case is a range with no list and no hours read yet:
  the line then shows, so the list does not say that nothing was blocked.

## Lists and devices from a sample

With "Keep one query in" above 1 in the DNS settings, the query log keeps one query in N as a row
and only counts the others. Every count of the page stays exact: the cards, the chart of queries,
the donuts and the times of "Response time" count every query, so they have no note. These parts
come from the kept rows alone, so they can be estimates:

- The three top lists. Under the rows, a gray line says so. With "Keep one query in" at 10, it
  says "These figures are estimates. The query log keeps one query in 10 as a row, and each kept
  query stands for 10 queries. The counts of the page stay exact." If the range held rows kept
  under more than one number, the line says "These figures are estimates. "Keep one query in" was
  not the same for the whole range, some hours kept no row, or an older Tadoru release did not
  record how its rows were kept. The counts of the page stay exact." Where the query log keeps
  every query, the lists have no such line. A list with no row never shows this line. It shows its
  own line for no rows, or a line about the hours above.
- The chart "Active devices per hour". An hour in which the log kept only some of its queries as
  rows counts the devices of the kept rows alone, so the real number can be higher. A gray line
  under the chart says "In some hours, the query log kept only some of its queries as rows. Those
  hours count only the devices of the kept rows, so the real number can be higher." The box of such
  an hour adds the gray line "Kept rows only". The bars keep their color.
- If the log kept no row of a range, no list names its queries. The list then says "No list names
  the queries of this range. The query log kept no row of them, because "Keep one query in" was
  above 1. The counts of the page stay exact." It shows only where none of the lines about the
  hours above shows, because those lines name "Keep one query in" as a cause too. The list can
  still hold the rows of updates and zone transfers, which the log always keeps, and then the line
  shows under them. An hour of this kind has no count of devices, so the chart marks it "Not
  counted".

The page does not say how much a figure can be off. The server states a limit: when you change
"Keep one query in" from one number above 1 to another, the count does not start again. So at each
such change, up to (old number - 1) + (new number - 1) queries can count in an hour whose rows
were kept under the other number, or in an hour with counts and no rows. A range that holds such an
hour and hours of one other number still reads as that number. The number in the line is the number
of the rows, not a promise that every query of the range was kept under it. A search by name or by
client in the query log finds the kept rows only. See
[Keeping one row in N](../server/query-log.md#keeping-one-row-in-n) for the rule of the server.

## How answered

The panel "How answered" shows a ring with the parts of all queries in the time range, by where
each answer came from. The parts add up to the queries, so the percents add up to 100%. The list
beside or under the ring gives each part with its number of queries and its percent. The parts keep
one order, so a part keeps its place and its color.

Each line of the list is a button. Click or tap it, or press Enter or Space on it, and a box opens
next to it. The box gives the name of the part, its number of queries, its share of the ring, what
the part means, what its terms mean, and an example of when it happens. To close the box, press Escape, or click or tap outside it. The
focus then goes back to the line. Where the box does not fit under its line, it moves up only as
far as it must, over its line and the lines near it, so the ring stays in view where the box
fits. A box taller than the screen covers the ring and scrolls inside. The parts mean this:

- "Cached": "Answered from the cache of this server, the answers that it got before". Each answer
  stays for its time to live (TTL), which the server counts as at most a day by default. After
  that, the server keeps the answer three more days, so it can still answer when your internet
  link is down. Cached also holds the
  answers past their TTL and those made from a denial proved before. The color is the color of
  "Cached" in the chart of queries. Because it holds those answers too, it can be more than the
  card "Answered from cache" and the part "Cached" of the chart. Its box
  gives the number of each kind under "It holds": "In its time to live", "Past its time to live"
  and "Made from a denial proved before". Many answers past their time to live can show an outage
  of the upstream servers.
- "Authoritative": "Answered from a zone of this server". For example, a laptop asks for
  `nas.home.arpa`, and your zone `home.arpa` holds it.
- "Written by this server": "An answer that this server wrote itself, such as a refusal". Its box
  gives three codes, each with an example. REFUSED: a device outside "Who can use the resolver" of
  [The This node page](settings.md#the-this-node-page) asks for a name on the internet. SERVFAIL: no
  server that this one asks replied in time. FORMERR: the question breaks the rules of DNS, such as
  one query with two questions. In the hour of an upgrade from an older Tadoru release, some answers
  from a zone can show here.
- "Blocked": "Blocked by a blocklist or a rule of the Rules page". The color is the color of
  "Blocked" in the chart. Its box says what to do when a site that you need stops working: find its
  names in the query log, and add them to "Allowed names" on the Rules page ([The Rules](rules.md)).
- "Forwarded": "Sent to an upstream server", a resolver that this server asks, such as one of the
  "Forwarders" in DNS.
- "Resolved": "Found by this server, from the root servers down", in the recurse mode.

An answer that fails the DNSSEC check, the check of the signatures that prove that an answer is
real, goes out as SERVFAIL. It counts in "Forwarded" or "Resolved", where its answer came from.

A failed query is in the part of its source, because a failure can come from any of them. A line
under the list gives the number of queries that failed, for example "12 queries failed, so their
devices got no records, only the code of an error, such as SERVFAIL or REFUSED.". A failed query
is one that was not blocked and got a code other than NOERROR and NXDOMAIN. "Show failed queries"
under the line opens the Query log with "Result" on "Failed", over the same choice of time range.
The Query log can show fewer queries than the line counts. It keeps its queries for less time than
the hourly counts, and its range starts that long before now, not at the start of an hour.

Where an older Tadoru release counted an hour of the range, the line counts only the queries that
failed with SERVFAIL, for example "3 queries failed with SERVFAIL, so their devices got no records,
only the code of an error.". It then has no link.

The hole of the ring gives the number of queries in the time range, the same number as the card
"Queries". A part that is less than 0.1% shows "<0.1%".

An older Tadoru release counted the queries of each hour, but not by source. Its cached and blocked
queries are in their parts, and a gray line gives the number of the other queries, for example "120
queries have no source. An older Tadoru release counted them, but not by source.". The hole then
gives only the queries that the ring counts.

To see one part, put the pointer on it, or tap it on a phone. A box then gives its name, its number
of queries, its percent and what it means. The box sits beside the ring, or under it when the list
is beside the ring. The part grows out of the ring, and the other parts fade. Its line in the list
is shaded. To close the box on a phone, tap the part again, or tap outside the ring. Escape closes
it too. The pointer on a line of the list shows the part on the ring the same way. With the
keyboard or a screen reader, use the lines of the list: their boxes hold all that the box of the
ring shows.

The rings use shades of gray for categories. "Cached" and "Blocked" keep the colors from the chart of queries.
Each ring has its own list with names and counts. Use those names to identify parts with similar shades.

## Record types

The ring "Record types" works as the ring "How answered" does: the list gives each part with its
number of queries and its percent, the pointer or a tap on a part shows its box, and a line of the
list opens a box with more. The parts keep one order, so a part keeps its place and its color. The
parts are the types that the questions asked for:

- "A" (IPv4 address), "AAAA" (IPv6 address), "HTTPS" (how to reach an HTTPS service), "PTR" (name
  of an address) and "TXT" (free text). The box of each type says what a record of the type holds,
  and gives an example of when a device asks for it.
- "Other": every other record type, such as MX or SRV. Its box names the five types with the most queries, with the
  number of queries and a description of each, for example "MX" (mail server). The rest of the
  types have one line, for example "3 more types". "Rarer types" is last: the server does not name
  the types past the 32 most frequent of an hour. A type with no name shows as its number, for
  example "TYPE65280".

The hole gives the number of queries that the ring counts. An older Tadoru release counted the
queries of each hour, but not by record type, so the queries of its hours are in no part. A gray
line under the list then gives their number, for example "120 queries have no record type. An older
Tadoru release counted them, but not by record type.". If no query of the range has a record type,
this line takes the place of the ring.

## Response codes

The ring "Response codes" works as the ring "Record types" does. Its parts are the response codes
of the answers, the word that says how each question went. Each code has a short description:

- "NOERROR" (the server answered with no error). Its box says that an empty answer carries it too,
  where the name exists but has no record of the type asked, and so does a blocked name, because
  blocking answers with the address 0.0.0.0 by default.
- "NXDOMAIN" (the name does not exist). Its box says that a blocked name counts here only where
  blocking is set to answer that the name does not exist, and gives an example, a name with a
  typo.
- "SERVFAIL" (the server could not get an answer). The chart of queries shows these queries as
  Failed. Its box gives an example: no server that this one asks replied in time.
- "REFUSED" (the server refused to answer) and "FORMERR" (the server could not read the
  question), each with an example in its box.
- "Other": every other code, such as NOTIMP. Its box names the five codes with the most queries,
  with a description of each. The rest of the codes have one line, for example "3 more codes".
  "Rarer codes" is last: the server does not name the codes past the 16 most frequent of an hour.
  A code with no name shows as its number, for example "RCODE23".

An older Tadoru release counted the queries of each hour, but not by response code. A gray line
under the list then gives their number, for example "120 queries have no response code. An older
Tadoru release counted them, but not by response code.".

## Transports

The ring "Transports" works as the ring "Record types" does. Its parts show how the queries came:

- "UDP" and "TCP": plain DNS, which anybody on the network can read.
- "DoT", "DoH" and "DoQ": DNS over TLS, over HTTPS and over QUIC, which are encrypted.
- "DoH3": DNS over HTTPS on HTTP/3, which is encrypted too. It stands beside "DoH". An hour that
  an older Tadoru release counted holds these queries in "DoH", and none in "DoH3".
- "Other": a transport that a later Tadoru release counts and this console does not know yet. Its
  box gives the name and the number of queries of each such transport.

The box of each transport says how it works, and gives an example of a device that uses it, such as
an Android phone with "Private DNS" for DoT. Then it names the setting of the This node page
([The This node page](settings.md#the-this-node-page)) where the server answers it, and the port
that an address there takes where it names no port:

- "UDP" and "TCP": "DNS addresses", port 5300. Devices ask on port 53, so give the address that
  they use with port 53.
- "DoT": "DNS over TLS addresses", port 853.
- "DoH": "DNS over HTTPS addresses", port 443. A proxy can also send it to the "Plain HTTP
  addresses", port 8053, or to the local socket.
- "DoH3": "DNS over HTTP/3 addresses", UDP port 443.
- "DoQ": "DNS over QUIC addresses", UDP port 853.

The hole gives the number of queries that the ring counts. An older Tadoru release did not record
the transport. The server also keeps no transport for a query while "Store the clients" is off in
the DNS settings. A gray line under the list then gives the number of those queries, for example
"120 queries have no transport. An older Tadoru release did not record their transports, or the
privacy settings left them out.". If no query of the range has a transport, this line takes the
place of the ring.

## The reads of the page

The page reads the server again every 15 seconds while the browser tab shows it. When the tab is
hidden, the page stops reading. When you show the tab again, the page reads at once.

The poll bar counts down to the next read, for example "Next read in 12 s". The ring around the
arrows of the button at its left empties as the time goes. If a read takes more than a moment,
the arrows turn, and the bar says "Reading". Beside the countdown, the bar shows the time of the
last read, for example "Read at 21:40:12".

When a read gives a new number, only the digits that changed roll to their new digits: up when
the number grew, down when it fell. A number that gets longer, or a time that changes its unit,
changes at once. If your system asks for less motion, no digit rolls, and the new number shows at
once. A screen reader reads the number alone.

- To stop the page from changing, click "Pause". The bar then says "Paused", and the ring is
  empty. The pause ends when you click "Resume", choose another range, or reload the page.
- To start the reads again, click "Resume". The page reads at once.
- To read at once, click the button with the arrows, "Read now".

## Errors

- While the page reads for the first time, the status icon is a gray circle, and the cards, the
  charts, the upstream servers, the top lists and the rings show gray bars.
- If the first read of the health fails, the status icon is a red question mark. Its panel says
  "The health of the server is not known", names the problem, and shows "Try again". Click it to
  read again.
- If the first read of a card, a chart, the upstream servers, a top list or a ring fails, it names the problem in
  red, for example "The console cannot reach the server.", and shows "Try again". Click it to
  read again. While a read runs, "Try again" is gray and waits for it. The next read of the poll
  also tries again.
- If a later read fails, the page keeps the last numbers. The poll bar then says "The last read
  failed:" and names the problem. It counts down to the next try, for example "Next try in 12 s".
- The cards of queries can say "The server is busy. Try again soon.". The usual cause is a query
  log of the server that does not run. The server then has no counts to give.
- "Upstream servers" can say "Another request of this kind is running". The server reads these numbers for
  one page at a time, and another open page read them at the same moment. The next read tries again.
- If your session ends, the console opens the "Log in to Tadoru" page.
