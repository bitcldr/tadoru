# The Devices

> This page is a first draft. The maintainer has not yet approved the design of the devices page,
> so the page and this text can change.

The devices page shows each device that `clients.toml` names on the server, and the group of each
device. It also shows each group and what the group blocks. Did the query log show a blocked query
from a device? Then use this page to find the group of that device and the rules of the group. To
open the page, click "Devices" in the sidebar.

The page reads the devices at two times: on open, and after a click on "Read again". It does not
read again by itself.

The page only shows the devices and the groups. You cannot add, change or remove a device or a
group on this page, because the server cannot change `clients.toml` from the console yet. To
change a device or a group, edit `clients.toml` on the server, then click "Read again".

## The header

Under the title "Devices", one line says: "The names and groups of clients.toml. Edit that file on
the server." On the right is "Read again". Click it to read the devices again, for example after
you changed `clients.toml`.

## The devices table

The first table has one row for each device that `clients.toml` names, in the order of the server.

- "Device": the name of the device in `clients.toml`.
- "Group": the name of the group of the device.

The last row is "Every other device". It is not one device. It is each device that `clients.toml`
does not name, and the column "Group" gives the group of those devices.

The page does not show the addresses of a device. The server does not send them to the console. So
you cannot go from a device on this page to its queries on the query log.

## The groups table

The second table has one row for each group, in the order of the server. The group `default` is
first.

- "Group": the name of the group.
- "Devices": how many rows of the devices table are in this group. "Every other device" counts as
  one row.
- "Blocking": "On" means that the group blocks names. "Off" in yellow-brown means that the group
  blocks nothing.
- "Lists": the blocklists that the group uses.
  - "All lists": the group uses every blocklist of the server. Under it, in small text, are the
    names of the lists that the server has now.
  - The names of the lists: the group uses only these lists.
  - "No lists": the group uses no blocklist.
- "Own rules": the rules that `clients.toml` gives to this group only, for example "2 blocked, 1
  allowed". "None" means that the group has no rules of its own.
- "Answer": what the server answers to a blocked name for a device of this group.
  - "Default": the group does not set an answer, so `blocking.toml` decides.
  - "Zero address": the server answers with the address 0.0.0.0 or `::`.
  - "No data": the server says that the name has no address of the type that the device asked for.
  - "NXDOMAIN": the server says that the name does not exist.
  - "Address": the server answers with the addresses under the word.
  - Another word: a newer server sent an answer that this console does not know.

Under a row, a line that starts with "Also:" names the other settings of the group. The line shows
only the settings that the group sets. A setting that the group does not set comes from
`blocking.toml`.

- "Tests the names inside an answer.": the server also blocks an answer that leads to a blocked
  name through another name. "Does not test the names inside an answer." means that it does not.
- "Tells Firefox that this network filters DNS.": the server tells Firefox not to send its queries
  to a server outside this network. "Does not tell Firefox that this network filters DNS." means
  that it does not.
- "Blocks Private Relay." or "Allows Private Relay.": whether a device of this group can use the
  Private Relay of Apple, which sends its queries past this server. "Private Relay:" with another
  word is a value that this console does not know.

## On a phone

On a narrow screen, the groups table shows no column titles. Each row shows the name of the group
first. Under it, each part has its title before it, for example "Blocking On".

## When there is nothing to show

"No devices are named yet. Name them in clients.toml on the server.": `clients.toml` names no
device. The page shows this line in place of the devices table. The groups table still shows,
because the group `default` applies to every device.

## Errors

When the page cannot read the devices, it shows the error of the server in red, with "Try again".
Click "Try again" to read the devices again. When the page already shows the devices, it keeps them
on the screen and shows the error above the tables.

- The console cannot reach the server: check that the server runs and that your network works.
- Your session ended: the console opens the login page. Log in again.
