# Shared Keys

The Shared keys page lists the TSIG keys of the server. TSIG (transaction signatures, RFC 8945)
signs a DNS message with a secret that two servers share. With a shared key, a peer server can
transfer a zone, send a NOTIFY or send an update that this server trusts. To open the page, click
"Shared keys" in the Serve group of the sidebar. Its address is `/settings/keys/`.

Only an operator and an administrator see the page, because the name of a key says who can change
a zone. A viewer who opens the address gets the line "Only an operator or an administrator can see
this page.", and the page reads nothing. An operator gets the line "Only an administrator can add
or remove a key." under the intro.

The page reads the list at its open. Click "Read again" to read it once more. The page does not read
the list by itself, because the keys change only by a change of a key.

## Read the keys

The table gives one row for each key, in the order of their names:

- "Name": the name of the key, such as `xfr.example.com`. The peer must use the same name.
- "Algorithm": the algorithm of the signature, as the server spells it, such as `hmac-sha256`.
  Click the name, or rest the pointer on it, to read what it means. An algorithm that this console
  does not know shows as it is, with no help.
- "Secret": the length of the secret, and who made it: "32 bytes, made by this server" or "20
  bytes, given". The page never shows a secret, because the server never sends one in the list.
- "Added": the time of the add, such as `2026-12-03 08:51:06`. It is in the time zone of your
  browser.
- "Used by": "None", or the number of the settings that name the key. Click the number to see each
  setting, such as "Zone home-arpa: transfer.allow[0].key" for a zone, or "DNS settings:
  zones.transfer.allow[0].key" for `server.toml`.

On a narrow screen, such as a phone, each row has two lines. The name and the algorithm are on the
first line, and the secret, the time and the uses are on the second. Each value after the name has
its label.

## When the page cannot show the keys

- While the list loads, gray rows take the place of the table.
- With no key, the page says "No shared keys yet".
- If the read fails, the page shows the words of the server and "Try again". If a read fails after
  the table showed, the table stays, and the problem shows above it.
- If the key file of the server does not read, a box with the word "Cannot read" takes the place
  of the table. It says what does not read, how to fix it on the host of the server, and that the
  server holds no key until then. While the file does not read, every signed transfer, NOTIFY and
  update fails. Do not delete the file, because it holds every key.
