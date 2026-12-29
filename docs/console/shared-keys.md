# Shared Keys

The Shared keys page lists the TSIG keys of the server. TSIG (transaction signatures, RFC 8945)
signs a DNS message with a secret that two servers share. With a shared key, a peer server can
transfer a zone, send a NOTIFY or send an update that this server trusts. To open the page, click
"Shared keys" in the Serve group of the sidebar. Its address is `/settings/keys/`.

An operator and an administrator see the page, and so does each account with the right `modify` on
`node`, because the name of a key says who can change a zone. Another person can open the address. The
page then says "This account cannot open this page", and reads nothing. A person who is not an
administrator gets the line "Only an administrator can add or remove a key." under the text that says what the page is for.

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

## Add a key

Only an administrator can add a key. Click "New key" to open the form "New shared key":

1. In "Name", type the name of the key, such as `xfr.example.com`. The peer must use the same
   name.
2. In "Algorithm", pick the algorithm of the signature. Keep `hmac-sha256` unless the peer needs
   another. The names `hmac-sha1` and `hmac-sha1-96` are for an old peer only, and the server
   refuses them with a secret that it makes.
3. In "Secret", pick who gives the secret:
   - "The server makes it": the server makes a random secret, and shows it once after the add.
   - "Base64, from the peer": paste the secret of the peer as base64, with its padding.
   - "Text, from the peer": type the secret as text. Its bytes are the secret.
4. Click "Add key". While the server works, the button says "Adding", and the form stays open.

If the server refuses a value, its words show under the field, and the field gets the focus. The
form keeps what you typed, so you can fix it. If the server is busy with another change of a key,
the form waits one second and sends once more.

The secret field is a text field, not a password field, so the browser does not offer to save the
secret of a peer. When you leave the page, the console forgets a secret that you typed.

### The secret, once

If the server made the secret, the form shows it once, as "Secret (base64)" and as a "Key clause"
that many DNS servers read. Click "Copy" beside a field to copy it. If the browser has no
clipboard, such as on a page over plain HTTP, select the text and copy it yourself.

Until one copy works, the first "Close" says "Close without copying", and a second click closes.
A move to another page asks first, too. The server never shows the secret again. If you lose it,
remove the key and add it again.

If the line "Can be lost" shows, the key works now, but a crash of the server can lose it. After a
restart, look at the list, and add the key again if it is gone.

### When the answer is lost

Sometimes the console gets no clear answer, for example when a proxy between the browser and the
server fails. Then the form shows "Did the server add the key?", reads the list once, and says
what it found:

- If the list does not hold the key, or the console cannot read it, click "Try again". The server
  refuses a second key of the same name, so a second send is safe.
  If you left the page in the meantime, the form asks for a typed secret again and sends nothing before.
- If a key of this name was there before, or differs from the key that you sent, click "Back to
  the form" and pick another name.
- If the key is there with a secret that the server made, the secret did not reach the console.
  Click "Remove key", then add the key again to get a new secret.
- If the key is there with the secret that you gave, the form closes, and the key is ready.

## Remove a key

Only an administrator can remove a key. Click the menu at the end of the row, then "Remove key".
The question "Remove the key xfr.example.com?" says that a peer that signs with this key can no
longer transfer, notify or update, and that the secret is gone for good. If settings use the key,
the question lists them. Click "Remove key" to remove it. The question stays open until the server
answers.

- If the server removed the key, or the key was gone already, a message says so, and the list reads
  again.
- If settings use the key, the server keeps it. The box "Not removed" above the table lists each
  setting, such as "Zone home-arpa: transfer.allow[0].key". Change each setting so that it names
  another key or none, then remove the key again. Click "Read again", or the close button of the
  box, to take the box away.
- Each line of the box is a link to its setting. A line of a primary zone, a catalog zone, a
  secondary zone or a secondary catalog opens the page of the zone at the panel "Transfers and
  NOTIFY". A line of the DNS settings opens the field "Who can transfer the zones" or "Shared key of
  NOTIFY" on the Zones tab of the DNS page. The page marks the panel or the field for a moment. A
  member of a secondary catalog has no transfers panel in the console, so its line opens the page of
  the zone alone. Change that rule in `zones/<zone-id>/zone.toml` or through the API. A line of a
  setting that this console does not know stays plain text.
- The box goes when you leave the page. To list the settings that still use the key, choose
  "Remove key" again.
- If the server cannot say for sure that the key is gone, a warning has the button "Remove again".
  Click it to send the remove once more, with no question. The server reads its file first, so the
  answer is sure.
- If the server refuses, a message gives its words. If another change of a key runs, the console
  waits one second and sends once more.

## When the page cannot show the keys

- While the list loads, gray rows take the place of the table.
- With no key, the page says "No shared keys yet".
- If the read fails, the page shows the words of the server and "Try again". If a read fails after
  the table showed, the table stays, and the problem shows above it.
- If the key file of the server does not read, a box with the word "Cannot read" takes the place
  of the table. It says what does not read, how to fix it on the host of the server, and that the
  server holds no key until then. While the file does not read, every signed transfer, NOTIFY and
  update fails. Do not delete the file, because it holds every key.
