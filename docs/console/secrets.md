# The Secrets

The Secrets page lists each secret of the server that no account holds, such as the shared keys and
the key of a certificate. It says whether a secret is set, whether the server can read it, and how
old it is. It never shows a value, because the server sends none. To open the page, click "Secrets"
in the sidebar, under "Settings". Its address is `/settings/secrets/`.

Only an administrator sees the page, by the role of the account or of a group. No right gives it.
Another person who opens the address reads "Only an administrator can see this page".

The page reads the list at its open. To read it once more, click "Read again". It does not read by
itself, and it changes nothing.

## Read the list

The table has one row for each kind of secret, in the order of the server:

- "Secret": what the secret is, such as "Shared keys". A secret that this console does not know shows
  with its name.
- "State": one of the four states below.
- "Changed": the age of the secret, such as "8 months ago". Only a secret that is set and reads has
  one. "Time not known" says that the server could not read the time of the file.
- "Used by": "This node", or "Every node" for a secret that all nodes of a cluster share.

A row with more than one key, such as "Zone signing keys", has the time of the newest one. A restore
of a backup gives a secret a new time. An old secret has no warning, because the server does not
know how old your secrets can be.

On a narrow screen, such as a phone, the state and the age are on a second line under the name.

| State          | Means                                                                             |
| -------------- | --------------------------------------------------------------------------------- |
| "Set"          | The secret is there, and the server can read it                                   |
| "Not set"      | The server has none of this kind                                                  |
| "Not readable" | The secret is there, or an entry names it, but the server cannot use its file     |
| "Not known"    | The server did not end its look at the files, so it does not know if one is there |

"Set" does not say that a key works. The server reads the value of three secrets only: the password
of the PKCS #12 file, the proxy password and the client secret of the login provider. For each other
one, it looks at the files and does not open them.

If a row says "Not known", a line over the table says so too. The server looks at its files once at a
time, so a second administrator who reads the list at the same moment can get this state. Click "Read
again" after a moment. If the state stays, look at the disk of the server.

## See what is wrong, and how to change a secret

Click a row to open the secret in a panel. The panel says what the secret is for, its state, the day of
its last change, and which nodes use it. For a secret that is "Not readable", it says why and what to
correct, for example "The mode of the file is not 0600.". Where the panel says "Then restart the
server.", the server reads the file again only at its start. The panel gives the word of the server for
a reason that this console does not know.

Under "How to change it", the panel gives a link to the page of the console where one changes the
secret. Where the server has a command for it, the command stands there with "Copy". Run the command on
the host of the server.

| Secret                              | How to change it                                                                                                                                                              |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Password of the PKCS #12 file       | [This node](settings.md), or the command                                                                                                                                      |
| Proxy password                      | At the proxy first, then on [This node](settings.md) or with the command                                                                                                      |
| Client secret of the login provider | At the provider first, then with the command                                                                                                                                  |
| Shared keys                         | [Shared keys](shared-keys.md): add a key with a new name, change both servers, then remove the old key. With the command, put the name of the new key after `tadoru tsig add` |
| Key of the ACME account             | Only for a key that is set and reads: with the server stopped, the command                                                                                                    |
| Key of the ACME certificate         | Each renewal of the certificate makes a new key                                                                                                                               |
| Key of the self-signed certificate  | With the server stopped, remove `pki/self-signed/`. The next start makes a new key                                                                                            |
| Key of the transfer identity        | [This node](settings.md), or the command. Then give the new pin to each primary server                                                                                        |
| Zone signing keys                   | [The page of the zone](zones.md#make-a-new-key), only while the zone asks for no signature                                                                                    |
| Setup token                         | Remove the file `setup-token`, then restart the server                                                                                                                        |

The key of the ACME account signs its own change, so the panel gives the command only for a key that is
set and reads. The server makes this key at its first order of a certificate, and again at the next
order if the file is gone.

If the key of the ACME certificate is gone, restore the files of `pki/acme/` from a backup. If you have
no backup, do these steps:

1. Stop the server.
2. Move `pki/acme/` to a private directory outside the state root. The key of the ACME account goes with it.
3. Start the server. It makes a new account and orders a new certificate.
4. If the moved directory has the file `challenges.toml`, delete each DNS record that it names, with
   `tadoru zone change`.

Until the order ends, no listener that uses this certificate works, and this console is one of them where
it uses TLS. The authority limits how many certificates it issues for the same names
([The limits](../server/encrypted-dns.md#the-limits)), so this can last days after a failed order. Use
the commands on the host of the server in that time.

A restore keeps a key file of a zone that is there, also a damaged one. Stop the server and move the
damaged file to a private place before you restore it.

[A key in the list of the secrets that is unreadable](../server/troubleshooting.md#a-key-in-the-list-of-the-secrets-that-is-unreadable)
in the server manual has more about each reason.

[Secrets](../server/secrets.md) in the server manual says where each file is, and what to do after a leak.

## The secrets of the accounts

The passwords, the API tokens and the second factors of people are not in the list. They are with
their account, on [The Accounts](accounts.md).

## If the list does not load

If the first read fails, the page shows the words of the server and "Try again". If a later read
fails, the older list stays, with the problem over it. If you are no administrator any more, the list
goes away.

If one entry of the answer is not in the form that the console expects, the page shows no list at
all. A list with a wrong "Not set" can lead you to set a secret that is there.
