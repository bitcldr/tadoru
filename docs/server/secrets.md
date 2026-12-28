# Secrets

A secret is a value that lets its holder act as a person, as this server, or as one of its peers.
This page lists each one, says what a restart, a backup and a restore do with it, and says how to
change it. If a secret leaked, start at [After a leak](#after-a-leak).

No command and no route shows the value of a stored secret again, with one exception: `GET
/api/session` gives the forgery token of a session to the holder of its cookie. A new API token, the secret for an
authenticator app, recovery codes, a made TSIG key and the setup token are shown or written once. `tadoru secret list` says which of the
keys and secrets outside the accounts are set ([`tadoru secret`](cli.md#tadoru-secret)).

## Each secret

The paths are under the [state root](glossary.md#state-root). The names in the first column of the
second table are those of `tadoru secret list`.

The secrets of the accounts are in `state.sqlite`, except one key:

| Secret | What the server keeps | Where |
| --- | --- | --- |
| Password | An argon2id hash | `state.sqlite` |
| API token | A SHA-256 hash | `state.sqlite` |
| Session | A SHA-256 hash of the cookie, and the forgery token as it is | `state.sqlite` |
| Secret of an authenticator app, for a second factor | The secret, encrypted with the seal key | `state.sqlite` |
| Recovery code | A SHA-256 hash | `state.sqlite` |
| Seal key | The key | `secrets/accounts/seal.key` |

The other keys and secrets are files:

| Name in the list | What it is | Where |
| --- | --- | --- |
| `tls_pkcs12_password` | The password of the PKCS #12 file of `tls_pkcs12_file` | `secrets/node/` |
| `outbound_proxy_password` | The password of the user of the outbound proxy | `secrets/node/` |
| `oidc_client_secret` | The secret of this server as a client of an OpenID Connect provider | `secrets/shared/` |
| `tsig_keys` | The keys that this server shares with its peers ([TSIG keys](tsig.md)) | `secrets/tsig/keys.toml` |
| `acme_account_key` | The key of the account at the certificate authority | `pki/acme/` |
| `acme_certificate_key` | The key of the certificate from that authority | `pki/acme/` |
| `self_signed_key` | The key of the certificate that the server signed itself | `pki/self-signed/` |
| `transfer_identity_key` | The key of the client identity of zone transfers | `pki/transfer-client/` |
| `zone_signing_keys` | The keys that sign zones ([Signed zones](signing.md)) | `secrets/dnssec/` |
| `setup_token` | The token that makes the first administrator | `setup-token` |

Two secrets are yours, and the server does not keep them. One is the passphrase of a backup. The
other is the key file of a certificate that you bring, as `tls_private_key_file` or
`tls_pkcs12_file` names it. The server reads that file and does not write it. Keep it outside the
config root and the state root. A key file inside the config root goes into each revision and into
each archive of a backup. A PKCS #12 file that is in the config root at the first start goes into the
revisions and into each archive. The passphrase of the backup encrypts neither of them there. Only the
password of a PKCS #12 file protects its key there.

The server stores the client secret for one provider. It stores `issuer`, `client_id` and
`metadata_url` of `[oidc]` in `sign-in.toml` beside the value
([The provider of the client secret](cli.md#the-provider-of-the-client-secret)). This version offers no
login at a provider yet, so it sends the secret nowhere.

A person turns on a second factor for the own account
([Turn a second factor on](accounts.md#turn-a-second-factor-on)). The server makes the seal key for the
first one.

A release can raise the settings of the password hash. The next good login then makes a new hash of
the same password
([A release with stronger settings for the hash](accounts.md#a-release-with-stronger-settings-for-the-hash)).

## Restart, backup and restore

A restart keeps every secret above, with one exception. While no administrator can log in, a start
writes a new setup token if the old one does not work. A start removes the token once an administrator
can log in. A session ends eight hours after its login, with or
without a restart.

A backup with no passphrase is refused while `secrets/`, `pki/` or `cluster/` holds something that
it must encrypt. The seal key is the exception. [The passphrase](backup.md#the-passphrase) has the
exact rules.

| Secret | Backup with a passphrase | Backup with no passphrase | Restore |
| --- | --- | --- | --- |
| Passwords, API tokens, recovery codes, app secrets | In the archive, encrypted | In the archive, **not** encrypted. App secrets stay sealed by the seal key | If the restore can open them, the accounts of the archive replace those here |
| Sessions | In the archive, encrypted | In the archive, not encrypted | If it replaces the accounts, it ends every session |
| Seal key | Encrypted | Left out, and the backup says so | Follows the accounts ([What a restore does with the second factors](backup.md#what-a-restore-does-with-the-second-factors)) |
| Node secrets, client secret, TSIG keys, ACME, self-signed and transfer keys | Encrypted | Refused while they are there | See below |
| Zone signing keys | The key of each zone, encrypted. Next and old key files are left out | Refused while they are there | Keeps each key file that this node has ([The keys of signed zones](backup.md#the-keys-of-signed-zones)) |
| Setup token | Not in the archive | Not in the archive | None comes back |
| Your certificate files | Not in the archive if they are outside both roots. A key file in the config root goes in, and so does a PKCS #12 file that is there at the first start, **not** encrypted by the backup. For PKCS #12, see [The PKCS #12 file and its password](backup.md#the-pkcs-12-file-and-its-password) | The same | You keep them |

The restore of the files under `secrets/` and `pki/` follows these rules:

- If the archive was made without a passphrase, or you give none, the files here stay as they are.
- With the passphrase, each file of the archive takes the place of the file here.
- If the passphrase opens some file of `secrets/` other than a zone signing key, the restore removes
  the other files of `secrets/`. The seal key and the zone signing keys follow their own rows.
- The same is true for `pki/`.

So a restore can remove a secret that you added after the backup. It can also bring back a secret
that you replaced or removed. The preview of a restore lists the files that it replaces and removes.
If an archive was made without a passphrase, a restore of it still replaces the accounts.

## How to change a secret

| Secret | How to change it | What stops working |
| --- | --- | --- |
| Password | Change your own, or an administrator sets it. On the host: `tadoru accounts password <name> --password-file <path>` | Every session and API token of the account |
| API token | Make a new one, move each script to it, then `DELETE /api/tokens/{token}` ([API tokens](accounts.md#api-tokens)) | The old token |
| Session | `DELETE /api/sessions/{id}`, or `DELETE /api/accounts/{account}/sessions` ([See and end sessions](accounts.md#see-and-end-sessions)) | That session, or all of the account |
| Recovery codes | `POST /api/accounts/{account}/recovery-codes`, for your own account, with your password and a code of your phone ([New recovery codes](accounts.md#new-recovery-codes)) | The old codes |
| Secret of an authenticator app | Take the second factor away ([Take a second factor away](accounts.md#take-a-second-factor-away)), then turn it on again ([Turn a second factor on](accounts.md#turn-a-second-factor-on)) | The app and the recovery codes |
| Seal key | Stop the server, run `tadoru accounts totp-off --all` as the user of the server, start it | Every second factor |
| `tls_pkcs12_password` | Write the file again with a new password at a new path, and send both ([A new file with a new password](encrypted-dns.md#a-new-file-with-a-new-password)). `tadoru secret set tls_pkcs12_password` alone only stores the password that opens the file | Nothing for a copy of the old file, which keeps the old password |
| `outbound_proxy_password` | Change it at the proxy, then `tadoru secret set outbound_proxy_password` | The old password |
| `oidc_client_secret` | Make a new one at the provider, then `tadoru secret set oidc_client_secret`. Write it again after a change of `issuer`, `client_id` or `metadata_url` too | The old secret, once the provider removes it |
| `tsig_keys` | Add a key with a new name, move the peer and each setting to it, then remove the old key ([`tadoru tsig`](cli.md#tadoru-tsig)) | The old key |
| `acme_account_key` | Stop the server, run `tadoru acme rotate-account-key`, start it ([`tadoru acme`](cli.md#tadoru-acme)) | The old account key |
| `acme_certificate_key` | Each renewal makes a new key. For one now, see [A new certificate from ACME](#a-new-certificate-from-acme) | The server no longer uses the old key |
| `self_signed_key` | Stop the server, remove `pki/self-signed/`, start it ([A certificate that the server makes](encrypted-dns.md#a-certificate-that-the-server-makes)) | Each pin of the old key, and each browser that accepted the old certificate |
| `transfer_identity_key` | `tadoru transfer identity --replace --pin PIN`, then give the new pin to each primary ([`tadoru transfer`](cli.md#tadoru-transfer)) | Each transfer of this node, until its primary has the new pin ([A secondary over TLS or QUIC](zones.md#a-secondary-over-tls-or-quic)) |
| `zone_signing_keys` | Give the zone a new key, in the order that [Signed zones](signing.md) gives. A release does not sign yet | The old key, once the parent zone drops its record |
| `setup_token` | While no administrator can log in, remove the file `setup-token`, then restart the server | The old token |
| Your certificate key | Get a new certificate with a new key, and put it at the same paths | Nothing, until you revoke the old certificate |
| Passphrase of a backup | Use a new one for the next backup | Nothing. Each old archive still opens with the old one |

The server writes no new password for a proxy, a provider or a peer. Change the value on both sides.

### A new certificate from ACME

The server has no command that orders a certificate now. To get a new key before the next renewal, you
move the ACME files away, and the server orders again.

Until the order ends, every listener that uses this certificate fails each handshake: DNS over TLS, HTTPS
and QUIC, and the console and the API over TLS. After a failed order, this can last up to 7 days,
because of [the limits of the authority](encrypted-dns.md#the-limits). Use the socket in that time.

The paths below are those of the systemd unit.

1. Stop the server.
2. If the account key leaked, run `sudo -u tadoru tadoru acme rotate-account-key`.
3. Make a private directory outside the state root: `sudo install -d -m 700 -o tadoru -g tadoru
   /var/lib/tadoru-acme-old`.
4. Move the files there: `sudo mv /var/lib/tadoru/pki/acme /var/lib/tadoru-acme-old/`.
5. Start the server. It makes a new account and orders a certificate.
6. Open `/var/lib/tadoru-acme-old/acme/challenges.toml`, if it exists. Delete each DNS-01 record that
   it names with `tadoru zone change` ([`tadoru zone`](cli.md#tadoru-zone)), before step 8.
7. When the new certificate serves, revoke each certificate under `acme/certificates/` there that did
   not expire, with an ACME client. There can be two: the one that served, and the one before it. Give
   the client `chain.pem` and `key.pem` of each.
8. Delete `/var/lib/tadoru-acme-old`.

To go back before step 8, stop the server and remove the new `/var/lib/tadoru/pki/acme`. Then move
`/var/lib/tadoru-acme-old/acme` back to that place, and start the server. After a leak, do not go back, because that
puts the leaked key into service again. The server cannot revoke a certificate itself. The old one stays
valid until it expires, or until you revoke it.

## After a leak

Do the steps of each row that matches. If more than the files of one row leaked, do all of them.

| What leaked | What to do |
| --- | --- |
| A session cookie | End the sessions of the account. For an administrator, read the history of the accounts |
| A password | Change it, and run `tadoru accounts totp-off <name>` on the host, because a new password keeps a second factor that a thief turned on. Revoke each token that the account made for another account. For an administrator, read `GET /api/accounts/history` and correct each change: accounts, groups, roles, passwords and tokens |
| An API token | Revoke it. Then look for changes that you did not make |
| `state.sqlite` | Do the row of a password for each account. A password can be guessed from its hash, and a short one fast |
| The seal key | Stop the server and run `tadoru accounts totp-off --all`. Each person turns the factor on again. With `state.sqlite`, change each password too |
| The setup token | If no administrator can log in, remove `setup-token` and restart. Make sure that you know each administrator |
| A file of `secrets/node/` | Change the password at the proxy, or make a new PKCS #12 file with a new key and password |
| The client secret | Make a new one at the provider, write it here with `tadoru secret set oidc_client_secret`, then delete the old one at the provider. With the old one, somebody can pretend to be this server there |
| The TSIG key file | Change each key with its peer |
| Files of `pki/acme/` | Do the steps of [A new certificate from ACME](#a-new-certificate-from-acme), with step 2 |
| Files of `pki/self-signed/` | Make a new one. At each client, remove the old pin or certificate and add the new one |
| Files of `pki/transfer-client/` | Replace the identity, and give each primary the new pin. This node gets no transfer until then. The old identity works at a primary until you remove the old pin |
| Files of `secrets/dnssec/` | Give each zone a new key |
| Your certificate key | Revoke the certificate, and get a new one with a new key |
| An archive with no passphrase | Do the row of `state.sqlite` |
| Any archive of a node with a key file in the config root, or a PKCS #12 file that was there at the first start | Do the row of your certificate key |
| An archive and its passphrase | Do each row for what the archive holds |
| The host, or the whole state root | Do each row |

The server cannot guess a token, a session or a recovery code from its hash, and neither can a thief.
They are long random values. A password that a person chose is different.

A restore of an archive from before the leak brings the old secrets back. Do the steps again after
such a restore ([What to do again](backup.md#what-to-do-again)). Then make a new backup with a new
passphrase. Delete the old archives only after that.
