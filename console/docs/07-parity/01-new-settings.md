# The New Settings

The settings that server phase 11 adds become fields in the tabs that the DNS page and the This
node page have now (ADR-024). The features of the server that add them are 11.01 and 11.04 to
11.09. This file gives each field its place, its kind, its words and the server task that it waits
for. The tasks are grouped by server feature, so each one can land as soon as its server task
lands. "Decisions" at the end holds what the maintainer decided.

## What

Each new setting of `server.toml` and `node.toml` is a field of a settings form, with an entry in
`FIELDS` of `lib/drafts/fields.ts`. Most are kinds that the form has now: a switch, a whole
number, a text, a choice or a list. Three new kinds come with them:

- An access list, for the four lists that take deny entries. Each entry is a row with the choice
  "Allow" or "Deny" and an address or a subnet. The console writes the `!` of a deny entry, and the
  user never types it.
- A set of closed words, a check box for each, for `outbound_proxy_for`.
- A secret, for the password of a PKCS #12 file and the password of the outbound proxy. The row
  says "Set" or "Not set", and an `admin` changes it through the secret route of the server. The
  value never goes into the draft, the review list or a `PATCH` (server ADR-012).

A setting whose default is the value of another setting says which value it takes now.

## Why

Without these fields, a user edits the TOML files on the server for a new setting. Examples are
the log file, the waits of the forwarders, the limits by UDP and the outbound proxy. Until a field has its entry, the setting
shows read-only on the tab "Other settings" (ADR-022), and the user cannot change it in the
console. A password cannot be set at all without the secret field, because no file and no `PATCH`
holds it.

## Scope

In scope:

- An entry in `FIELDS` or `SECRETS` of `lib/drafts/fields.ts`, a label, a short text and a help
  for each setting of the tables below.
- The access list, the set and the secret, and the line of an inherited default.
- New sections in the tabs that exist, and the unit `KiB`.
- New help words of settings that exist, where a server task changes what they do.
- The manual page `manual/settings.md`, in the task of each field.

Out of scope, each with the place that takes it:

- `zones.ns_ttl` of 11.01 is a field already, on the Zones tab (decision 239). The settings of
  `zone.toml` of 11.01, such as `record_expiry`, go to the zone page of phase 06.
- The switch `enabled` of `blocking.toml` (11.02 task 8) is designed in `03-blocklists.md`. Task 0
  below adds its entry and its words to `FIELDS`, because this file owns the table.
- The forms `tcp://` and `h3://` of a forwarder, and the picker of public forwarders, go to
  `02-forwarders.md`. The forwarders field stays a list.
- The Server log page of 11.04 goes to `05-server-log.md`. The notice of a newer release of 11.09
  goes to `06-update-notice.md`.
- The new parts of the full health, such as `telemetry` and the state of a secret. The status
  icon names each problem of the health already. The console does not show the fingerprints of a
  self-signed certificate (decision 362). Task 13c gives a problem of such a certificate its own
  help on the Overview.
- A new tab. The DNS page keeps its five tabs, and the This node page its four (ADR-024).

## Routes

The settings use the routes of `04-server/01-forms.md`, with no change: `GET`, `PATCH` and
`POST .../check` of `/api/server` and `/api/node`. Each new setting comes into their schemas with
its rule in `Server::RULES` or `Node::RULES`. So `rulesOf` reads its limits, its default, its
closed words and `x-restart` at run time (ADR-031).

The secrets use three new routes of server feature 11.07:

| Route                             | Role                            | What the page does with the answer                         |
| --------------------------------- | ------------------------------- | ---------------------------------------------------------- |
| `GET /api/node/secrets`           | `operator`, `admin`, the socket | Shows "Set" or "Not set", whether it reads, and its change |
| `PUT /api/node/secrets/{name}`    | `admin`, the socket             | Writes a password, and shows the result of the reload      |
| `DELETE /api/node/secrets/{name}` | `admin`, the socket             | Clears a password, and shows the result of the reload      |

- `GET /api/node/secrets` gives each secret with `name`, `set`, `readable` and `changed_at`.
  `changed_at` is the time of the last write, in seconds since 1970, and a clear leaves none.
- `name` is one of a closed set: `tls_pkcs12_password` (11.07 task 8) and
  `outbound_proxy_password` (11.08 task 13). Another name answers 404.
- The body of a `PUT` is `{"value": "..."}`, 1 to 1024 bytes of UTF-8, with no NUL and no line
  break. A longer value answers 413, and another bad value 422.
- A `PUT` and a `DELETE` answer 200 with `reload`: `served`, `failed` with a `reason`,
  `next_request` or `none`. A `DELETE` of a secret that is not set answers 200 with `none`.
- 422 `secret-refused`: the running source of a certificate does not open with the value, or the
  kind of the proxy cannot carry it. The old value stays.
- 503 `secret-unwritten`: the server did not write the value, and the old value stays. 503
  `secret-uncertain`: the new value serves but a crash can still lose it, or the server does not
  know whether the change took (decision 744).
- Each write needs the forgery token, as every write does. A problem never holds the value.
- `lib/api/secrets.ts` holds `readNodeSecrets(signal?, send?)`, `writeSecret(name, value,
send?)` and `clearSecret(name, send?)`. Each calls the generated SDK through `call`. The types
  come from `pnpm api:types` against the server of the task.

### What each server feature adds, and its task

A number such as "11.06 task 4" names the task of the server feature file in
`tadoru/docs/11-console-parity/`. The column "On server main" says which settings the server main
has. `zones.ns_ttl` of 11.01 is a field already, and `forwarder_timeout_ms` and `forwarder_retries`
of 11.05 task 3 are fields since console task 3. Each other task below waits for its server task.
When that server task has its commit, the task can start (the loop of the workspace).

| Server feature | Settings and routes                                                                                                              | Server tasks | On server main |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------- | ------------ | -------------- |
| 11.01          | `zones.ns_ttl`, done                                                                                                             | 3            | Yes            |
| 11.04          | `log_file_days`, `log_file_mib`                                                                                                  | 11           | Yes            |
| 11.04          | `log_local_time`                                                                                                                 | 12           | Yes            |
| 11.04          | `log_resolution_errors`                                                                                                          | 13           | Yes            |
| 11.04          | `telemetry_storage`, `telemetry_memory_mib`                                                                                      | 19           | No             |
| 11.05          | `forwarder_timeout_ms`, `forwarder_retries`                                                                                      | 3            | Yes            |
| 11.05          | `forwarder_concurrency`                                                                                                          | 8            | Yes            |
| 11.05          | `recursion_parallel`, and new help of `hedge`                                                                                    | 10           | Yes            |
| 11.05          | `denial_without_soa_ttl`                                                                                                         | 13           | Yes            |
| 11.05          | `ecs_network`                                                                                                                    | 18           | Yes            |
| 11.06          | Deny entries of `allow_recursion` and `encrypted_allow_recursion`                                                                | 4            | Yes            |
| 11.06          | Deny entries of `api_trust`                                                                                                      | 5            | Yes            |
| 11.06          | Deny entries of `http_trust`, and its refusal of a whole family                                                                  | 6, 7         | Yes            |
| 11.06          | The refusal of every public address in `api_trust`, `http_trust` and `proxy_protocol_from`                                       | 5b           | Yes            |
| 11.06          | `edns_answer_payload`, `edns_upstream_payload`                                                                                   | 8, 9         | Yes            |
| 11.06          | The fallback to a smaller `edns_upstream_payload` after a timeout, and new help                                                  | 9b, 9c, 9d   | Yes            |
| 11.06          | The fallback of `edns_upstream_payload` for a learned stub, across questions, and for an alias chain across routes               | 9e, 9f, 9g   | Yes            |
| 11.06          | `tcp_idle_timeout_seconds`, `tcp_read_timeout_seconds`, `tcp_write_timeout_seconds`                                              | 10           | Yes            |
| 11.06          | `tcp_backlog`, `udp_receive_buffer_kib`, `udp_send_buffer_kib`                                                                   | 12           | Yes            |
| 11.06          | A device in an entry of the six listen lists, `address@device`                                                                   | 13, 14       | Yes            |
| 11.06          | `rate_window_minutes`, `rate_prefix`                                                                                             | 15, 16       | Yes            |
| 11.06          | `rate_udp_queries_per_minute`                                                                                                    | 17           | No             |
| 11.07          | `http_help_page`                                                                                                                 | 4            | Yes            |
| 11.07          | `http_listen` and `acme_http_listen` share an address, new help                                                                  | 5            | Yes            |
| 11.07          | The three secret routes, and `tls_pkcs12_password`                                                                               | 7, 8         | Yes            |
| 11.07          | `tls_pkcs12_file`                                                                                                                | 15           | Yes            |
| 11.07          | A wider check of `tls_server_name`, new help                                                                                     | 17           | Yes            |
| 11.07          | `tls_self_signed`                                                                                                                | 18           | Yes            |
| 11.07          | `console_http3`                                                                                                                  | 20, 21       | Yes            |
| 11.08          | `outbound_proxy`, `outbound_proxy_for`, `outbound_proxy_bypass`, `outbound_proxy_user`, and the secret `outbound_proxy_password` | 13, 14, 15   | Yes            |
| 11.09          | `update_check`, `update_prereleases`                                                                                             | 7            | Yes            |

- The settings of 11.08 come with task 14, but the server refuses a proxy until task 15. So the
  fields of the proxy wait for task 15, and a field never offers a value that the server refuses
  on purpose.
- A device in a listen entry needs no new field. The entry is text, such as `192.168.1.2:53@eth0`.
  The rules of the six lists gain `x-restart`, which the form reads already. Only the help words
  change.

## Design

The form of `04-server/01-forms.md` draws every field. This feature adds entries to the table,
sections to the tabs, three kinds of field and one line. Every new field has the parts of a field
of today, in the columns of ADR-025 and ADR-067. These are its label with the button of its help,
its input, its short text, the line of its limits and its error. A `viewer` sees each value as
text.

### The place of each setting

A setting goes to the tab of its topic, in the file where the server puts it. `TABS` gets these new
sections, each in the order of the table:

| Page      | Tab               | New section, its id and its place                        |
| --------- | ----------------- | -------------------------------------------------------- |
| DNS       | Resolving         | "Message size over UDP" (`payload`), after Upstreams     |
| This node | Listening         | "Connections and buffers" (`sockets`), after Listeners   |
| This node | Listening         | "Outbound proxy" (`outboundProxy`), after Behind a proxy |
| This node | Logging and clock | "Log file" (`logFile`), after Logging and metrics        |
| This node | Disk and API      | "Query log store" (`store`), after Disk and API          |
| This node | Disk and API      | "Updates" (`updates`), after Query log store             |

The settings, in the order of the page:

| Page      | Section                 | New settings, after the settings of today where the place is a section that exists                                                                                        |
| --------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DNS       | Resolution              | `forwarder_timeout_ms` (milliseconds), `forwarder_retries`, `forwarder_concurrency`, after `forwarders`                                                                   |
| DNS       | Upstreams               | `recursion_parallel`, after `hedge`                                                                                                                                       |
| DNS       | Message size over UDP   | `edns_answer_payload` (bytes), `edns_upstream_payload` (bytes)                                                                                                            |
| DNS       | Cache                   | `denial_without_soa_ttl` (seconds), after `failure_ttl`                                                                                                                   |
| DNS       | Client subnet           | `ecs_network` (a list), after `ecs_send`                                                                                                                                  |
| DNS       | Rate limits             | `rate_udp_queries_per_minute`, after `rate_queries_per_minute`. Then `rate_window_minutes` (minutes) and `rate_prefix` (text)                                             |
| This node | Who can ask             | `allow_recursion` and `encrypted_allow_recursion` become access lists                                                                                                     |
| This node | Connections and buffers | `tcp_idle_timeout_seconds`, `tcp_read_timeout_seconds`, `tcp_write_timeout_seconds` (seconds), `tcp_backlog`, `udp_receive_buffer_kib`, `udp_send_buffer_kib` (KiB)       |
| This node | Behind a proxy          | `http_trust` becomes an access list                                                                                                                                       |
| This node | Outbound proxy          | `outbound_proxy` (text), `outbound_proxy_for` (a set), `outbound_proxy_bypass` (a list), `outbound_proxy_user` (text), the secret `outbound_proxy_password`               |
| This node | Encrypted DNS           | `tls_pkcs12_file` (text) and the secret `tls_pkcs12_password`, after `tls_private_key_file`. `tls_self_signed`, after them. `http_help_page`, after `advertise_encrypted` |
| This node | Logging and metrics     | `log_resolution_errors`, `log_local_time`, after `log_format`                                                                                                             |
| This node | Log file                | `log_file_days` (days), `log_file_mib` (MiB)                                                                                                                              |
| This node | Disk and API            | `console_http3`, after `console_listen`. `api_trust` becomes an access list                                                                                               |
| This node | Query log store         | `telemetry_storage` (a choice), `telemetry_memory_mib` (MiB)                                                                                                              |
| This node | Updates                 | `update_check`, `update_prereleases`                                                                                                                                      |

- The three settings of the forwarders sit beside the field `forwarders`, which stays one list.
  `02-forwarders.md` owns that field, its picker and its help.
- `telemetry_storage` and `telemetry_memory_mib` go to Disk and API, in the section "Query log
  store" (decision 361). The server file names the Logging and clock tab, but the query log is not
  the log of the server. The tab holds the other setting about the disk, the cache save interval.
- `forwarder_concurrency` is a whole number, from 1 to 2, as its schema says (decision 363). So the
  form needs no new rule, and a later server can allow 3.
- `telemetry_storage` and `telemetry_memory_mib` both have `x-restart` (decision 785). The check
  names `telemetry_storage` in `waits_for_restart` where the place differs from the place of the
  start, and `telemetry_memory_mib` only where the start and the revision both ask for memory. The
  form marks a change of a setting with `x-restart` already.
- `FieldUnit` gains `KiB`, with `settings.unit.KiB` "KiB".
- A setting that the server marks for a restart only sometimes, such as `listen` after 11.06 task
  14, has `x-restart`. The check in the review then names it in `waits_for_restart` only where it
  waits (ADR-036).

### The access list

`allow_recursion`, `encrypted_allow_recursion`, `http_trust` and `api_trust` take deny entries
after 11.06. A deny entry takes an address or a subnet away from the list. Server feature 11.06
names three lists in its item, and adds `encrypted_allow_recursion`, because it is the same type as
`allow_recursion`. The kind is `access`, and the schema test holds it to an array of strings.

```
+----------------------------------------------------------------------------+
| Who can use the resolver (i)                                               |
| The clients that the server resolves names for, as rows of allow and deny. |
| Up to 64 entries.                                                          |
|   [Allow v] [10.0.0.0/8                         ]  [Remove]                |
|   [Deny  v] [10.1.0.0/16                        ]  [Remove]                |
|   [Allow v] [10.1.2.0/24                        ]  [Remove]                |
|   [Add an entry]                                                           |
|   Use the default                                                          |
+----------------------------------------------------------------------------+
```

- Each entry is a row: a native select with "Allow" and "Deny", a text input in the mono face, and
  the button "Remove". The select names its row: "Entry 2, allow or deny". The input names it too:
  "Entry 2, address or subnet". The button says "Remove", and its name for a screen reader is
  "Remove entry 2".
- "Add an entry" adds an empty "Allow" row at the end and moves the focus to its input. "Remove"
  moves the focus to the input of the next row, or to "Add an entry" after the last one.
- The order of the rows is the order of the file. The longest prefix decides, so the order has no
  meaning, and the help says so. The rows have no control to move them.
- With no row, the field says "No entries." above "Add an entry".
- The input of the draft is the JSON text of the rows, `[{ "deny": false, "entry": "10.0.0.0/8" }]`,
  as for a table (`02-dns.md`, "Lists of tables"). So a row with no address and a typed text stay
  as the user left them. The draft, the merge and the review treat the list as one value.
- `lib/drafts/access.ts` holds the rules:
  - `accessRows(value)` gives the rows of a value of the server: an entry that starts with `!` is a
    deny row with the rest of the entry.
  - `accessValue(input)` gives the list of the `PATCH`. A deny row writes `!` before its entry. A
    row with no address goes out. An entry is trimmed.
  - An entry that starts with `!` after the trim gives the error "Pick Deny in place of a ! before
    the address." under the field, and no value. So a row never changes its kind by itself.
  - `accessLine(entry)` gives the phrase of one entry for the review list, a field in conflict and
    a viewer: "Allow 10.0.0.0/8" or "Deny 10.1.0.0/16", with the address in the mono face.
- `inputOf`, `valueOf`, `valueShape` and `sameValue` of `lib/drafts/values.ts` call these rules for
  the kind `access`. Two lists with the same entries in another order are two values, as for a
  list today.
- The console checks the shape alone. The server refuses a deny that does not change the allowed
  set, an allow and a deny of one range, and a list of deny entries alone. Its words show under
  the field. A refusal can name an entry by an index, such as `allow_recursion[1]` in `setting`.
  That index counts the entries of the sent list, and `accessValue` drops a row with no address.
  So `rowOfProblem(input, index)` maps the index of the sent list to its row, and skips each
  dropped row. That row then also gets `aria-invalid` and the border of an error. The server of
  today names the list alone, such as `allow_recursion`, so its refusal marks every row
  (`invalidRows`). The index is a request of `server-requests.md` (decision 393).
- `http_trust`, `api_trust` and `proxy_protocol_from` refuse a list whose allow entries together
  hold every public IPv4 address or every public IPv6 address, all of `2000::/4`, with no deny
  entry applied (11.06 task 5b). The public IPv4 addresses are all of `0.0.0.0/0` but
  `224.0.0.0/3` and the private and special ranges. So `0.0.0.0/0`, `::/0`, `2000::/4` and
  `2000::/3` are refused. The address of a proxy loads. A wider list that does not hold every
  public address loads too, such as `10.0.0.0/8`, `0.0.0.0/1`, `3000::/4`, or the NAT64 prefix
  `64:ff9b::/96`, which stands for every IPv4 address. Each such row trusts every machine in it.
  The help of all three says what is refused. The help of `http_trust` and `api_trust` also says
  that a narrower list loads and trusts every machine in it, and asks for the proxies alone. The
  words of the server show under the field, as for any refusal.
- A `viewer` sees one line for each entry, with the word "Allow" or "Deny" before it. An empty
  list shows the words of `settings.access.nobody.<key>`, and not "Not set", in the view of a
  viewer, the review list and a field in conflict. `allow_recursion` says "Nobody can use the
  resolver.", because it lets nobody resolve. `encrypted_allow_recursion` says "Nobody can use the
  encrypted resolver.". `api_trust` says "The console and the API trust no proxy.". `http_trust`
  says "No proxy at an address names a client in a header.", because a proxy on `doh.sock` is
  trusted all the same while `http_socket` is on, and a sender in `proxy_protocol_from` names a
  client in a PROXY header. "Use the default" works as it does for a list.
- At 360 px, a row keeps its three parts on one line. The select takes its own width, the input
  takes the rest, and "Remove" becomes an icon button with the same name.
- The other lists of client addresses keep the kind `list`. They are `rate_bypass`,
  `proxy_protocol_from`, `ecs_trust` and each list of a zone.

### The set

`outbound_proxy_for` is a list of closed words: `blocklists`, `acme`, `updates` and `forwarders`.
The kind is `set`, and the schema test holds it to an array of strings with `items.enum`.

- The field is a group of check boxes, one for each word of the schema, in the order of the
  schema. The group has the label of the field as its legend. Each check box has the words of
  `settingsFields.node.outbound_proxy_for.choices.<word>`. A word with no key shows as it is, in
  the mono face, as `other` asks (`06-typescript-style.md`).
- A word of the value that the schema does not list keeps its check box, as a choice of today does.
- `rulesOf` of `lib/drafts/rules.ts` reads `items.enum` of an array into `choices`.
- With no closed words, the set becomes a field of the kind `list`, one word on each line. That is
  an older server, or an OpenAPI document that did not load. `withRules` does it, as it makes a
  choice with no closed words a text field. So the user can still add a word.
- The input of the draft is the picked words joined with a line break, in the order of the schema.
  The value is that list, and two sets with the same words are one value.
- The review list shows the words of each pick, one on each line. A `viewer` sees the same.
- An empty set with a proxy is refused by the server, and its words show under the field.

### The secret

A secret is a password that lives in a file of the node under `secrets/node/`, not in
`node.toml`. No generation holds it, and no route returns it (server ADR-012, ADR-343). So it is
not a field of the draft.

- `SECRETS` of `lib/drafts/fields.ts` holds each secret: its `name`, its `section` and the field
  that it follows, `after`. `tls_pkcs12_password` follows `tls_pkcs12_file`, and
  `outbound_proxy_password` follows `outbound_proxy_user`. The words are
  `settingsFields.node.<name>.label`, `.short` and `.help`, as for a field, so the words test holds
  them too.
- The draft, the review list, the save bar, the merge and the leave guard never see a secret. The
  test of the schema holds each name of `SECRETS` to the closed set of the secret routes, not to
  `NodePatch`.
- The search box finds each secret, as it finds each field. `lib/places/table.ts` adds the entries
  of `SECRETS`.

```
+----------------------------------------------------------------------------+
| Password of the PKCS #12 file (i)    Set  Changed 2026-11-07 14:02         |
| The password that opens the file.    [Change password] [Clear password]    |
+----------------------------------------------------------------------------+
```

The layout of the row:

- The row is no `Field` of the draft, but it takes the columns of a field. From 56rem, it has the
  two columns of ADR-025 and ADR-067: the label with the button of its help and the short text on
  the left, and the state and the buttons on the right. Under 56rem, it is one column.
- At 360 px, the state line and the buttons come under the label, and the short text comes under
  them. The buttons wrap where the line is too short.
- The buttons are keyed by their place, so the focus stays on the first button of the row after a
  set and after a clear, when "Set password" becomes "Change password" or back.

The row, by role:

- An `admin` sees the state, "Change password" and, where it is set, "Clear password". Where it is
  not set, the button says "Set password".
- An `operator` sees the state, and the line "An admin can change this password.". The route of
  the write takes an `admin` alone, so no button shows (ADR-007).
- A `viewer` gets no read, because the route refuses the role. The row shows its label, its short
  text and the line "An operator or an admin can see whether this password is set.".

The state:

- `set` and `readable`: "Set", and "Changed 2026-11-07 14:02" from `changed_at`, in the time of
  the browser, in the form of the other times of the console (`formatHourOfDate`).
- Not `set`: "Not set".
- `set` and not `readable`: a warning icon in `crimson`, and words by `reason`. `unsettled`: "The
  last change did not end in a known state. Save the password again.". A reason that starts with
  `directory_`: "Set, but the server cannot read the folder of the secrets. Make sure that
  secrets/ and secrets/node/ of the state root belong to the server account with mode 0700.".
  Every other reason: "Set, but the server cannot read it. Write it again, or make sure that its
  file belongs to the server account with mode 0600.".
- Loading: one gray row (`Loading`). A failed read: "The state of the password did not load.",
  with the words of the server and "Try again".
- A 404 of `GET /api/node/secrets` means a server without the routes, and the secret rows do not
  show.
- The read is `nodeSecretsQuery()` of `features/settings/reads.ts`, under the key
  `["secrets", "node"]` (`keys.nodeSecrets`). It reads with the form, and after each write or clear.

"Set password" and "Change password" open a form in the form drawer (ADR-049):

```
+--------------------------------------------+
| Change the password                        |
| Password of the PKCS #12 file              |
|                                            |
| New password                               |
| [••••••••••••                         ]    |
| The server opens the file with it first.   |
| A wrong password changes nothing.          |
|                                            |
|            [Cancel]  [Save password]       |
+--------------------------------------------+
```

- One input of the type `password`, with `autocomplete="new-password"`. Its value lives in the
  state of the form alone. When the drawer closes, the value goes. It never goes to `localStorage`,
  `sessionStorage`, the address or the cache of a query (ADR-003).
- The write is `secretWriteChange` of `features/settings/reads.ts`, which wraps its options in
  `secretChange` of `lib/api/secret-change.ts`, run through `runSecret`. So no
  observer and no cache of a change keeps the value after the answer.
- An empty input gives "Type a password." and sends nothing. The server checks the rest: the
  length, a NUL and a line break.
- The help of the form differs by secret. For `tls_pkcs12_password`: "The server opens the file
  with it first. A wrong password changes nothing.". For `outbound_proxy_password`: "The server does
  not test the password with the proxy. Where "Proxy user" is set, the next request through the
  proxy uses it.".
- A typed password arms the close as any form with changes does: the first Cancel becomes
  "Discard changes".
- While it runs, the button says "Saving" and the drawer does not close (`reviewFooter`).
- "Clear password" asks first with `Ask`: "Clear the password of the PKCS #12 file?", or "Clear the
  password of the proxy?". Each secret has its own key, so the label is never set in the middle of
  a sentence. The
  description of `tls_pkcs12_password` says "The server first opens the file with no password. If
  the file needs one, the server keeps this password.". The description of
  `outbound_proxy_password` says "With a SOCKS5 proxy and a user, every request through the proxy
  then fails. With an HTTP proxy, requests send an empty password.". SOCKS5 has no empty password,
  so the server itself fails such a request (11.08). The button says "Clear password", in the destructive style.

The answers, from `secretOutcome(change, result)` of `features/settings/secret-outcome.ts`, where
`change` is `write` or `clear`:

| Answer                                                          | What the page does                                                                                                                                       |
| --------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 200 `served`                                                    | The drawer closes. Toast: "Password saved. The certificate of the file serves now."                                                                      |
| 200 `failed`                                                    | The drawer closes. A warning toast: "Password saved, but the certificate did not reload.", with `reason`                                                 |
| 200 `next_request`                                              | The drawer closes. Toast: "Password saved. The next request through the proxy uses it."                                                                  |
| 200 `none`                                                      | The drawer closes. Toast: "Password saved. No setting of this node uses it now."                                                                         |
| 200 with another `reload`                                       | The drawer closes. Toast: "Password saved."                                                                                                              |
| 422 `secret-refused`                                            | The drawer stays, and the input keeps its value. The words of the server show under the input                                                            |
| 413, or 422 of another type                                     | The drawer stays. The words of the server show under the input                                                                                           |
| 503 `secret-unwritten`                                          | The drawer stays. "The server did not write the password. The old password stays." and "Try again"                                                       |
| 503 `secret-uncertain`                                          | The drawer stays, and the input keeps its value. "The server could not confirm the password. Look at its state, and save it again if it did not change." |
| A network problem, a timeout, or a 200 whose body does not read | The drawer stays. "The server did not say whether it saved the password. Save it again to ask."                                                          |
| Any other problem                                               | The drawer stays, with `Failure`, the words of the server and "Try again"                                                                                |

- A clear gives the same toasts with "Password cleared." in place of "Password saved.". A clear
  closes no drawer, and its refusal shows as an error toast with the words of the server. A 503
  `secret-unwritten`, a 503 `secret-uncertain` and a network problem of a clear have their own
  words. The first and the last are error toasts, and the second is a warning toast that does not
  claim the clear.
- The second line of the warning of a 200 `failed` gives its `reason`: `does_not_open`, `refused`
  or `moved`. A reason that this console does not know shows as it is.
- After a 503 `secret-uncertain`, a network problem or a bad body, the drawer shows "The state of
  the password on the server:" and the state line of the read again under its words, so the admin
  can look at the state and the time of "Changed" without a close.
- A write of the same value again ends in the same state (server 11.07). So "Save it again" after
  a network problem is safe, as the help of the line says.
- Each answer that can change the state reads `GET /api/node/secrets` again, and marks the health
  stale, which names a secret that does not read and the state of the certificate. These are every
  200, a 503 `secret-uncertain`, and a network problem, a timeout or a 200 whose body does not read,
  of a `PUT` or a `DELETE`. After those, the server can have written or cleared the value. The table "Changes" of
  `07-server-state.md` gets that row.

The order of a PKCS #12 file (decision 368):

- The server tries a new password on the file of the running revision alone. A revision whose
  file does not open with the stored password is refused by the check. The words of the server
  then show under `tls_pkcs12_file` in the review, as for any refusal (ADR-036).
- So a password and its file cannot change in one step. Take a node that serves file A with
  password A. A password B first is tried on file A, and gets 422 `secret-refused`. A file B first
  is opened with password A, and the check refuses it.
- Two ways work, and the help of `tls_pkcs12_file` and of `tls_pkcs12_password` gives both:
  1. Put the new file at the same path, then set its password. The try opens the new file at that
     path.
  2. Use two revisions. First save another source, such as "Make a certificate", or no PKCS #12
     source. Then set the new password. Then save the new file in `tls_pkcs12_file`.
- A node with no PKCS #12 source yet starts the second way at its second step: set the password,
  then save the file.
- One write that takes the file and its password together is a server request (decision 368).

### The value that another setting gives

Five settings take the value of another setting, or of the kernel, while the file leaves them out:

| Setting                       | While the file leaves it out             |
| ----------------------------- | ---------------------------------------- |
| `forwarder_timeout_ms`        | The value of `upstream_timeout_ms`       |
| `forwarder_retries`           | The value of `max_retries`               |
| `rate_udp_queries_per_minute` | The value of `rate_queries_per_minute`   |
| `udp_receive_buffer_kib`      | The receive buffer that the kernel gives |
| `udp_send_buffer_kib`         | The send buffer that the kernel gives    |

- As for `zones.ns_ttl`, the read gives `null` while the file leaves such a setting out, and the
  input says "Not set". "Use the default" takes the key out (`01-forms.md`, "Use the default").
- An entry can name `inherits`, the key of the field whose value it takes. A field with
  `inherits` that says "Not set" and shows a blank input has one more line under its limits: "Not
  set, so it takes the value of "Wait for one upstream": 800 milliseconds.". The label is in
  quotes, as the help words quote a label.
- "Not set" is `showsNotSet` of `lib/drafts/values.ts`: "Use the default" on the field, or a read
  value of `null`. A read value that the user empties is an error, not "Not set", so it has no line.
- The value is the shown input of that field, so the line follows an edit of the draft.
  `inheritedPhrase(field, draft, fields)` of `lib/drafts/values.ts` gives the phrase, with the key
  of the label, the number and the id of the unit of that field. `fields` are the fields of the
  form with their rules, so "Use the default" on the field that it inherits shows that default.
  The component puts the words of the label and of `settings.unit.<unit>` in. A field with no unit
  gives the key `settings.inheritsBare`.
- While the input of that field is empty or does not parse, the line does not show.
- The two buffers have no `inherits`. Their help says that the kernel gives the size, and the
  server writes a warning where the kernel gives less than the setting.

### Help words of settings that exist

The server changes what some settings do. Their `help`, and their `short` where it states the old
rule, change in the task of that server change:

- `upstream_timeout_ms`: it holds for the walk of the recurse mode, and for forwarders while "Wait
  for one forwarder" is not set. `max_retries`: it acts on forwarders alone, while "Retries of a
  forwarder" is not set, and in the recurse mode it does nothing (11.05 task 3).
- `hedge`: it acts only while "Parallel queries to a zone" is 1 (11.05 task 10).
- `allow_recursion`, `encrypted_allow_recursion`, `http_trust` and `api_trust`: allow and deny
  rows, and the longest prefix decides (11.06 tasks 4 to 6). `http_trust` refuses a list that
  trusts a whole family (11.06 task 7). `http_trust`, `api_trust` and `proxy_protocol_from` refuse
  a list of every public IPv4 address or every public IPv6 address, all of `2000::/4` (11.06
  task 5b).
- `listen`, `tls_listen`, `https_listen`, `http_listen`, `quic_listen` and `http3_listen`: an entry
  can end with `@` and a device, such as `192.168.1.2:53@eth0`, on Linux 5.7 or later. A change of
  the device of an address that serves waits for a restart (11.06 task 14).
- `http_listen` and `acme_http_listen`: one address can be in both, and it then serves plain DoH
  and the http-01 check (11.07 task 5). `http_path`: it cannot be under
  `/.well-known/acme-challenge/`, the path of that check (11.07 task 5).
- `tls_server_name`: it names the certificate that the server makes and the help page of DoH, and
  an address of the console counts as a listener for its check (11.07 tasks 4, 17 and 18).
- `rate_queries_per_minute` and `rate_resolutions_per_minute`: each stays an average for one
  minute, and the count runs over "Minutes in one count" (11.06 task 15). The help of
  `rate_queries_per_minute` says today "The server drops the rest until the minute ends", which
  becomes false. With "UDP queries per minute" set, `rate_queries_per_minute` is the bar of the
  other transports alone, DoQ and DoH on HTTP/3 among them (11.06 task 17). Its short becomes
  "How many queries one client address can send in a minute, over UDP too by default.", because
  the old one is false for UDP while "UDP queries per minute" is set.
- `stats_retention_days`: a node that keeps the query log in memory fits fewer days. On such a
  node, more days can turn the query log and the statistics off, and the DNS page refuses nothing
  (11.04 task 19). The help of today says "or the server refuses the change", which goes.

### The states of the form

The new fields add no state to the form. These states stay as `01-forms.md` gives them: the
loading rows, the failed read, the refusal under a field, the check in the review and the merge
after a conflict. A
secret has its own states, above. A setting whose console task has not landed is absent from the
table, so its setting shows on "Other settings", read-only.

### Words on the screen

The words of the frame:

| Key                                                        | Text                                                                                                                                                                |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `settings.unit.KiB`                                        | KiB                                                                                                                                                                 |
| `settings.inherits`                                        | Not set, so it takes the value of "{{label}}": {{value}} {{unit}}.                                                                                                  |
| `settings.inheritsBare`                                    | Not set, so it takes the value of "{{label}}": {{value}}.                                                                                                           |
| `settings.access.allow`                                    | Allow                                                                                                                                                               |
| `settings.access.deny`                                     | Deny                                                                                                                                                                |
| `settings.access.action`                                   | Entry {{number}}, allow or deny                                                                                                                                     |
| `settings.access.entry`                                    | Entry {{number}}, address or subnet                                                                                                                                 |
| `settings.access.placeholder`                              | 192.168.1.0/24                                                                                                                                                      |
| `settings.access.add`                                      | Add an entry                                                                                                                                                        |
| `settings.access.remove`                                   | Remove                                                                                                                                                              |
| `settings.access.removeEntry`                              | Remove entry {{number}}                                                                                                                                             |
| `settings.access.empty`                                    | No entries.                                                                                                                                                         |
| `settings.access.nobody.allow_recursion`                   | Nobody can use the resolver.                                                                                                                                        |
| `settings.access.nobody.encrypted_allow_recursion`         | Nobody can use the encrypted resolver.                                                                                                                              |
| `settings.access.nobody.api_trust`                         | The console and the API trust no proxy.                                                                                                                             |
| `settings.access.nobody.http_trust`                        | No proxy at an address names a client in a header.                                                                                                                  |
| `settings.access.bang`                                     | Pick Deny in place of a ! before the address.                                                                                                                       |
| `settings.access.line.allow`                               | Allow <entry>{{entry}}</entry>                                                                                                                                      |
| `settings.access.line.deny`                                | Deny <entry>{{entry}}</entry>                                                                                                                                       |
| `settings.set.none`                                        | None picked.                                                                                                                                                        |
| `settings.limits.bytes.range`                              | From {{least, number}} to {{most, number}} bytes.                                                                                                                   |
| `settings.limits.bytes.least_one`                          | At least {{count, number}} byte.                                                                                                                                    |
| `settings.limits.bytes.least`                              | At least {{count, number}} bytes.                                                                                                                                   |
| `settings.limits.bytes.most_one`                           | Up to {{count, number}} byte.                                                                                                                                       |
| `settings.limits.bytes.most`                               | Up to {{count, number}} bytes.                                                                                                                                      |
| `settings.secret.set`                                      | Set                                                                                                                                                                 |
| `settings.secret.notSet`                                   | Not set                                                                                                                                                             |
| `settings.secret.changedAt`                                | Changed {{time}}                                                                                                                                                    |
| `settings.secret.unreadable`                               | Set, but the server cannot read it. Write it again, or make sure that its file belongs to the server account with mode 0600.                                        |
| `settings.secret.unreadableDirectory`                      | Set, but the server cannot read the folder of the secrets. Make sure that secrets/ and secrets/node/ of the state root belong to the server account with mode 0700. |
| `settings.secret.unreadableUnsettled`                      | The last change did not end in a known state. Save the password again.                                                                                              |
| `settings.secret.stateNow`                                 | The state of the password on the server:                                                                                                                            |
| `settings.secret.adminOnly`                                | An admin can change this password.                                                                                                                                  |
| `settings.secret.viewer`                                   | An operator or an admin can see whether this password is set.                                                                                                       |
| `settings.secret.unread`                                   | The state of the password did not load.                                                                                                                             |
| `settings.secret.setButton`                                | Set password                                                                                                                                                        |
| `settings.secret.change`                                   | Change password                                                                                                                                                     |
| `settings.secret.clear`                                    | Clear password                                                                                                                                                      |
| `settings.secret.formTitle`                                | Change the password                                                                                                                                                 |
| `settings.secret.formTitleNew`                             | Set the password                                                                                                                                                    |
| `settings.secret.newPassword`                              | New password                                                                                                                                                        |
| `settings.secret.missing`                                  | Type a password.                                                                                                                                                    |
| `settings.secret.save`                                     | Save password                                                                                                                                                       |
| `settings.secret.clearAsk.tls_pkcs12_password`             | Clear the password of the PKCS #12 file?                                                                                                                            |
| `settings.secret.clearAsk.outbound_proxy_password`         | Clear the password of the proxy?                                                                                                                                    |
| `settings.secret.clearDescription.tls_pkcs12_password`     | The server first opens the file with no password. If the file needs one, the server keeps this password.                                                            |
| `settings.secret.clearDescription.outbound_proxy_password` | With a SOCKS5 proxy and a user, every request through the proxy then fails. With an HTTP proxy, requests send an empty password.                                    |
| `settings.secret.formHelp.tls_pkcs12_password`             | The server opens the file with it first. A wrong password changes nothing.                                                                                          |
| `settings.secret.formHelp.outbound_proxy_password`         | The server does not test the password with the proxy. Where "Proxy user" is set, the next request through the proxy uses it.                                        |
| `settings.secret.saved.served`                             | Password saved. The certificate of the file serves now.                                                                                                             |
| `settings.secret.saved.failed`                             | Password saved, but the certificate did not reload.                                                                                                                 |
| `settings.secret.saved.nextRequest`                        | Password saved. The next request through the proxy uses it.                                                                                                         |
| `settings.secret.saved.none`                               | Password saved. No setting of this node uses it now.                                                                                                                |
| `settings.secret.saved.other`                              | Password saved.                                                                                                                                                     |
| `settings.secret.cleared.served`                           | Password cleared. The certificate of the file serves now.                                                                                                           |
| `settings.secret.cleared.failed`                           | Password cleared, but the certificate did not reload.                                                                                                               |
| `settings.secret.cleared.nextRequest`                      | Password cleared. Requests through an HTTP proxy send an empty password, and through a SOCKS5 proxy with a user they fail.                                          |
| `settings.secret.cleared.none`                             | Password cleared. No setting of this node used it.                                                                                                                  |
| `settings.secret.cleared.other`                            | Password cleared.                                                                                                                                                   |
| `settings.secret.unwritten`                                | The server did not write the password. The old password stays.                                                                                                      |
| `settings.secret.uncertain`                                | The server could not confirm the password. Look at its state, and save it again if it did not change.                                                               |
| `settings.secret.unknown`                                  | The server did not say whether it saved the password. Save it again to ask.                                                                                         |
| `settings.secret.unwrittenClear`                           | The server did not clear the password. The old password stays.                                                                                                      |
| `settings.secret.uncertainClear`                           | The server could not confirm the clear. Look at the state of the password, and clear it again if it did not change.                                                 |
| `settings.secret.unknownClear`                             | The server did not say whether it cleared the password. Clear it again to ask.                                                                                      |
| `settings.secret.reason.does_not_open`                     | The PKCS #12 file does not open.                                                                                                                                    |
| `settings.secret.reason.refused`                           | The certificate of the file cannot serve. The health of the server says why.                                                                                        |
| `settings.secret.reason.moved`                             | The settings changed while the server reloaded. The next reload takes the password.                                                                                 |
| `settings.secret.reason.other`                             | The server gave the reason {{reason}}.                                                                                                                              |

The words of the new sections:

| Key                                   | Text                    |
| ------------------------------------- | ----------------------- |
| `settingsSections.server.payload`     | Message size over UDP   |
| `settingsSections.node.sockets`       | Connections and buffers |
| `settingsSections.node.outboundProxy` | Outbound proxy          |
| `settingsSections.node.logFile`       | Log file                |
| `settingsSections.node.store`         | Query log store         |
| `settingsSections.node.updates`       | Updates                 |

The label and the short text of each new field and secret. Each is `settingsFields.<file>.<key>`
with `.label` and `.short`. The short text is one sentence of at most 16 words (decision 318).

| Key                                  | Label                          | Short text                                                                     |
| ------------------------------------ | ------------------------------ | ------------------------------------------------------------------------------ |
| `server.forwarder_timeout_ms`        | Wait for one forwarder         | How long the server waits for one forwarder before it tries the next.          |
| `server.forwarder_retries`           | Retries of a forwarder         | How many more times the server asks the forwarders after the first failure.    |
| `server.forwarder_concurrency`       | Forwarders asked at once       | How many forwarders the server asks at the same time for one question.         |
| `server.recursion_parallel`          | Parallel queries to a zone     | How many servers of a zone the walk asks at once on its first query.           |
| `server.edns_answer_payload`         | Largest answer over UDP        | The largest answer that the server sends to a client over UDP.                 |
| `server.edns_upstream_payload`       | Largest upstream answer        | The largest answer over UDP that the server asks upstream servers for.         |
| `server.denial_without_soa_ttl`      | Time to remember a bare denial | How long the cache keeps a denial that comes with no SOA record.               |
| `server.ecs_network`                 | Fixed client network           | The network that the walk sends as the client subnet, one for each family.     |
| `server.rate_udp_queries_per_minute` | UDP queries per minute         | How many queries over plain UDP one client address can send in a minute.       |
| `server.rate_window_minutes`         | Minutes in one count           | How many minutes one count of the rate limits runs over.                       |
| `server.rate_prefix`                 | Network of a client            | The prefix lengths that group the addresses of clients for the limits.         |
| `node.tcp_idle_timeout_seconds`      | TCP idle time                  | How long a plain TCP connection can wait for its next query.                   |
| `node.tcp_read_timeout_seconds`      | TCP read time                  | How long the rest of a query can take once its length arrived.                 |
| `node.tcp_write_timeout_seconds`     | TCP write time                 | How long one answer can take to reach the client over TCP.                     |
| `node.tcp_backlog`                   | TCP backlog                    | How many new connections can wait for the server on each TCP listener.         |
| `node.udp_receive_buffer_kib`        | UDP receive buffer             | The receive buffer of each UDP socket of a DNS listener.                       |
| `node.udp_send_buffer_kib`           | UDP send buffer                | The send buffer of each UDP socket of a DNS listener.                          |
| `node.outbound_proxy`                | Proxy address                  | The HTTP or SOCKS5 proxy that the server sends its own requests through.       |
| `node.outbound_proxy_for`            | Requests through the proxy     | Which requests of the server go through the proxy.                             |
| `node.outbound_proxy_bypass`         | Hosts that go direct           | Host names, addresses and subnets that the server reaches without the proxy.   |
| `node.outbound_proxy_user`           | Proxy user                     | The user name that the server gives the proxy, where the proxy asks for one.   |
| `node.outbound_proxy_password`       | Proxy password                 | The password of the proxy user, which the console never shows.                 |
| `node.tls_pkcs12_file`               | PKCS #12 file                  | The full path of a PKCS #12 file with the certificate chain and its key.       |
| `node.tls_pkcs12_password`           | Password of the PKCS #12 file  | The password that opens the PKCS #12 file, which the console never shows.      |
| `node.tls_self_signed`               | Make a certificate             | The server makes its own certificate, which browsers and devices do not trust. |
| `node.http_help_page`                | DoH help page                  | A browser that opens the DoH address gets a page that says what it is.         |
| `node.log_resolution_errors`         | Log failed answers             | The server writes a line for an answer that fails, such as a long alias chain. |
| `node.log_local_time`                | Local time in the log          | Write the time of each line in the time zone of this machine.                  |
| `node.log_file_days`                 | Days of log files              | How many days of log files to keep, where 0 writes no file.                    |
| `node.log_file_mib`                  | Room for log files             | The most room that all the log files take together.                            |
| `node.console_http3`                 | Console over HTTP/3            | The console addresses also answer HTTP/3 on their UDP ports.                   |
| `node.telemetry_storage`             | Where the query log lives      | On the disk of the state root, or in memory that a reboot empties.             |
| `node.telemetry_memory_mib`          | Memory for the query log       | The room that the query log and the statistics can take in memory.             |
| `node.update_check`                  | Check for updates              | The server asks GitHub about once a day whether a newer release exists.        |
| `node.update_prereleases`            | Count pre-releases             | A pre-release also counts as a newer release.                                  |

The words of the set of `outbound_proxy_for`, each
`settingsFields.node.outbound_proxy_for.choices.<word>`:

| Word         | Text                        |
| ------------ | --------------------------- |
| `blocklists` | Downloads of blocklists     |
| `acme`       | Certificate requests (ACME) |
| `updates`    | The update check            |
| `forwarders` | Forwarders                  |

Each help follows decisions 241 and 242: it says what the setting does in plain words, defines each
term at its first use, and ends with an example where that helps. An example names a feature of a
device or an app, never another DNS server. The task of each field writes its help from the row of
the setting in `tadoru/manual/configuration.md`. Each help holds at least these facts:

- `forwarder_timeout_ms`, `forwarder_retries`: the setting they replace for forwarders while
  they are not set, and that the walk keeps its own. The wait must stay under the time of a whole
  answer.
- `forwarder_concurrency`: with 2, a question goes to two forwarders, and the first answer that
  passes DNSSEC and rebinding protection wins. It doubles the queries upstream.
- `recursion_parallel`: it counts the first query to each zone, up to 3, and it adds queries to name
  servers. With 2 or 3, "Ask a second server when slow" does nothing.
  A query that carries a client subnet goes alone.
- `edns_answer_payload`, `edns_upstream_payload`: EDNS is the extension of DNS for answers over 512
  bytes. A value above 1232 can lose an answer that the network cuts into fragments, or let a
  fragment attack forge one. `edns_upstream_payload` also acts on the check of a DNS-01 challenge
  of ACME. Since server 11.06 tasks 9b, 9c and 9d, a query over UDP above 1232 that gets no answer
  makes the later queries over UDP of the question offer 1232, and the check of its DNSSEC
  signatures too. The server does not try 512. Since tasks 9e, 9f and 9g, where the deadline does
  not cut the wait of that query short, the server remembers the upstream server for one minute,
  and each question in that minute offers it 1232 from its first query.
- `denial_without_soa_ttl`: a denial with no SOA record says nothing about how long it holds. 0
  keeps none. Two resolvers that forward to each other can pass one denial back and forth, so such
  a pair keeps 0. The cache never serves it stale.
- `ecs_network`: for a server whose walk leaves through a tunnel or another network. One public
  prefix for each family, no longer than "Send client subnet". It needs "Send client subnet" on. Each authoritative server outside "Zones without client subnet"
  learns the declared network.
- `rate_udp_queries_per_minute`: one count for all transports, and a lower bar for UDP, because a
  UDP source can be forged. A TCP query spends the same count. 0 takes the bar away for UDP.
- `rate_window_minutes`: each limit "per minute" stays an average. A client can spend its whole
  window at once, so a long window allows a long burst.
- `rate_prefix`: two lengths, IPv4 then IPv6, such as `24/56`. `32/128` counts each address alone.
  A change starts each count of a network again.
- The three TCP waits: plain TCP and DNS over TLS. The read wait closes a client that sends one
  byte a second. DNS over TLS keeps its own idle wait.
- `tcp_backlog`: it holds for every TCP listener of DNS. The kernel can cut it to
  `net.core.somaxconn`, and the server warns.
- The two UDP buffers: the kernel default holds while not set. The kernel can give less, up to
  `net.core.rmem_max` or `net.core.wmem_max`, and the server warns.
- `outbound_proxy`: `http://` or `socks5://`, an IP address and a port, with no name and no user.
  A request that the proxy cannot carry fails and never goes direct. The walk, NOTIFY, the probes
  of DNS-01 and the DNS client always go direct.
- `outbound_proxy_for`: an HTTP proxy often allows port 443 alone, so "Forwarders" can make every
  forwarded query fail. A forwarder on the LAN then goes through the proxy too.
- `outbound_proxy_bypass`: a host suffix such as `lan`, an address or a subnet. Up to 64 entries.
- `outbound_proxy_user`, `outbound_proxy_password`: the proxy gets both with no encryption. A SOCKS5
  proxy takes up to 255 bytes, and an HTTP proxy takes no colon in the user. The password is a
  secret of this node, and other nodes keep their own.
- `tls_pkcs12_file`, `tls_pkcs12_password`: one source of the certificate at a time. The file is
  owned by root or the server account, with no bit for other users and no group write bit. To
  change both, put the new file at the same path and then set its password. Or use two revisions:
  first another source, then the new password, then the new file (decision 368).
- `tls_self_signed`: one source at a time. Each client needs the certificate set by hand.
  `tadoru health` on the machine gives its fingerprint, for a compare with what the browser shows.
- `http_help_page`: it serves on the DoH addresses of `https_listen`, `http3_listen` and
  `http_listen`, and on the Unix socket of `http_socket`. It names DNS over TLS and DNS over QUIC
  only where `tls_server_name` is set. A DNS client never gets it.
- `log_resolution_errors`: `TADORU_LOG` wins where it is set.
- `log_local_time`: a machine with no time zone keeps UTC, and the server warns. A new zone of the
  machine shows after a restart.
- `log_file_days`, `log_file_mib`: 0 days writes no file. One file a day in `logs/` of the state root, readable by the
  server account alone. The journal or the container keeps the log where it is 0.
- `console_http3`: the API addresses keep HTTP/2. A browser behind a proxy gets no HTTP/3.
- `telemetry_storage`, `telemetry_memory_mib`: memory needs a `tmpfs` mount at the runtime root,
  with room. Where none is there, DNS runs and the query log is off. A reboot empties it. The
  kernel can still move its pages to a swap device. A change of the place waits for a restart.
- `update_check`, `update_prereleases`: off by default. The server never downloads or installs a
  release. A node that runs a pre-release counts pre-releases anyway.

The manual page `manual/settings.md` names each new control by these words, in the task of the
control.

### The code

- `lib/drafts/fields.ts`: the new entries, sections and units, `inherits`, the kinds `access` and
  `set`, and `SECRETS`.
- `lib/drafts/access.ts`: `accessRows`, `accessValue`, `accessLine` and `rowOfProblem`.
- `lib/drafts/values.ts` and `lib/drafts/rules.ts`: the two new kinds, `inheritedPhrase`, and
  `items.enum`.
- `lib/api/secrets.ts`: the three route functions. `lib/api/keys.ts`: `keys.nodeSecrets` and its
  change.
- `features/settings/access-field.tsx`, `set-field.tsx` and `secret.tsx`: the three components.
  `features/settings/secret-outcome.ts`: `secretOutcome`, and `secret-row.ts`: `secretRow`, both
  pure files. `field.tsx` calls the first two by kind, and exports the classes of its row, which
  `secret.tsx` takes. `form.tsx` puts each secret after its field, and `find.ts` finds a secret
  for the search box.
- `lib/places/table.ts`: the places of `SECRETS`.
- No feature imports another feature (ADR-048). Everything above is in the core or in
  `features/settings/`.

## Tasks

Each task waits for the server tasks that it names. The tasks land in the order of the server
tasks, one console task after another, as the server tasks land (decision 369). Each task
regenerates `lib/api/gen/` and `tests/fixtures/openapi.json` from the exact server commit of its
server task, not from a later server main. So the fixture holds the settings of that server task
and of the server tasks before it. Every console task before it has their entries. The test
"each property of the schema has an entry" then passes, and the task adds only its own entries.
Each task also adds its words to `i18n/locales/en/common.json` and updates `manual/settings.md`.

Server feature 11.01:

- [x] `zones.ns_ttl` on the Zones tab of the DNS page (decision 239). No other setting of
      `server.toml` or `node.toml` comes with 11.01.

Server feature 11.02:

- [x] 0. The entry of `enabled`, after 11.02 task 8, as "The setting Blocking and the top bar" of
      `03-blocklists.md` specifies it. It is `flag("enabled")` in a new first section `enabled` of
      the tab Answers of the Blocking page. The section name, the label and the help come from
      that table. The short text is one sentence (decision 318): "Off stops every rule for every
      device, and a restart keeps it off.". Task 9 of `03-blocklists.md` waits for this task.
      About 60 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the entry against `BlockingPatch`, first in its tab
  - `tests/features/settings/words.test.ts`: the words, and the short text as one sentence
  - As built: the fixture and `lib/api/gen/` come from server 22fc8f27. `enabled` is a bool in
    `GET` and `PATCH` (server decision 406), so the switch reads it as it reads every switch.
    The entry has `onIsDefault`, so the switch sends `false` for off and `null` for on, which
    takes the key out of the file (decision 410). `bodyOf` of `lib/drafts/draft.ts` makes the
    `null`, and the change keeps `true`, so the review says "On". The field has no "Use the
    default", because the switch does what it does.
    `words.test.ts` reads the words from the table of `03-blocklists.md`. Server 22fc8f27 sits on
    the server task of task 8, so its fixture also holds `edns_answer_payload`.
    `tests/lib/drafts/fields.test.ts` lists it in `WAITING` with task 8, which takes it out. Until
    then, the DNS page shows it read-only in "Other settings".

Server feature 11.04:

- [x] 1. The log settings, after 11.04 tasks 11, 12 and 13: `log_resolution_errors` and
      `log_local_time` in "Logging and metrics", and the section "Log file" with `log_file_days`
      and `log_file_mib`. About 120 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the sections and their keys
  - `tests/features/settings/words.test.ts`: the words
  - As built: the fixture and `lib/api/gen/` come from server 231b315d7, the commit of 11.04 task
    13, which adds only `log_resolution_errors` to the fixture of task 9. The two switches have no
    `onIsDefault`, as `http_help_page` has none: on is a value that the file can hold. No setting
    of the log has `x-restart`. `log_file_days` runs from 0 to 365 days with the default 0, and
    `log_file_mib` from 16 to 65536 MiB with the default 256, from the schema. `WAITING` of
    `tests/lib/drafts/fields.test.ts` is empty again, and `tests/lib/drafts/tabs.test.ts` holds the
    new section of the tab Logging and clock.
- [x] 2. The query log store, after 11.04 task 19: the section "Query log store" on Disk and API
      with `telemetry_storage` and `telemetry_memory_mib` (decision 361), and the new help of
      `stats_retention_days`. About 100 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - `tests/lib/drafts/rules.test.ts`: from the fixture, `telemetry_storage` and
    `telemetry_memory_mib` both have the restart mark (decision 785)
  - `tests/lib/drafts/store.test.ts`: the section on a node on the disk and on a node in memory,
    with the mark of each change before the check and after it
  - `tests/features/settings/words.test.ts`: the facts of each help
  - As built: the fixture and `lib/api/gen/` come from server c867f45e2, whose document also holds
    `outbound_proxy`, `outbound_proxy_for`, `outbound_proxy_bypass` and `outbound_proxy_user`.
    `WAITING` of `tests/lib/drafts/fields.test.ts` lists those four with task 14. The place is a
    choice of `disk` and `memory`, and the room runs from 16 to 4096 MiB with the default 64, from
    the schema. The help of the room and of `stats_retention_days` both say that 64 MiB holds 204
    days of counts and that the 1826 days by default need 571 MiB. The help of
    `stats_retention_days` keeps "or the server refuses the change" for "Room for the query log",
    because the server still refuses days that do not fit a quarter of it. It adds that the server
    refuses no change of the days for the memory of a node, which turns its query log off instead.

Server feature 11.05:

- [x] 3. `forwarder_timeout_ms` and `forwarder_retries` after `forwarders`, after 11.05 task 3,
      with `inherits` and `inheritedPhrase`, and the new help of `upstream_timeout_ms` and
      `max_retries`. About 250 lines. Tests:
  - `tests/lib/drafts/values.test.ts`: the line with no value, with a value, after an edit of the
    field that it inherits, while that input is empty, and while it does not parse. The key with a
    unit and the key with none.
  - `tests/features/settings/field.test.tsx`: the line under the limits of the field
  - As built: the fixture and `lib/api/gen/` come from server cca7ea22. `inheritedPhrase` takes a
    third argument, the fields of the form with their rules, so "Use the default" on the field that
    it inherits shows that default. The line shows only where the field says "Not set", so an
    emptied read value, which is an error, has none. The server says that `max_retries` never
    acted on the walk, so its new help says that it does nothing in the recurse mode.
    `tests/features/settings/words.test.ts` holds the landed keys of this file to its tables, and
    each later task adds its keys there.
- [x] 4. `forwarder_concurrency` after `forwarder_retries`, after 11.05 task 8, as a whole number
      from 1 to 2 (decision 363). About 60 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - As built: the fixture and `lib/api/gen/` come from server dcb7e45bc. The field has no unit and
    no `inherits`, and the limits line takes the range 1 to 2 and the default 1 from the schema,
    with no restart mark. The help says that the fastest forwarder and the one after it in the list
    both see most names, not that every forwarder sees every name. It also says that about one in
    ten questions goes to one forwarder alone, so the server keeps measuring each one, that 2
    changes nothing with one forwarder, and that background work, such as an early refresh, asks one
    forwarder at a time. `tests/features/settings/words.test.ts` holds its label and short text to
    the table.
- [x] 5a. `recursion_parallel` after `hedge`, with the new help of `hedge`, after 11.05 task 10.
      About 40 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - As built: the fixture and `lib/api/gen/` come from server e73276cd4. The field has no unit and
    no `inherits`, and the limits line takes the range 1 to 3 and the default 1 from the schema,
    with no restart mark. The help of each of the two settings quotes the label of the other, and
    `tests/features/settings/words.test.ts` holds that. The help says that the walk asks fewer
    servers where it knows fewer addresses or has few of its 64 queries left, that it now and then
    asks one server alone to measure it, and that the forward mode uses the setting only for the
    walk of a stub zone. The fixture of server e73276cd4 also holds `log_file_days` and
    `log_file_mib` of 11.04 task 11, so `WAITING` of `tests/lib/drafts/fields.test.ts` names them
    for task 1.
- [x] 5b. `denial_without_soa_ttl` in "Cache", after `failure_ttl`, after 11.05 task 13. It lands
      with its server task where they do not land together. About 40 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - As built: the fixture and `lib/api/gen/` stay those of server b817a03ff, which hold the
    setting, and `WAITING` of `tests/lib/drafts/fields.test.ts` no longer names it. The field has
    the unit seconds and no `inherits`, and the limits line takes the range 0 to 300 and the
    default 0 from the schema, with no restart mark. The help quotes the labels of `maximum_ttl`,
    `minimum_ttl`, `failure_ttl` and `dnssec_validation`, and
    `tests/features/settings/words.test.ts` holds that. The help says that with
    `dnssec_validation` on, a denial with no proof from a forwarder makes the server ask for the
    SOA of the name first, and that the client gets SERVFAIL where none comes.
    `manual/settings.md` alone gives the rule of which denial counts, the end by a DNSSEC proof,
    and what a lower value drops.
- [x] 5c. `ecs_network` in "Client subnet", after `ecs_send`, after 11.05 task 18. It lands with
      its server task where they do not land together. About 40 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - As built: the fixture and `lib/api/gen/` come from server 796f4a265. The field is a list, one
    network on each line, and the limits line takes the most of 2 entries from the schema, with no
    restart mark. The help quotes the labels of `ecs_send` and `ecs_exclude`, and the new last
    sentence of the help of `ecs_send` quotes the label of `ecs_network`.
    `tests/features/settings/words.test.ts` holds both. The form sends both settings in one
    `PATCH`, so an empty list and `ecs_send` off in one save pass. The refusal of the server names
    `ecs_network`, so its reason shows under the list. `manual/settings.md` alone gives the ranges
    that the server refuses and the cost of privacy.

Server feature 11.06:

- [x] 6. The access list, after 11.06 task 4: the kind `access`, `lib/drafts/access.ts`, the
      component, and the two recursion lists with their new help. This task comes before the tasks
      of `02-forwarders.md` that change `field.tsx`, and they rebase on it. About 400 lines. Tests:
  - `tests/lib/drafts/access.test.ts`: the rows of a value with and without `!`, a row with no
    address, a typed `!`, and the lines of the review. `rowOfProblem` with and without an index,
    and with an empty row before the refused row, which it skips.
  - `tests/lib/drafts/values.test.ts`: the kind in `inputOf`, `valueOf`, `valueShape` and
    `sameValue`
  - `tests/lib/drafts/fields.test.ts`: the kind against the schema
  - `tests/features/settings/field.test.tsx`: the names of each row, the focus after "Add an entry"
    and "Remove", the row that a refusal names, and the view of a viewer
  - As built: the fixture and `lib/api/gen/` come from server fc54ab28. `rowOfProblem` takes the
    `setting` of the refusal, such as `allow_recursion[1]`, and reads its index itself, so the form
    passes `refusal.problem.setting` to the field. The rules of "Add an entry", "Remove" and the
    names of a row are pure too: `addRow`, `removeRow` and `rowNames`. A row with a typed `!` also
    gets the mark of an error. The draft keeps an edit of the rows that gives the value of the read,
    such as a new empty row, so the row stays on the screen. The review list shows the lines of the
    two lists. The two lines of the review have a tag, `<entry>`, for the mono face.
  - As built, after the review: an edit of the layout alone, an empty row or a space, gives the
    value of the base. `changedKeys` of `lib/drafts/form.ts` leaves it out, so it counts no change
    in the save bar, gives no mark to its tab and no mark to its field. A typed `!` still counts.
    `withoutLayoutEdits` of `lib/drafts/draft.ts` drops such an edit only where it is no edit of
    the user (decision 395): the save drops it for the settings of its body, and the merge for the
    settings that the newer revision changed. Elsewhere it stays, so a new empty row stays on the
    screen. `invalidRows` gives the marks of the rows. `mineShown` of `lib/drafts/conflicts.ts`
    shows "Your value" of an input that does not parse as the line of each row: "Allow" or "Deny"
    by the choice of the row, and the entry as typed.
- [x] 7a. `api_trust` as an access list, after 11.06 task 5, with its new help and the words of
      its empty list. About 60 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the kinds of the fields
  - `tests/features/settings/words.test.ts`: each access field has the words of an empty list
  - As built: the fixture and `lib/api/gen/` come from server 5273df60. The kind, the rules and
    the component of task 6 serve `api_trust` with no change. Its refusals are those of the
    recursion lists, and two more: more than 16 entries, and allow entries that together hold
    every address of a family, with no deny entry applied. The server names the list alone in
    each, so a refusal marks every row. An empty list says "The console and the API trust no
    proxy.".
- [x] 7b. `http_trust` as an access list, after 11.06 task 6, and the words of its empty list.
      Its new help after task 7. About 60 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the kinds of the fields
  - `tests/features/settings/words.test.ts`: each access field has the words of an empty list
  - As built: the fixture and `lib/api/gen/` come from server 50170ed4. The kind, the rules and
    the component of task 6 serve `http_trust` with no change. Its refusals are those of the
    recursion lists, and two more: more than 64 entries, and allow entries that together hold
    every address of a family, with no deny entry applied. The server names the list alone in
    each, so a refusal marks every row. An empty list says "No proxy at an address names a
    client in a header.", because a proxy on `doh.sock` is always trusted, and a sender in
    `proxy_protocol_from` names a client in a PROXY header. The new help says what a deny row
    does to a proxy, and that a wide subnet such as `2000::/3` still loads. The fixture also
    carries the new `BlockingState` of server 11.02 task 8, with `enabled` and `in_force`. Four
    tests of the blocking switch and the Overview give their reads the two fields, and nothing
    reads them yet: task 8 of `03-blocklists.md` does.
  - After server 11.06 task 5b (7ea58e37), which refuses `2000::/3` too: the help of
    `http_trust`, `api_trust` and `proxy_protocol_from`, and `manual/settings.md`, say what that
    server refuses. The help of `http_trust` and `api_trust` and the manual page also say what
    loads, and that such a row trusts every machine in it. The fixture and `lib/api/gen/` come
    from that server.
- [x] 8a. The section "Message size over UDP" (`payload`) after Upstreams, with
      `edns_answer_payload` and `edns_upstream_payload` in bytes, after 11.06 tasks 8 and 9.
      About 60 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section, its keys and the unit
  - `tests/features/settings/words.test.ts`: the words of the unit
  - As built: the fixture and `lib/api/gen/` come from server 62aa10c0. Both sizes are whole
    numbers from 512 to 4096 bytes, 1232 by default, with no restart mark, and the limits line
    takes them from the schema. `WAITING` of `tests/lib/drafts/fields.test.ts` is empty again.
    Only a field with `inWords` shows its size in words after the unit, such as "67.1 MB":
    `cache_bytes`, `delegation_bytes`, `max_source_bytes` and `max_compiled_bytes`. So "1232
    bytes" has no "1.2 kB" beside it.
- [x] 8b. The section "Connections and buffers" (`sockets`) after Listeners, with the three TCP
      waits in seconds, after 11.06 task 10. About 70 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section, its keys and the unit
  - `tests/features/settings/words.test.ts`: the words of the unit
  - As built: the fixture and `lib/api/gen/` come from server 5b893401. The three waits are whole
    numbers in seconds, 10 by default: the idle wait from 1 to 300, the read and the write wait
    from 1 to 60. They have no restart mark, because a new value holds from the next connection
    that the server accepts, and the limits line takes them from the schema. The idle help says
    that DNS over TLS keeps its own idle wait of 30 seconds, that DNS over QUIC and HTTP/3 take
    "QUIC idle time", and that a sender of the PROXY protocol first has 10 seconds for its header.
    The read and the write help say that the wait holds for DNS over TLS too, and that DNS over
    QUIC and HTTP/3 keep 10 seconds. The write help gives the last write wait of each end of a
    connection. All three say that the PROXY header and the TLS handshake keep 10 seconds each,
    and that DNS over HTTPS keeps waits of its own. The section holds only the three waits until
    task 8c.
- [x] 8c. `tcp_backlog`, `udp_receive_buffer_kib` and `udp_send_buffer_kib` in "Connections and
      buffers", with the new unit `KiB`, after 11.06 task 12. About 70 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section, its keys and the unit
  - `tests/features/settings/words.test.ts`: the words of the unit
  - As built: the fixture and `lib/api/gen/` come from server 66e0ad28. The three are whole numbers
    after the three waits. "TCP backlog" has no unit, as "QUIC waiting connections", from 16 to 4096
    and 128 by default. The two buffers are in KiB, from 64 to 65536, and the schema gives them no
    default, so the limits line gives the range alone. A buffer that the file leaves out reads
    `null`, and the field says "Not set", with no `inherits`: its help says that the kernel gives
    the size. None has the restart mark, because a revision applies them to the sockets that run.
    The helps name the cap of the kernel of each setting and the warning of the server, and the help
    of the backlog gives the default of its cap on Linux. The help of a buffer also says that a
    restart can be needed to get the default back exactly, and stays short, so that it opens above
    its button at 360 px. `manual/settings.md` alone gives the restart after a raised cap, an
    example, and what "Use the default" gives back: the default of the kernel, or a size near it
    with a warning, where the default is an odd number of bytes or more than twice the cap.
    `settings.unit.KiB` is in the table of the frame of this file, not of `01-forms.md`, so the test
    of the units reads both tables.
- [x] 8d. The new help of `edns_upstream_payload` and its part of `manual/settings.md`, after
      11.06 task 9b: the fallback to a smaller size after a timeout. About 10 lines. No words
      table holds a help, so the test of the words stays as it is.
  - As built: the help and the manual follow `tadoru/manual/configuration.md` of server d03e05dd,
    after tasks 9b, 9c and 9d. A query over UDP that offers more than 1232 and gets no answer makes
    the later queries over UDP of the question offer 1232, to the same server, the next one and the
    check of its DNSSEC signatures. The question costs one wait where the rest of the deadline
    holds a query at 1232 and the query over TCP after it. Where the only server of a zone does
    not answer, each question waits the whole deadline, because the deadline cuts the query at
    1232 and the zone is not marked as failing (decision 421). This holds only above 1232. The
    server does not try 512. TCP and the encrypted transports keep the setting, and a setting
    below 1232 stays. The next question and the check of a DNS-01 challenge start at the setting
    again, and the help says so. The help defines a question, and the manual alone names the
    refresh of a learned stub and the rest of an alias chain that leaves a route of "Forwarding by
    name" under validation (ADR-179 of the server). The OpenAPI description of the field did not
    change, so the fixture and `lib/api/gen/` stay those of server 5b893401.
- [x] 8e. The help of `edns_upstream_payload` and its part of `manual/settings.md`, after 11.06
      tasks 9e, 9f and 9g: the refresh of a learned stub, the memory across questions and the
      rest of an alias chain across routes. No words table holds a help, so the test of the words
      stays as it is.
  - As built: the help and the manual follow `tadoru/manual/configuration.md` of server c0f64eff.
    Where "Deadline of a resolution" does not cut the wait of a lost query short, the server
    remembers the upstream server for one minute, and each question in that minute offers it 1232
    at once, so a chance loss costs up to a minute of large answers over TCP. Above 1232, the only
    server of a zone that does not answer no longer makes each question wait the whole deadline:
    the first question can, and the zone stays unmarked. The next question within the minute asks
    at 1232 at once, and where the deadline does not cut that wait short, the zone is marked as
    failing for about a minute. The fallback still reaches the DNSSEC check of the question. The
    check of a DNS-01 challenge starts at the setting each time. To stay as long as the help of 8d,
    so that it opens above its button at 360 px, the help no longer names the same server and the
    next one, the cut answer that comes over TCP after the fallback, the rest of the deadline that
    the query at 1232 and the query over TCP need, or the mark of such a zone after one wait at
    1232 or less. The manual keeps all four. The manual alone gives the address and port of the
    memory, its ends (a change of the setting, a restart, and a UDP answer larger than one packet
    of 1500 bytes), that the memory is about the server and not the way, the cost of a chance loss
    where TCP does not finish, that the deadline cuts the second wait with the default waits, the
    cut wait that never marks a zone, the refresh of a learned stub (three tries, and a try after
    a lost one offers 1232), and the part of an alias chain on another route. That part offers
    1232 after a fallback only where the chain starts on a route that forwards, and a chain out of
    a stub zone or a zone of this server starts at the setting on each next route. The manual also
    gives the two metrics: `dns_upstream_payload_fallbacks_total`, once per question and once per
    probe of an upstream at rest, and `dns_upstream_payload_marks_total`. The OpenAPI description
    of the field did not change, so the fixture and `lib/api/gen/` stay those of server 66e0ad28.
- [x] 9. The new help of the six listen lists, after 11.06 tasks 13 and 14. About 60 lines. Tests:
  - `tests/lib/drafts/rules.test.ts`: the restart mark of `listen` from the fixture
  - As built: the fixture and `lib/api/gen/` come from server a57bb2e6f. The six lists carry
    `x-restart`, and `acme_http_listen`, `console_listen` and `api_listen` do not. So the review
    marks each change of a list with "Applies after a restart" until the check answers, and the
    marks then follow `waits_for_restart` (ADR-036). The help of each list gives an entry with a
    device and the usual port of the list, such as `192.168.1.2:853@eth0` (53 for `listen`, whose
    default is 5300), says that it needs
    Linux 5.7 or later, and says that a new device, another device or no device for an address
    that serves applies after a restart. `tests/features/settings/words.test.ts` holds that. The
    help says "network device" and leaves the VRF, the rules of a name and the scope of an IPv6
    address to `manual/settings.md`, which also says what the server refuses, after
    `tadoru/manual/troubleshooting.md`. No field and no rule of the form changes. The fixture of
    server a57bb2e6f also holds `log_local_time` of 11.04 task 12 and `http_help_page` of 11.07
    task 4, so `WAITING` of `tests/lib/drafts/fields.test.ts` names them for tasks 1 and 11.
- [x] 10a. `rate_window_minutes` (minutes) and `rate_prefix` (text) at the end of "Rate limits",
      after 11.06 tasks 15 and 16, with the new help of `rate_queries_per_minute` and
      `rate_resolutions_per_minute`. About 100 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - `tests/lib/drafts/rules.test.ts`: the limits and the defaults of both from the schema
  - `tests/features/settings/words.test.ts`: the labels in the help
  - As built: the fixture and `lib/api/gen/` come from the document of server db875bdbd, and
    `WAITING` of `tests/lib/drafts/fields.test.ts` is empty. The window takes 1 to 60 and the
    default 1 from the schema. The network is one text field, `24/56` by default, and the form
    checks no length: the review gives the refusal of the server under its row (ADR-036). Neither
    has a restart mark. The help of the two limits of questions says that each is an average over
    "Minutes in one count", and that the network of "Network of a client" gets eight times as
    many. The help of `rate_queries_per_minute` says that the server drops the rest until the
    count ends, in place of the end of the minute. The window also multiplies the new connections
    of `rate_connections`, so its help says "on average over "Minutes in one count"" too. The help
    of the window names both limits that it multiplies and gives the burst of a long count, and
    the help of the network defines a prefix length and gives `32/128` and `16/48`.
    `manual/settings.md` alone says what each limit does past its count, how a change of either
    setting acts on the counts that run, and that a zone transfer and the TLS sessions keep a /24
    and a /56.
- [x] 10b. `rate_udp_queries_per_minute` after `rate_queries_per_minute`, with `inherits` on
      `rate_queries_per_minute`, after 11.06 task 17. With it set, the help of
      `rate_queries_per_minute` names the bar of the other transports alone, DoQ and DoH over
      HTTP/3 among them. About 50 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - `tests/lib/drafts/values.test.ts`: the inherited line of `rate_udp_queries_per_minute`
  - As built: the fixture and `lib/api/gen/` come from the document of server 65488a828. The
    field takes 0 to 1000000 from the schema, with no default and no restart mark. While it says
    "Not set", the line under its limits gives the value of "Queries per minute", and 0 there too.
    The help of each bar quotes the label of the other. The help of the bar of UDP says why UDP
    can take a lower bar, that the two bars share one count, with an example, and what 0 does.
    The help of "Queries per minute" names the five other transports, and says that DNS over
    QUIC and HTTP/3 keep that bar, though they run on UDP. Past the limit, it says that the server
    drops a query over UDP, and answers REFUSED and closes the connection over the others.
    `tests/features/settings/words.test.ts` holds the labels, the transports and the refusal.
    `manual/settings.md` gives the table of what 0 does in each bar.

Server feature 11.07:

- [x] 11a. `http_help_page` in "Encrypted DNS", after `advertise_encrypted`, after 11.07 task 4.
      About 40 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - `tests/features/settings/words.test.ts`: the words
  - As built: the fixture and `lib/api/gen/` are those of server a57bb2e6f, from task 9. The field
    is a switch, on by default, with no restart mark. The help defines DoH, gives an example
    address, says what the page holds and where it comes from, names the three lists and the
    socket that show it by their labels, and says that anybody who reaches them can read the
    server name and the ports, and what a browser gets while it is off. The page names DNS over
    TLS and DNS over QUIC only where "Server name" is set. `tests/features/settings/words.test.ts` holds the
    labels in the help. `manual/settings.md` alone says what the page gives with no "Server name".
- [x] 11b. The new help of `http_listen` and `acme_http_listen`, after 11.07 task 5: one address
      can be in both, and it then serves plain DoH and the http-01 check. It lands with its server
      task where they do not land together. About 20 lines.
  - As built: the fixture and `lib/api/gen/` come from the document of server b817a03ff. It
    changes the descriptions of `http_listen`, `acme_http_listen` and `http_path`. It also holds
    `rate_window_minutes` of 11.06 task 15 and `denial_without_soa_ttl` of 11.05 task 13, so
    `WAITING` of `tests/lib/drafts/fields.test.ts` names them for tasks 10 and 5b. The help of each list quotes the label of the other. The help of
    `acme_http_listen` says that no other TCP listener takes its address and port, and the help of
    `http_path` names `/.well-known/acme-challenge/`, which the server refuses for it.
    `tests/features/settings/words.test.ts` holds the labels and the path. `manual/settings.md`
    says what each sender of a shared address gets, and which device it listens on.
- [x] 12. The secret, after 11.07 tasks 8 and 15. About 400 lines. Where it passes 400 lines, the
      route functions and `secretOutcome` land first, and the row second, with
      `tests/features/settings/secret-row.test.ts`. The parts:
  - `lib/api/secrets.ts`, `SECRETS`, and `features/settings/secret.tsx` with its drawer and its
    question
  - `secretOutcome`, `keys.nodeSecrets` and its row in the table "Changes" of `07-server-state.md`
  - the places of the search box, and `tls_pkcs12_file` with `tls_pkcs12_password`, with the two
    ways of decision 368 in their help
  - Tests: `tests/lib/api/secrets.test.ts`. Each route sends its method, its path and the forgery
    token, and a `PUT` sends `{"value": ...}`.
  - Tests: `tests/features/settings/secret-outcome.test.ts`, for each row of the table of answers
  - Tests: `tests/features/settings/secret.test.tsx`, rendered: the one password input of the
    drawer, the write, the read that a viewer never sends, and the classes of a field
  - Tests: `tests/features/settings/secret-row.test.ts`, on the pure rules of the row
    (`secretRow`, `secretRead`, `missingValue`). An
    `admin` sees "Set password" where it is not set, and "Change password" and "Clear password"
    where it is set. An `operator` sees the state and the line of `adminOnly`, and no button. A
    `viewer` sees the line of `viewer`, and no request is sent. The states: set, not set, set but
    unreadable, loading, a failed read, and a 404 that hides the rows. "Type a password." sends
    nothing. Escape and the armed Cancel of the drawer are those of `FormDrawer`, checked by hand
    in the browser.
  - Tests: `tests/lib/drafts/fields.test.ts`. Each name of `SECRETS` is in the closed set of the
    routes, and no secret is in `FIELDS`.
  - Tests: `tests/lib/drafts/draft.test.ts`, with no secret in `changesOf` and `bodyOf`
  - Tests: `tests/lib/places/table.test.ts`, `tests/features/settings/find.test.ts` and
    `find.test.tsx`,
    `tests/lib/api/keys.test.ts`, and a test that the value leaves the cache of changes after the
    answer
- [x] 13a. `tls_self_signed` and the new help of `tls_server_name`, after 11.07 tasks 17 and 18.
      The maintainer split task 13 in two (decision 832). About 80 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the sections and their keys
  - As built: the fixture and `lib/api/gen/` come from the document of server c14bbc47c, which
    holds task 18 and the description of `tls_server_name` from task 17. The document also gives
    the health of a certificate the fingerprints of one that the server makes, which the console
    does not show (decision 362). `tls_self_signed` is a switch after `tls_pkcs12_file`, off by
    default, with no restart mark. The password of the PKCS #12 file still comes right after its
    file, so the switch follows the password on the page. The help of the switch names the four
    other sources by their labels, the names on the certificate, its 397 days and its renewal, and
    says to compare its SHA-256 fingerprint with `tadoru health` on the machine. The help of
    "Server name" names "Make a certificate", "DoH help page" and the six lists of its check by
    their labels. The help of `tls_pkcs12_file` names "Make a certificate" among the other
    sources. `tests/features/settings/words.test.ts` holds those labels. The row "Encrypted DNS"
    of the sections table of `docs/04-server/03-this-node.md` gains `tls_pkcs12_file`, the secret
    `tls_pkcs12_password` and `tls_self_signed`. `manual/settings.md` gains "A certificate that
    the server makes".
  - As built, after the review (SS-A-001 to SS-A-006): the help of each of the four encrypted
    listeners names every source of the certificate that it needs, and the help of
    "Certificate names" names the three that it cannot go with. The help of the switch and the
    manual say to compare the fingerprint before the warning of the browser is accepted, and that
    a fingerprint that changed with no renewal, no change of the names and no first trusted clock
    is the sign of an attack. The help of "Server name" says that the name has no dot at the end.
    The rows of `tls_self_signed` and of the two fingerprints leave
    `docs/99-reference/server-requests.md`: the first is met, and the console does not show the
    second (decision 362). The Overview help of a problem of a self-signed certificate is task
    13c (decision 836).
- [x] 13b. `console_http3` after `console_listen`, after 11.07 tasks 20 and 21, because the browser
      finds HTTP/3 only through the `Alt-Svc` of task 21. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - As built: the fixture and `lib/api/gen/` come from the document of server 80c21b030, the
    commit of 11.07 task 21. It also holds `listener_devices` of the full health (11.06 task
    18b), which no page shows yet. `console_http3` leaves `WAITING` of
    `tests/lib/drafts/fields.test.ts`. It is a switch right after "Console address", off by
    default, with no restart mark, and the console can change it, because the doors over TCP
    stay as they are. The help says that each address of "Console address" answers HTTP/3 on the
    same UDP port with the same rules, that "API address" stays on TCP, and that no request runs
    before the handshake. It says that a browser learns of HTTP/3 from `Alt-Svc` for one day, that
    no header goes to a proxy in "Trusted API proxies" or where a DNS listener holds the same UDP
    port, and that off sends no header that clears the old one. `tests/features/settings/words.test.ts`
    holds those labels and facts. The row of `console_http3` leaves
    `docs/99-reference/server-requests.md`, and the row "Disk and API" of the sections table of
    `docs/04-server/03-this-node.md` names it. `manual/settings.md` gains "The console over
    HTTP/3".
  - As built, after the review (CH-A-001 to CH-A-005): the manual lists each case with no
    `Alt-Svc`, the latch of the UDP doors and a door with no certificate among them, and the three
    setups that send a browser to the wrong place. It says that the port comes free about 11 and a
    quarter seconds after the stop, so a save that turns the switch on again sooner can fail. The
    help says that for up to a day, a browser can still try the UDP port first. The test of the
    field also holds its file and no restart mark.
- [x] 13c. The Overview help of `expired`, `expires_soon` and `renewal_failing` for a certificate
      with `file: "pki/self-signed/current"` names the source that the server makes, not ACME
      (decision 836). It says that the server tries again every minute, that a busy store, such
      as a backup, or a clock that is not trusted yet can stop a new certificate, and links to
      the troubleshooting entry of the server. About 30 lines. Tests:
  - `tests/features/overview/health.test.ts`: the help of each of the three states for a
    self-signed certificate, and the help of ACME for `pki/acme/current`
  - As built: `certificateProblem` of `features/overview/health.ts` gives its own `help`,
    `overview.health.help.certificate.selfSigned.<state>`, where the `file` is
    `pki/self-signed/current`, the name that the server gives that certificate. Its other states,
    and every state of another file, keep the help of their key. No fixture change. The help of
    `expired` and the help of `renewal_failing` name the clock that the server does not trust yet, with "Clock wait after a start", as
    the cause of `expired` and `renewal_failing`. The help of `renewal_failing` also names a
    new certificate that waits, after a busy store at a save, such as a backup, or a `current`
    that could not be written, which the server tries again every minute, and the other causes,
    which it tries again at its check every hour. The server reports a blocked renewal as
    `renewal_failing`, so the help of `expires_soon` says that no renewal ran, such as with no
    store in `pki/self-signed/`, and names the log, `tadoru health` and a restart (review
    OC-A-001 to OC-A-003). The help of `expired` says to compare the new fingerprint with `tadoru health`.
    Each help names the entry "A self-signed certificate that does not serve" of the server
    troubleshooting page as text, because the popup links only to pages of the console. The
    help keys have their rows in the words table of `docs/02-monitor/02-overview.md`, with a
    bullet in its certificate rules. `tests/features/overview/words.test.ts` holds the causes and
    the entry, and `manual/overview.md` gains a paragraph.

Server feature 11.08:

- [x] 14. The section "Outbound proxy", after 11.08 tasks 13, 14 and 15: the kind `set` with
      `items.enum` in `rulesOf`, the four settings, and the secret `outbound_proxy_password`.
      About 300 lines. Tests:
  - `tests/lib/drafts/rules.test.ts`: `items.enum` gives the choices
  - `tests/lib/drafts/values.test.ts`: the set in its order, and a word that the schema does not
    list
  - `tests/lib/drafts/rules.test.ts`: with no `items.enum`, the set becomes a list
  - `tests/features/settings/field.test.tsx`: the legend and the check boxes
  - `tests/features/settings/words.test.ts`: the words of the set
  - As built: the fixture and `lib/api/gen/` come from server 7ad1a707a, the commit of 11.08 task 15. Its document changes only descriptions: of `outbound_proxy`, and of `upstream` and `server`,
    which can now name a forwarder by its name. `WAITING` of `tests/lib/drafts/fields.test.ts` is
    empty again. `rulesOf` reads `items.enum` of an array into `choices`, and `withRules` makes a
    set with no closed words a list. `features/settings/set-field.tsx` draws the check boxes in
    a group that the label of the row names by `aria-labelledby`, as a legend names its fieldset,
    because the label sits in the other column of a wide row. `setWords`, `setBoxes`,
    `toggleWord` and `sameSetting` of `lib/drafts/values.ts` keep the words in the order of the
    schema, and the draft compares two sets with no regard to their order. A set has no line of
    limits, though the schema caps it at 4 entries. An empty set says "None picked."
    (`settings.set.none`) to a viewer and in the review, because "Not set" would say that the
    default runs. None of the four settings has `x-restart`, and the test of the rules holds that.
    `outbound_proxy_password` comes first in `SECRETS`, in the order of the page. The server words
    the refusal of an empty set beside a proxy as a phrase with no subject, "is empty, so the proxy
    carries no request. ...", and the field shows it as it comes. Tests also in
    `tests/lib/drafts/draft.test.ts` (a set in another order is no change),
    `tests/lib/drafts/fields.test.ts` (the section, the kind against `items.enum`, no limits),
    `tests/features/settings/secret-row.test.ts` (the proxy password is set, changed and cleared
    by its own entry, and has its own words) and `tests/lib/places/table.test.ts` (the first tab
    has no `?tab=`).
  - As built, after the review (PX-A-001 to PX-A-005): each box is a plain row of `Checkbox` and
    `Label`, not a `Field`, so the group holds no group with no name. The merge after a conflict
    compares through `sameSetting`, so a newer revision that holds the same words in another
    order is no conflict. The review takes the fields of the form with their rules
    (`reviewField` of `lib/drafts/values.ts`), so the old words of a set show in the order of the
    schema too. `rulesOf` reads `x-max-bytes`, and a text with it says its limits in bytes
    (`settings.limits.bytes`), such as "From 1 to 255 bytes." for "Proxy user". The help of the
    drawer of the proxy password says that the next request uses it where "Proxy user" is set.

Server feature 11.09:

- [x] 15. The section "Updates" with `update_check` and `update_prereleases`, after 11.09 task 7.
      About 60 lines. Tests:
  - `tests/lib/drafts/fields.test.ts`: the section and its keys
  - As built: the fixture and `lib/api/gen/` come from the document of server 2f22a9c48, the
    commit of 11.09 task 7. It also holds the field `update` of `GET /api/info`, which
    `06-update-notice.md` shows, and `console_http3` of 11.07 task 20, so `WAITING` of
    `tests/lib/drafts/fields.test.ts` names it for task 13b. The section ends the tab Disk and API,
    after "Query log store". Both settings are switches, off by default, with no restart mark.
    The help of "Check for updates" says that the server never downloads or installs a release,
    when the first check comes and how a failed one waits, what GitHub learns, and which of
    "Proxy address", "Requests through the proxy" and "Hosts that go direct" decide its path. It
    also says that each check fails with the reason `unavailable` for now, because the list of
    releases does not answer a request with no login. The help of "Count pre-releases" says that
    a node that runs a pre-release counts them anyway, and that it does nothing while the check
    is off. `tests/features/settings/words.test.ts` holds those labels and facts. The row of
    `docs/99-reference/server-requests.md` for the two settings goes. `manual/settings.md` gains
    "The update check", and no longer says that "The update check" of the proxy comes later.
  - As built, after the review (UP-A-001 to UP-A-003): the help of "Requests through the proxy"
    no longer says that "The update check" comes with a later version. The help of "Check for
    updates" says that this console does not show what the check finds yet, and that the server
    log names each failure in the warning "the update check failed". The manual gives the random
    quarter on each wait, and the longer wait that GitHub can name, up to 30 hours.
- [x] 16. The label of a refused field above the review list (decision 616). Where a refused check
      names a field of the form that has no row in the list, the review shows the label of the
      field before the words of the server, as "{{label}}: {{detail}}" of `settings.check.named`.
      An example is `ecs_network`, which the server names when `ecs_send` turns off alone, with
      words that start with a verb. A refusal with no field and a failed check show as before.
      About 20 lines. Tests:
  - `tests/lib/drafts/check.test.ts`: `labeledProblem` gives the label for a refused field with
    no row, nothing for a field in a row, and the problem as it is with no field or for a failed
    check
  - `tests/features/settings/words.test.ts`: the words of `settings.check.named`

## Testing

- The tests that each task names, and the five checks of `AGENTS.md`.
- `tests/lib/drafts/fields.test.ts` holds each new section to its keys, in the order of the
  tables above, and each kind to the type of its schema.
- `tests/features/settings/words.test.ts` holds the tables of words above to `common.json`, and
  checks that each new field and each secret has a label, a short text of one sentence and a help.
- By hand, against a scratch server of each server task, as an `admin`, an `operator` and a
  `viewer`:
  - An access list: add a deny row, save, read again, and see the row with "Deny". Make each
    refusal: a deny that changes nothing, an allow and a deny of one range, a list of deny rows
    alone, and `0.0.0.0/0` in `http_trust`. In `api_trust`, make `0.0.0.0/0` with a deny row
    inside it, `2000::/4`, and 17 entries. While the server names no index, every row of the list
    gets the mark of an error. Type a `!` before an address. Leave an empty row before a refused row, and
    see the mark on the refused row once the server names its index.
  - An inherited value: leave "Wait for one forwarder" empty, change "Wait for one upstream", and
    see the line follow the edit. Empty that field, and see the line go.
  - A secret: set a password before the file, save the file, change the password to a wrong one
    (422), and clear it. Move to a new file both ways of decision 368. Make the file unreadable on
    the disk. Read the toasts of each `reload`. Make sure that the password is in no request but
    the `PUT`, in no address and in no storage of the browser.
  - The proxy: the check boxes, an empty set with a proxy (refused), and a proxy password.
  - The restart mark of `telemetry_storage` and of `telemetry_memory_mib`, and the mark of a
    device change in `listen`. On a node that starts on the disk, a new room loses its mark once
    the check answers.
- Look at both pages in both themes, at 360 px and wide, and with the keyboard alone. Open each new
  section, add and remove rows of an access list with the keyboard, and open the drawer of a
  secret and close it with Escape. Look at a secret row at 360 px, under 56rem and wide.

## Decisions

The maintainer decided these on 2026-11-07, each with the option that this design recommended.

1. `telemetry_storage` and `telemetry_memory_mib` go to This node, Disk and API, in a new section
   "Query log store" (decision 361). The tab holds the other setting about the disk. The search
   box finds them for a user who looks under the log.
2. The console does not show the fingerprints of a self-signed certificate (decision 362). The
   compare is proof only where the fingerprint comes over the socket of the machine. A page that an
   attacker serves shows the fingerprint of the attacker. The help of "Make a certificate"
   says to run `tadoru health` on the machine.
3. `forwarder_concurrency` is a whole number from 1 to 2, as the schema says, not a switch
   (decision 363). The form needs no new rule, and a later server can allow 3.
4. Two rows go to `docs/99-reference/server-requests.md` (decision 364). The read of a setting that
   takes the value of another setting gives `null` while the file leaves it out. The schema gives
   the closed words of `outbound_proxy_for`, and the closed names of the secret routes, as an
   `enum`.
5. A PKCS #12 file and its password change in one of two ways: the new file at the same path, then
   the password, or two revisions through another source (decision 368). One write that takes the
   file and its password together is a third row of `server-requests.md`.
6. Each console task regenerates its fixture from the exact server commit of its server task, and
   the console tasks land in the order of the server tasks (decision 369).
7. The switch "Blocking" of the Blocking page sends `null` when it turns on, and `false` when it
   turns off (decision 410, 2026-11-08). On is the default, so `blocking.toml` holds no
   `enabled = true`, and a server older than the key still reads a file that a save of the console
   wrote while blocking is on. A switch that sends `true` was rejected, because an older server
   refuses the file, and the page could not take the key out again.
