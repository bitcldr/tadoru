# The This Node Page

## What

The This node page is the settings form of `node.toml` of the node that the console talks to. It
holds the listeners, the addresses that can ask, encrypted DNS, the proxy, the certificates, the
logs, the metrics and the clock. An `operator` or an `admin` changes it. A `viewer` reads it. The
form itself, its save and its merge are in `01-forms.md`.

## Why

`node.toml` decides where this node listens and how it logs. Without this page, a change of a
listener or of the log level needs a shell on the server. The user then edits the TOML text.

## Routes

| Route             | Role                  | What the page does with the answer                           |
| ----------------- | --------------------- | ------------------------------------------------------------ |
| `GET /api/node`   | Any role              | Shows each setting, and keeps the tag of `ETag` for the save |
| `PATCH /api/node` | `operator` or `admin` | Saves the changed settings                                   |

- `readNodeSettings` and `changeNodeSettings` in `lib/api/settings.ts` call them.
- `node.toml` has no table. `exclude_ports` holds numbers and text: a number for one port, and
  text such as `8000-8100` for a range.
- One revision counter covers every settings file. A save on this page makes the `If-Match` of
  the DNS form stale too, and the other way round.
- Five changes apply only after a restart of the server: a move of `metrics_listen`, turning it
  off, a new `udp_workers`, a longer `clock_grace_minutes`, and a change of the device of an
  address that serves in one of the six DNS listen lists (server 11.06 task 14). Turning
  `metrics_listen` on applies at once. The schema marks the nine settings with `x-restart`, and
  the review list marks them (ADR-031). The check names a setting in `waits_for_restart` only
  where its change waits, and the marks follow it (ADR-036).
- `console_listen` and `api_listen` are read-only, because a wrong address there cuts the console
  off. A build of the server without the console refuses an address in `console_listen`. Both,
  `api_trust` and `api_client_header` came with the server in phase 10.

## Design

The page is the form of `01-forms.md` with the file `node`. The header says "This node" and
"node.toml of this node".

### The sections

| Section                 | Settings                                                                                                                                                                                                                                                                                                         |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Name                    | `name`                                                                                                                                                                                                                                                                                                           |
| Listeners               | `listen`, `udp_workers`, `outbound_addresses`, `exclude_ports`                                                                                                                                                                                                                                                   |
| Connections and buffers | `tcp_idle_timeout_seconds`, `tcp_read_timeout_seconds`, `tcp_write_timeout_seconds`, `tcp_backlog`, `udp_receive_buffer_kib`, `udp_send_buffer_kib`                                                                                                                                                              |
| Who can ask             | `allow_recursion`, `encrypted_allow_recursion`, `rate_bypass`, `proxy_protocol_from`, `ecs_trust`                                                                                                                                                                                                                |
| Behind a proxy          | `http_listen`, `http_socket`, `http_trust`, `http_client_header`, `http_path`                                                                                                                                                                                                                                    |
| Outbound proxy          | `outbound_proxy`, `outbound_proxy_for`, `outbound_proxy_bypass`, `outbound_proxy_user`, the secret `outbound_proxy_password`                                                                                                                                                                                     |
| Encrypted DNS           | `tls_listen`, `https_listen`, `quic_listen`, `http3_listen`, `tls_certificate_file`, `tls_private_key_file`, `tls_pkcs12_file`, the secret `tls_pkcs12_password`, `tls_self_signed`, `tls_server_name`, `advertise_encrypted`, `http_help_page`, `quic_backlog`, `quic_idle_timeout_seconds`, `quic_max_streams` |
| Certificates (ACME)     | `acme_names`, `acme_challenge`, `acme_directory`, `acme_contact`, `acme_terms_agreed`, `acme_http_listen`, `acme_dns01_skip`                                                                                                                                                                                     |
| Logging and metrics     | `log_level`, `log_format`, `log_resolution_errors`, `log_local_time`, `metrics_listen`                                                                                                                                                                                                                           |
| Log file                | `log_file_days`, `log_file_mib`                                                                                                                                                                                                                                                                                  |
| Clock                   | `clock_grace_minutes`, `clock_grace_names`, `clock_synchronized_file`                                                                                                                                                                                                                                            |
| Disk and API            | `cache_snapshot_minutes`, `console_listen` and `api_listen` (read-only), `api_trust`, `api_client_header`                                                                                                                                                                                                        |
| Query log store         | `telemetry_storage`, `telemetry_memory_mib`                                                                                                                                                                                                                                                                      |
| Updates                 | `update_check`, `update_prereleases`                                                                                                                                                                                                                                                                             |

The sections are in the order of the page. "Behind a proxy" comes before "Encrypted DNS", so
that each tab holds its sections in that order (ADR-024). "Outbound proxy" follows "Behind a
proxy": the first is the proxy in front of the server, and the second the proxy that the server
sends its own requests through (`07-parity/01-new-settings.md`).

### The tabs

The maintainer asked for these tabs on 2026-10-18 (ADR-024). `01-forms.md` gives the rules of the
tabs. Task 16 builds the page, and the page only passes its file to the form.

| Tab               | Sections                                                                              |
| ----------------- | ------------------------------------------------------------------------------------- |
| Listening         | Name, Listeners, Connections and buffers, Who can ask, Behind a proxy, Outbound proxy |
| Encryption        | Encrypted DNS, Certificates (ACME)                                                    |
| Logging and clock | Logging and metrics, Log file, Clock                                                  |
| Disk and API      | Disk and API, Query log store, Updates                                                |

### Notes on the settings

- ACME (Automatic Certificate Management Environment, [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555))
  is the protocol that gets a TLS certificate with no manual step.
- `exclude_ports` is a text area with one entry on each line. A line of digits is a number, and
  any other line stays text.
- `metrics_listen`, `udp_workers`, `clock_grace_minutes` and the six DNS listen lists have
  "Applies after a restart" in the review list, until the check answers.
- The privacy settings are not on this page, because `server.toml` holds them. `02-dns.md` names
  the conflict with the page map.

### Words on the screen

The label, the short text and the help of each field are not in this table. Each field has
`settingsFields.node.<key>.label`, `settingsFields.node.<key>.short` and
`settingsFields.node.<key>.help`. The words test makes sure that each field has the three keys,
and that none is empty. The short text is one sentence of at most 16 words that says what the
setting does, with no fact that the help does not hold (decision 318). Each help says in plain words what the
setting does, defines each term at its first use, such as DoT, the PROXY protocol, ACME and a time
client, and ends with an example that starts with "For example" where that helps, such as an
Android phone with "Private DNS" for "DNS over TLS addresses" (decision 241). An example names a
feature of a device or an app, and never another DNS server (decision 242).

| Key                                 | Text                   |
| ----------------------------------- | ---------------------- |
| `settings.node.title`               | This node              |
| `settings.node.file`                | node.toml of this node |
| `settingsSections.node.identity`    | Name                   |
| `settingsSections.node.listeners`   | Listeners              |
| `settingsSections.node.whoCanAsk`   | Who can ask            |
| `settingsSections.node.proxy`       | Behind a proxy         |
| `settingsSections.node.encrypted`   | Encrypted DNS          |
| `settingsSections.node.acme`        | Certificates (ACME)    |
| `settingsSections.node.logging`     | Logging and metrics    |
| `settingsSections.node.clock`       | Clock                  |
| `settingsSections.node.diskAndApi`  | Disk and API           |
| `settingsTabs.node.listening`       | Listening              |
| `settingsTabs.node.encryption`      | Encryption             |
| `settingsTabs.node.loggingAndClock` | Logging and clock      |
| `settingsTabs.node.diskAndApi`      | Disk and API           |

## Tasks

- [x] Build the page with `useSettingsForm("node")`. Add the label and the help of each field and
      the names of the sections, and remove `emptyPage.node`. Add the page to
      `manual/settings.md` (task 16).
- [x] Check the page in Chrome against a scratch Tadoru, and write what the check found under
      Testing (task 24).
- [x] Add the section "Name" with the setting `name`, first on the tab "Listening". The server
      added the setting, and uses the host name of the machine where it is not set.
- [x] Give the help of the settings more context, with each term defined at its first use and an
      example of when the setting matters (the maintainer, 2026-11-06, decisions 241 and 242).
      "How to prove the names" no longer says that this release refuses dns-01, because the
      server now writes and removes its TXT record. The encrypted listeners say that "Certificate
      names" can take the place of the two files.

## Testing

- `tests/lib/drafts/fields.test.ts`: each section of the table above holds its keys.
  `readOnly` holds `console_listen` and `api_listen`. `tests/lib/drafts/rules.test.ts`: the
  restart mark is on `metrics_listen`, `udp_workers`, `clock_grace_minutes` and the six DNS
  listen lists only.
- `tests/features/settings/words.test.ts`: holds `common.json` to the table above. It checks by key
  that each `node.toml` field has a label, a short text and a help that are not empty.
- By hand: the `ports` field of `exclude_ports`, the restart rows of `metrics_listen` and
  `udp_workers` in the review list, and the read-only `api_listen`. The page at 360 px and wide,
  in both themes, and with the keyboard only.
- Task 24 checked the page in headless Chrome against a scratch Tadoru, at 1280 px and 360 px in
  both themes, with no sideways scroll. The review row of `metrics_listen` now says "Not set" for
  the empty old value, with "Applies after a restart". The resend after a 503 `still-writing`, the
  unknown line and the same key on the next save were checked on `log_level`. A `viewer` saw no
  input.
