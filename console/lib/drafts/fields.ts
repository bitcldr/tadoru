// The table of the settings that the forms show: one entry for each setting
// of server.toml and node.toml, and each single setting of blocking.toml.
// An entry gives the place and the
// kind of a field. The limits, the default, the closed words and the restart
// mark come from the schema of the server at run time (rules.ts). A test
// holds the names and the kinds to the schemas ServerPatch, NodePatch and
// BlockingPatch of tests/fixtures/openapi.json. The label, the short text and
// the help of a field are keys of common.json:
// settingsFields.<file>.<key>.label, .short and .help.

import type { SecretName } from "../api/secrets.ts"
import { formatBytes } from "../format.ts"
import type { Phrase } from "../phrase.ts"

// The four lists of blocking.toml are no fields: the Blocklists page and the
// Rules page change them.
export type FormFile = "server" | "node" | "blocking"

// The files that the settings pages show. sign-in.toml has a page of its own, which only reads it.
export type SettingsFile = FormFile | "signIn"

// `whole` is a whole number. `list` is a list of text, one entry on each
// line. `ports` is exclude_ports: a number for one port, or text such as
// 8000-8100 for a range. `table` is an array of tables, which the form shows
// a list of entries, each edited in a dialog. `access` is a list of
// addresses and subnets with deny entries that start with `!`, which the
// form shows as rows of "Allow" and "Deny" (lib/drafts/access.ts). `set` is
// a list of the closed words of `items.enum`, which the form shows as a check
// box for each word (setWords of lib/drafts/values.ts). `sharedKey` is the
// name of a shared key of the server, which the form shows as a choice of the
// keys that the server holds, with "No key" for no name.
export type FieldKind =
  "switch" | "whole" | "text" | "choice" | "list" | "ports" | "table" | "access" | "set" | "sharedKey"

export type FieldUnit = "bytes" | "KiB" | "MiB" | "seconds" | "milliseconds" | "minutes" | "hours" | "days" | "percent"

export type Field = {
  // The name in the body of a PATCH, such as cache_bytes or zones.retry.
  key: string
  file: SettingsFile
  // The id of the section on the page, a key of settingsSections.<file>.
  section: string
  kind: FieldKind
  unit?: FieldUnit
  // The rules of the schema, from withRules in rules.ts. A field before
  // withRules has none of them, and restart is false.
  least?: number
  most?: number
  fallback?: number | string
  initial?: unknown
  choices?: readonly string[]
  // The length of the text counts bytes, not characters (x-max-bytes).
  bytes?: true
  restart: boolean
  // The schema of the server gave rules for this field.
  ruled?: boolean
  // The form shows the value and never sends it.
  readOnly: boolean
  // The server takes a change of this setting from an admin alone. Every
  // other account sees the value.
  adminOnly?: true
  // The key of the field of the same file whose value this setting takes
  // while the file leaves it out, such as upstream_timeout_ms for
  // forwarder_timeout_ms. The line under the limits names that value
  // (inheritedPhrase of values.ts).
  inherits?: string
  // A switch whose on is the default of the server. Turning it on sends
  // null, which takes the key out of the file, so the file names the
  // setting only while it is off. The switch is then the way back to the
  // default, and the field has no "Use the default".
  onIsDefault?: true
  // A large size in bytes that also shows its size in words, such as
  // "67.1 MB", after its unit (sizeInWords). A small size, such as 1232
  // bytes of a message, stays a count of bytes.
  inWords?: true
}

type Entry = Pick<Field, "key" | "kind" | "unit" | "inherits" | "onIsDefault" | "inWords" | "adminOnly"> & {
  readOnly?: true
}

// One tab of a settings page: its id in ?tab=, the key of its label in
// common.json, and its sections in the order of the page. The maintainer
// chose the groups on 2026-10-18. The order of the tabs and of
// their sections is the order of the page.
export type TabGroup = { id: string; label: string; sections: readonly string[] }

function tab(file: SettingsFile, id: string, sections: readonly string[]): TabGroup {
  return { id, label: `settingsTabs.${file}.${id}`, sections }
}

export const TABS: Record<SettingsFile, readonly TabGroup[]> = {
  server: [
    tab("server", "resolving", ["resolution", "upstreams", "payload", "forwarding"]),
    tab("server", "cacheAndDnssec", ["cache", "dnssec", "subnet"]),
    tab("server", "safety", ["rebinding", "rateLimits"]),
    tab("server", "privacy", ["privacy", "audit"]),
    tab("server", "zones", ["zones", "transfers"]),
  ],
  node: [
    tab("node", "listening", ["identity", "listeners", "sockets", "whoCanAsk", "proxy", "outboundProxy"]),
    tab("node", "encryption", ["encrypted", "acme"]),
    tab("node", "loggingAndClock", ["logging", "logFile", "clock"]),
    tab("node", "diskAndApi", ["diskAndApi", "store", "updates"]),
  ],
  blocking: [
    tab("blocking", "answers", ["enabled", "answer", "alsoBlocks", "never"]),
    tab("blocking", "lists", ["reading", "checks"]),
  ],
  // One tab, so the page shows no list of tabs.
  signIn: [tab("signIn", "provider", ["provider", "asks", "people"])],
}

// The ids of the sections, in the order of the page, from the tabs.
export const SECTIONS: Record<SettingsFile, readonly string[]> = {
  server: TABS.server.flatMap((group) => group.sections),
  node: TABS.node.flatMap((group) => group.sections),
  blocking: TABS.blocking.flatMap((group) => group.sections),
  signIn: TABS.signIn.flatMap((group) => group.sections),
}

function section(file: SettingsFile, id: string, entries: readonly Entry[]): Field[] {
  return entries.map((entry) => ({
    ...entry,
    file,
    section: id,
    restart: false,
    readOnly: entry.readOnly ?? false,
  }))
}

function readOnly(entries: readonly Entry[]): Entry[] {
  return entries.map((entry) => ({ ...entry, readOnly: true }))
}

function list(key: string): Entry {
  return { key, kind: "list" }
}

function flag(key: string): Entry {
  return { key, kind: "switch" }
}

function text(key: string): Entry {
  return { key, kind: "text" }
}

function whole(key: string, unit?: FieldUnit): Entry {
  return unit === undefined ? { key, kind: "whole" } : { key, kind: "whole", unit }
}

function choice(key: string): Entry {
  return { key, kind: "choice" }
}

function table(key: string): Entry {
  return { key, kind: "table" }
}

function access(key: string): Entry {
  return { key, kind: "access" }
}

function set(key: string): Entry {
  return { key, kind: "set" }
}

function sharedKey(key: string): Entry {
  return { key, kind: "sharedKey" }
}

// The entries in the order of the page, so the review list keeps that order.
export const FIELDS: readonly Field[] = [
  ...section("server", "resolution", [
    choice("resolution"),
    list("forwarders"),
    // A forwarder waits upstream_timeout_ms and takes max_retries while the
    // file leaves these two out, and GET /api/server then gives null.
    { ...whole("forwarder_timeout_ms", "milliseconds"), inherits: "upstream_timeout_ms" },
    { ...whole("forwarder_retries"), inherits: "max_retries" },
    // A count, 1 or 2 today, not a switch: the range comes
    // from the schema, so a server that allows 3 needs no change here.
    whole("forwarder_concurrency"),
    list("root_hints"),
    choice("qname_minimization"),
    choice("ipv6"),
    flag("local_zones"),
  ]),
  ...section("server", "upstreams", [
    whole("max_retries"),
    whole("upstream_timeout_ms", "milliseconds"),
    whole("resolution_deadline_ms", "milliseconds"),
    whole("latency_alpha"),
    flag("hedge"),
    // A count of 1 to 3, after hedge, because 2 or 3 turn off the hedge of a
    // walk that a client waits for. The range comes from the schema.
    whole("recursion_parallel"),
    flag("case_randomization"),
    whole("max_concurrent_resolutions"),
    whole("lame_interval_minutes", "minutes"),
  ]),
  // The largest message over UDP: the answer to a client, and the answer
  // that a query upstream asks for.
  ...section("server", "payload", [whole("edns_answer_payload", "bytes"), whole("edns_upstream_payload", "bytes")]),
  ...section("server", "forwarding", [table("forward")]),
  ...section("server", "cache", [
    { ...whole("cache_bytes", "bytes"), inWords: true },
    { ...whole("delegation_bytes", "bytes"), inWords: true },
    whole("minimum_ttl", "seconds"),
    whole("maximum_ttl", "seconds"),
    whole("failure_ttl", "seconds"),
    // A denial with no SOA record, after the time of a failure: 0 to 300
    // seconds, 0 by default, which keeps none. The range comes from the schema.
    whole("denial_without_soa_ttl", "seconds"),
    whole("prefetch_minimum_ttl", "seconds"),
    whole("prefetch_trigger_percent", "percent"),
    whole("stale_ttl", "seconds"),
    whole("stale_answer_ttl", "seconds"),
    whole("stale_max_wait_ms", "milliseconds"),
    whole("stale_reset_ttl", "seconds"),
  ]),
  ...section("server", "dnssec", [
    flag("dnssec_validation"),
    choice("dnssec_sha1"),
    flag("aggressive_nsec"),
    table("negative_trust_anchor"),
  ]),
  ...section("server", "subnet", [
    choice("ecs_accept"),
    text("ecs_send"),
    // The network that a query carries for a client that sent no client
    // subnet, at most one of each family. The limit of 2 entries comes from
    // the schema. The server refuses it while ecs_send is off.
    list("ecs_network"),
    list("ecs_exclude"),
  ]),
  ...section("server", "rebinding", [
    flag("rebind_protection"),
    list("rebind_allow"),
    list("rebind_inside"),
    list("rebind_nat64"),
  ]),
  ...section("server", "rateLimits", [
    whole("rate_queries_per_minute"),
    // The bar of plain UDP on the same count. While the file leaves it out,
    // UDP takes the bar of all queries, so the read gives null.
    { ...whole("rate_udp_queries_per_minute"), inherits: "rate_queries_per_minute" },
    // The answers of the zones to a client outside allow_recursion, over plain
    // UDP: the bar of one client, then the budget of all of them together.
    whole("rate_stranger_answers_per_minute"),
    whole("rate_stranger_answers_per_second"),
    whole("rate_resolutions_per_minute"),
    whole("rate_resolutions_in_flight"),
    whole("rate_connections"),
    // The minutes that one count of a client runs over, and the two prefix
    // lengths of the network around a client, such as 24/56. The range and
    // the defaults come from the schema. The form checks no prefix length:
    // the check of the server refuses one out of its range.
    whole("rate_window_minutes", "minutes"),
    text("rate_prefix"),
  ]),
  ...section("server", "privacy", [
    flag("store_names"),
    flag("store_clients"),
    whole("retention_days", "days"),
    whole("retention_mib", "MiB"),
    whole("stats_retention_days", "days"),
    // Live, with no restart. The range of 1 to 1000 comes from the schema.
    whole("keep_one_row_in"),
  ]),
  // How long the audit keeps who did what. Live, with no restart.
  ...section("server", "audit", [{ ...whole("audit.keep_days", "days"), adminOnly: true }]),
  ...section("server", "zones", [
    whole("zones.default_ttl", "seconds"),
    whole("zones.expire", "seconds"),
    whole("zones.minimum", "seconds"),
    text("zones.name_server"),
    whole("zones.ns_ttl", "seconds"),
    list("zones.query_from"),
    whole("zones.refresh", "seconds"),
    text("zones.responsible"),
    whole("zones.retry", "seconds"),
    // The defaults of a secondary zone, right after the refresh and the
    // retry of a created zone: the bounds of the refresh and of the retry
    // of the SOA of the copy of a secondary zone, then what a copy needs of
    // its ZONEMD record. The limits, the defaults and the words of zonemd
    // come from the schema.
    whole("zones.min_refresh", "seconds"),
    whole("zones.max_refresh", "seconds"),
    whole("zones.min_retry", "seconds"),
    whole("zones.max_retry", "seconds"),
    choice("zones.zonemd"),
    choice("zones.serial"),
    whole("zones.soa_ttl", "seconds"),
  ]),
  // The rules of who can transfer a zone, and the servers to notify. A save
  // sends the rules as one whole list, and an empty list takes every rule
  // out. The key signs what the servers to notify get. The networks are the
  // other way: who can notify a secondary zone of this server.
  ...section("server", "transfers", [
    table("zones.transfer.allow"),
    list("zones.notify"),
    sharedKey("zones.notify_key"),
    list("zones.notify_from"),
  ]),
  ...section("node", "identity", [text("name")]),
  ...section("node", "listeners", [
    list("listen"),
    whole("udp_workers"),
    list("outbound_addresses"),
    { key: "exclude_ports", kind: "ports" },
  ]),
  // The waits of a TCP connection of DNS, then the options of the sockets of
  // each DNS listener. A new wait holds from the next connection that the
  // server accepts, and a revision applies the backlog and the buffers to the
  // sockets that run. A buffer that the file leaves out keeps the size that
  // the kernel gives.
  ...section("node", "sockets", [
    whole("tcp_idle_timeout_seconds", "seconds"),
    whole("tcp_read_timeout_seconds", "seconds"),
    whole("tcp_write_timeout_seconds", "seconds"),
    whole("tcp_backlog"),
    whole("udp_receive_buffer_kib", "KiB"),
    whole("udp_send_buffer_kib", "KiB"),
  ]),
  ...section("node", "whoCanAsk", [
    access("allow_recursion"),
    // On lets a forged private source of the internet use the resolver over
    // UDP, so its help says that first.
    flag("recursion_private_on_global"),
    access("encrypted_allow_recursion"),
    list("rate_bypass"),
    list("proxy_protocol_from"),
    list("ecs_trust"),
  ]),
  ...section("node", "proxy", [
    list("http_listen"),
    flag("http_socket"),
    access("http_trust"),
    text("http_client_header"),
    text("http_path"),
  ]),
  // The proxy of the requests that the server makes for itself, which of them
  // go through it, what goes direct, and its user. The password of the user is
  // the secret outbound_proxy_password, which SECRETS puts right after the
  // user. A change applies with no restart.
  ...section("node", "outboundProxy", [
    text("outbound_proxy"),
    set("outbound_proxy_for"),
    list("outbound_proxy_bypass"),
    text("outbound_proxy_user"),
  ]),
  ...section("node", "encrypted", [
    list("tls_listen"),
    list("https_listen"),
    list("quic_listen"),
    list("http3_listen"),
    text("tls_certificate_file"),
    text("tls_private_key_file"),
    // A PKCS #12 file in place of the two PEM files. Its password is
    // the secret tls_pkcs12_password, which SECRETS puts right after
    // it.
    text("tls_pkcs12_file"),
    // A certificate that the server makes and signs itself, the last source of
    // the certificate. It follows the PKCS #12 file and its password.
    flag("tls_self_signed"),
    text("tls_server_name"),
    flag("advertise_encrypted"),
    // The page that a browser gets at the DoH path. It serves on the DoH
    // listeners, the plain HTTP listener of a proxy and the Unix socket of
    // http_socket.
    flag("http_help_page"),
    whole("quic_backlog"),
    whole("quic_idle_timeout_seconds", "seconds"),
    whole("quic_max_streams"),
  ]),
  ...section("node", "acme", [
    list("acme_names"),
    choice("acme_challenge"),
    text("acme_directory"),
    list("acme_contact"),
    flag("acme_terms_agreed"),
    list("acme_http_listen"),
    list("acme_dns01_skip"),
  ]),
  // The two switches of the log follow the format of a line. A revision
  // applies each one at once.
  ...section("node", "logging", [
    choice("log_level"),
    choice("log_format"),
    flag("log_resolution_errors"),
    flag("log_local_time"),
    text("metrics_listen"),
  ]),
  // The file of the log, one for each day in logs/ of the state root. 0 days
  // writes no file.
  ...section("node", "logFile", [whole("log_file_days", "days"), whole("log_file_mib", "MiB")]),
  ...section("node", "clock", [
    whole("clock_grace_minutes", "minutes"),
    list("clock_grace_names"),
    text("clock_synchronized_file"),
  ]),
  // The console reads the listeners of the API and of the console, and does
  // not change them: a wrong address there cuts the console off. The server
  // refuses every address in console_listen until it serves the console.
  ...section("node", "diskAndApi", [
    whole("cache_snapshot_minutes", "minutes"),
    { ...list("console_listen"), readOnly: true },
    // HTTP/3 on the UDP port of each address of console_listen, which a
    // browser learns from the Alt-Svc of an answer over TCP. The
    // console can change it, because the doors over TCP stay as they
    // are.
    flag("console_http3"),
    // Where a provider of logins sends the browser back to. The API takes a
    // change of it from a logged-in administrator who sends the password
    // again, and the form of the settings sends no password.
    { ...text("console_url"), readOnly: true },
    { ...list("api_listen"), readOnly: true },
    access("api_trust"),
    text("api_client_header"),
  ]),
  // Where the query log and the statistics live, and their room in memory. Both
  // wait for a restart, so their schema carries x-restart and they stand here,
  // beside the cache on the disk.
  ...section("node", "store", [choice("telemetry_storage"), whole("telemetry_memory_mib", "MiB")]),
  // The check of a newer release on GitHub, about once a day, and whether a
  // pre-release counts. Both are off by default, and a change applies at once.
  ...section("node", "updates", [flag("update_check"), flag("update_prereleases")]),
  // Off turns blocking off for every device, as a revision that a restart
  // keeps. The switch of the top bar is the other state, in memory.
  // On takes the key out, because a server older than the key refuses a
  // file that names it.
  ...section("blocking", "enabled", [{ ...flag("enabled"), onIsDefault: true }]),
  // The two addresses show only while the draft holds the mode address
  // (features/settings/blocking.ts).
  ...section("blocking", "answer", [
    choice("mode"),
    text("block_v4"),
    text("block_v6"),
    whole("answer_ttl_seconds", "seconds"),
  ]),
  ...section("blocking", "alsoBlocks", [
    flag("cname_blocking"),
    flag("canary"),
    choice("private_relay"),
    flag("block_report"),
  ]),
  ...section("blocking", "never", [list("bypass")]),
  ...section("blocking", "reading", [whole("refresh_hours", "hours"), whole("min_refresh_minutes", "minutes")]),
  ...section("blocking", "checks", [
    { ...whole("max_source_bytes", "bytes"), inWords: true },
    whole("max_invalid_percent", "percent"),
    whole("min_rules"),
    whole("min_share_percent", "percent"),
    { ...whole("max_compiled_bytes", "bytes"), inWords: true },
    whole("max_count_drift_percent", "percent"),
  ]),
  // The login at a provider. A change needs the password of the person, and the
  // form of the settings sends none.
  ...section(
    "signIn",
    "provider",
    readOnly([
      flag("oidc.enabled"),
      text("oidc.name"),
      text("oidc.issuer"),
      text("oidc.metadata_url"),
      text("oidc.client_id"),
      choice("oidc.client_auth"),
    ]),
  ),
  ...section("signIn", "asks", readOnly([list("oidc.scopes"), text("oidc.groups_claim")])),
  ...section("signIn", "people", readOnly([choice("oidc.sign_up"), whole("outside_login_days", "days")])),
]

// A secret of the node: a password in a file of the node, not a setting of node.toml. No route
// returns its value, so it is no field of the draft, and the draft, the review, the save bar and
// the leave guard never see it. The row of the form shows whether it is set, and a drawer of its
// own writes it. `after` is the field of the
// same section that it follows. Its words are settingsFields.node.<name>.label, .short and .help,
// as for a field. A test holds each name to the closed set of the secret routes.
export type Secret = { name: SecretName; file: "node"; section: string; after: string }

export const SECRETS: readonly Secret[] = [
  { name: "outbound_proxy_password", file: "node", section: "outboundProxy", after: "outbound_proxy_user" },
  { name: "tls_pkcs12_password", file: "node", section: "encrypted", after: "tls_pkcs12_file" },
]

// The fields of one file, in the order of the page. A scope keeps only the
// fields of its keys, for a page that shows a part of a file.
export function fieldsOf(file: SettingsFile, scope?: readonly string[]): Field[] {
  return FIELDS.filter((field) => field.file === file && (scope === undefined || scope.includes(field.key)))
}

// The line under the short text of a field, as parts: the range or the one limit,
// then the default. "From 1 to 300 seconds." and "Default: 60." A list
// counts its entries, "Up to 64 entries.", and a text field its characters,
// or its bytes where the schema counts bytes, "From 1 to 255 bytes.".
// A field with no limit and no default gives no part, and so does a set: its
// check boxes show each word that it can hold. The value `unit` is
// the id of the unit, such as `seconds`, and the component puts the words of
// settings.unit.<unit> there.
export function limitsPhrase(field: Field): Phrase[] {
  const parts: Phrase[] = []
  if (field.kind === "set") return parts
  const counted = field.kind === "text" && field.bytes === true ? "bytes" : COUNTED[field.kind]
  if (counted !== undefined) {
    const limit = countedPhrase(counted, field)
    if (limit !== null) parts.push(limit)
  } else {
    const limit = wholePhrase(field)
    if (limit !== null) parts.push(limit)
  }
  if (field.fallback !== undefined) parts.push({ key: "settings.limits.fallback", values: { value: field.fallback } })
  return parts
}

const COUNTED: Partial<Record<FieldKind, string>> = {
  list: "items",
  ports: "items",
  table: "items",
  access: "items",
  text: "chars",
}

// A lower limit of 0 with no upper limit says nothing, so it gives no phrase.
function wholePhrase({ least, most, unit }: Field): Phrase | null {
  if (least === 0 && most === undefined) return null
  const withUnit = unit === undefined ? "" : "Unit"
  const unitValue: Record<string, string> = unit === undefined ? {} : { unit }
  if (least !== undefined && most !== undefined) {
    return { key: `settings.limits.range${withUnit}`, values: { least, most, ...unitValue } }
  }
  if (least !== undefined) return { key: `settings.limits.least${withUnit}`, values: { least, ...unitValue } }
  if (most !== undefined) return { key: `settings.limits.most${withUnit}`, values: { most, ...unitValue } }
  return null
}

// A lower limit of 0 says nothing, so it goes.
function countedPhrase(counted: string, { least, most }: Field): Phrase | null {
  const low = least === 0 ? undefined : least
  const key = `settings.limits.${counted}`
  if (low !== undefined && most !== undefined) return { key: `${key}.range`, values: { least: low, most } }
  if (low !== undefined) return { key: `${key}.least`, values: { count: low } }
  if (most !== undefined) return { key: `${key}.most`, values: { count: most } }
  return null
}

// The size in words after the unit of a field with inWords, such as
// "67.1 MB", or null for every other field and for a value that is no number.
export function sizeInWords(field: Field, value: unknown, lang: string): string | null {
  if (field.inWords !== true || typeof value !== "number") return null
  return formatBytes(value, lang)
}
