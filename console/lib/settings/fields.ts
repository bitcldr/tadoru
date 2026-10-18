// The table of the settings that the forms show: one entry for each setting
// of server.toml and node.toml (ADR-022). The schema of the server gives no
// default, no limit and no closed choices yet (C4), so the console keeps them
// here. A test holds the names and the kinds to the schemas ServerPatch and
// Node of tests/fixtures/openapi.json. The label and the help of a field are
// keys of common.json: settingsFields.<file>.<key>.label and .help. The design
// is in docs/04-server/01-forms.md.

export type SettingsFile = "server" | "node"

// `whole` is a whole number. `list` is a list of text, one entry on each
// line. `ports` is exclude_ports: a number for one port, or text such as
// 8000-8100 for a range. `table` is an array of tables, which the form shows
// read-only (C3).
export type FieldKind = "switch" | "whole" | "text" | "choice" | "list" | "ports" | "table"

export type FieldUnit = "bytes" | "seconds" | "milliseconds" | "minutes" | "days" | "percent"

export type Field = {
  // The name in the body of a PATCH, such as cache_bytes or zones.retry.
  key: string
  file: SettingsFile
  // The id of the section on the page, a key of settingsSections.<file>.
  section: string
  kind: FieldKind
  unit?: FieldUnit
  // The closed words of a choice field, in the order of the server.
  choices?: readonly string[]
  // The change applies only after a restart of the server (C7, ADR-016).
  restart: boolean
  // The form shows the value and never sends it.
  readOnly: boolean
}

type Entry = Omit<Field, "file" | "section" | "restart" | "readOnly"> & { restart?: true; readOnly?: true }

// The ids of the sections, in the order of the page.
export const SECTIONS: Record<SettingsFile, readonly string[]> = {
  server: [
    "resolution",
    "upstreams",
    "forwarding",
    "cache",
    "dnssec",
    "subnet",
    "rebinding",
    "rateLimits",
    "privacy",
    "zones",
  ],
  node: ["listeners", "whoCanAsk", "encrypted", "proxy", "acme", "logging", "clock", "diskAndApi"],
}

function section(file: SettingsFile, id: string, entries: readonly Entry[]): Field[] {
  return entries.map((entry) => ({
    ...entry,
    file,
    section: id,
    restart: entry.restart ?? false,
    readOnly: entry.readOnly ?? false,
  }))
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

function choice(key: string, choices: readonly string[]): Entry {
  return { key, kind: "choice", choices }
}

function table(key: string): Entry {
  return { key, kind: "table", readOnly: true }
}

// The entries in the order of the page, so the review list keeps that order.
export const FIELDS: readonly Field[] = [
  ...section("server", "resolution", [
    choice("resolution", ["forward", "recurse"]),
    list("forwarders"),
    list("root_hints"),
    choice("qname_minimization", ["relaxed", "strict", "off"]),
    choice("ipv6", ["enabled", "disabled", "preferred"]),
    flag("local_zones"),
  ]),
  ...section("server", "upstreams", [
    whole("max_retries"),
    whole("upstream_timeout_ms", "milliseconds"),
    whole("resolution_deadline_ms", "milliseconds"),
    whole("latency_alpha"),
    flag("hedge"),
    flag("case_randomization"),
    whole("max_concurrent_resolutions"),
    whole("lame_interval_minutes", "minutes"),
  ]),
  ...section("server", "forwarding", [table("forward")]),
  ...section("server", "cache", [
    whole("cache_bytes", "bytes"),
    whole("delegation_bytes", "bytes"),
    whole("minimum_ttl", "seconds"),
    whole("maximum_ttl", "seconds"),
    whole("failure_ttl", "seconds"),
    whole("prefetch_minimum_ttl", "seconds"),
    whole("prefetch_trigger_percent", "percent"),
    whole("stale_ttl", "seconds"),
    whole("stale_answer_ttl", "seconds"),
    whole("stale_max_wait_ms", "milliseconds"),
    whole("stale_reset_ttl", "seconds"),
  ]),
  ...section("server", "dnssec", [
    flag("dnssec_validation"),
    choice("dnssec_sha1", ["insecure", "validate"]),
    flag("aggressive_nsec"),
    table("negative_trust_anchor"),
  ]),
  ...section("server", "subnet", [choice("ecs_accept", ["off", "trusted"]), text("ecs_send"), list("ecs_exclude")]),
  ...section("server", "rebinding", [
    flag("rebind_protection"),
    list("rebind_allow"),
    list("rebind_inside"),
    list("rebind_nat64"),
  ]),
  ...section("server", "rateLimits", [
    whole("rate_queries_per_minute"),
    whole("rate_resolutions_per_minute"),
    whole("rate_resolutions_in_flight"),
    whole("rate_connections"),
  ]),
  ...section("server", "privacy", [flag("store_names"), flag("store_clients"), whole("retention_days", "days")]),
  ...section("server", "zones", [
    whole("zones.default_ttl", "seconds"),
    whole("zones.expire", "seconds"),
    whole("zones.minimum", "seconds"),
    text("zones.name_server"),
    list("zones.query_from"),
    whole("zones.refresh", "seconds"),
    text("zones.responsible"),
    whole("zones.retry", "seconds"),
    choice("zones.serial", ["increment", "unixtime", "date"]),
    whole("zones.soa_ttl", "seconds"),
  ]),
  ...section("node", "listeners", [
    list("listen"),
    { ...whole("udp_workers"), restart: true },
    list("outbound_addresses"),
    { key: "exclude_ports", kind: "ports" },
  ]),
  ...section("node", "whoCanAsk", [
    list("allow_recursion"),
    list("encrypted_allow_recursion"),
    list("rate_bypass"),
    list("proxy_protocol_from"),
    list("ecs_trust"),
  ]),
  ...section("node", "encrypted", [
    list("tls_listen"),
    list("https_listen"),
    list("quic_listen"),
    list("http3_listen"),
    text("tls_certificate_file"),
    text("tls_private_key_file"),
    text("tls_server_name"),
    flag("advertise_encrypted"),
    whole("quic_backlog"),
    whole("quic_idle_timeout_seconds", "seconds"),
    whole("quic_max_streams"),
  ]),
  ...section("node", "proxy", [
    list("http_listen"),
    flag("http_socket"),
    list("http_trust"),
    text("http_client_header"),
    text("http_path"),
  ]),
  ...section("node", "acme", [
    list("acme_names"),
    choice("acme_challenge", ["http-01", "tls-alpn-01", "dns-01"]),
    text("acme_directory"),
    list("acme_contact"),
    flag("acme_terms_agreed"),
    list("acme_http_listen"),
    list("acme_dns01_skip"),
  ]),
  ...section("node", "logging", [
    choice("log_level", ["error", "warn", "info", "debug", "trace"]),
    choice("log_format", ["text", "json"]),
    { ...text("metrics_listen"), restart: true },
  ]),
  ...section("node", "clock", [
    whole("clock_grace_minutes", "minutes"),
    list("clock_grace_names"),
    text("clock_synchronized_file"),
  ]),
  // The server refuses every address in api_listen until its API has TLS.
  ...section("node", "diskAndApi", [
    whole("cache_snapshot_minutes", "minutes"),
    { ...text("api_listen"), readOnly: true },
  ]),
]

// The entries of one file, in the order of the page.
export function fieldsOf(file: SettingsFile): Field[] {
  return FIELDS.filter((field) => field.file === file)
}
