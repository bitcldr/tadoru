// The table of the settings that the forms show: one entry for each setting
// of server.toml and node.toml (ADR-022). The schema of the server gives no
// default, no limit and no closed choices yet (C4), so the console keeps them
// here. A test holds the names and the kinds to the schemas ServerPatch and
// Node of tests/fixtures/openapi.json. The defaults and the limits are copied
// by hand from the description of each property, and a test finds each of
// them as text in that description. The label and the help of a field are
// keys of common.json: settingsFields.<file>.<key>.label and .help. The design
// is in docs/04-server/01-forms.md.

import type { Phrase } from "../phrase.ts"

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
  // The smallest and the largest value of a whole field, only where the
  // description of the server states them. The server checks every range.
  least?: number
  most?: number
  // The default, as the description of the server gives it: a number for a
  // whole field, and a word for a choice or a text field.
  fallback?: number | string
  // The closed words of a choice field, in the order of the server.
  choices?: readonly string[]
  // The change applies only after a restart of the server (C7, ADR-016).
  restart: boolean
  // The form shows the value and never sends it.
  readOnly: boolean
}

type Entry = Omit<Field, "file" | "section" | "restart" | "readOnly"> & { restart?: true; readOnly?: true }

// One tab of a settings page: its id in ?tab=, the key of its label in
// common.json, and its sections in the order of the page. The maintainer
// chose the groups on 2026-10-18 (ADR-024). The order of the tabs and of
// their sections is the order of the page.
export type TabGroup = { id: string; label: string; sections: readonly string[] }

function tab(file: SettingsFile, id: string, sections: readonly string[]): TabGroup {
  return { id, label: `settingsTabs.${file}.${id}`, sections }
}

export const TABS: Record<SettingsFile, readonly TabGroup[]> = {
  server: [
    tab("server", "resolving", ["resolution", "upstreams", "forwarding"]),
    tab("server", "cacheAndDnssec", ["cache", "dnssec", "subnet"]),
    tab("server", "safety", ["rebinding", "rateLimits"]),
    tab("server", "privacy", ["privacy"]),
    tab("server", "zones", ["zones"]),
  ],
  node: [
    tab("node", "listening", ["listeners", "whoCanAsk", "proxy"]),
    tab("node", "encryption", ["encrypted", "acme"]),
    tab("node", "loggingAndClock", ["logging", "clock"]),
    tab("node", "diskAndApi", ["diskAndApi"]),
  ],
}

// The ids of the sections, in the order of the page, from the tabs.
export const SECTIONS: Record<SettingsFile, readonly string[]> = {
  server: TABS.server.flatMap((group) => group.sections),
  node: TABS.node.flatMap((group) => group.sections),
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

function text(key: string, fallback?: string): Entry {
  return fallback === undefined ? { key, kind: "text" } : { key, kind: "text", fallback }
}

type Limits = Pick<Field, "least" | "most" | "fallback">

function whole(key: string, limits: Limits, unit?: FieldUnit): Entry {
  return unit === undefined ? { key, kind: "whole", ...limits } : { key, kind: "whole", unit, ...limits }
}

function choice(key: string, choices: readonly string[], fallback: string): Entry {
  return { key, kind: "choice", choices, fallback }
}

function table(key: string): Entry {
  return { key, kind: "table", readOnly: true }
}

// The entries in the order of the page, so the review list keeps that order.
export const FIELDS: readonly Field[] = [
  ...section("server", "resolution", [
    choice("resolution", ["forward", "recurse"], "forward"),
    list("forwarders"),
    list("root_hints"),
    choice("qname_minimization", ["relaxed", "strict", "off"], "relaxed"),
    choice("ipv6", ["enabled", "disabled", "preferred"], "enabled"),
    flag("local_zones"),
  ]),
  ...section("server", "upstreams", [
    whole("max_retries", { least: 0, most: 10, fallback: 2 }),
    whole("upstream_timeout_ms", { least: 100, most: 10000, fallback: 2000 }, "milliseconds"),
    whole("resolution_deadline_ms", { least: 100, most: 10000, fallback: 3000 }, "milliseconds"),
    whole("latency_alpha", { least: 1, most: 100, fallback: 20 }),
    flag("hedge"),
    flag("case_randomization"),
    whole("max_concurrent_resolutions", { least: 1, most: 1024, fallback: 256 }),
    whole("lame_interval_minutes", { least: 30, most: 1440, fallback: 30 }, "minutes"),
  ]),
  ...section("server", "forwarding", [table("forward")]),
  ...section("server", "cache", [
    whole("cache_bytes", { least: 32768, fallback: 67108864 }, "bytes"),
    whole("delegation_bytes", { least: 524288, fallback: 8388608 }, "bytes"),
    whole("minimum_ttl", { least: 0, most: 86400, fallback: 0 }, "seconds"),
    whole("maximum_ttl", { least: 60, most: 604800, fallback: 86400 }, "seconds"),
    whole("failure_ttl", { least: 1, most: 300, fallback: 60 }, "seconds"),
    whole("prefetch_minimum_ttl", { least: 1, most: 86400, fallback: 10 }, "seconds"),
    whole("prefetch_trigger_percent", { least: 0, most: 50, fallback: 10 }, "percent"),
    whole("stale_ttl", { least: 0, most: 604800, fallback: 259200 }, "seconds"),
    whole("stale_answer_ttl", { least: 1, most: 300, fallback: 30 }, "seconds"),
    whole("stale_max_wait_ms", { least: 0, most: 1800, fallback: 1800 }, "milliseconds"),
    whole("stale_reset_ttl", { least: 1, most: 300, fallback: 30 }, "seconds"),
  ]),
  ...section("server", "dnssec", [
    flag("dnssec_validation"),
    choice("dnssec_sha1", ["insecure", "validate"], "insecure"),
    flag("aggressive_nsec"),
    table("negative_trust_anchor"),
  ]),
  ...section("server", "subnet", [
    choice("ecs_accept", ["off", "trusted"], "off"),
    text("ecs_send", "off"),
    list("ecs_exclude"),
  ]),
  ...section("server", "rebinding", [
    flag("rebind_protection"),
    list("rebind_allow"),
    list("rebind_inside"),
    list("rebind_nat64"),
  ]),
  ...section("server", "rateLimits", [
    whole("rate_queries_per_minute", { least: 0, most: 1000000, fallback: 1000 }),
    whole("rate_resolutions_per_minute", { least: 0, most: 100000, fallback: 100 }),
    whole("rate_resolutions_in_flight", { least: 0, most: 1000, fallback: 100 }),
    whole("rate_connections", { least: 0, most: 1000, fallback: 20 }),
  ]),
  ...section("server", "privacy", [
    flag("store_names"),
    flag("store_clients"),
    whole("retention_days", { least: 1, most: 3650, fallback: 30 }, "days"),
  ]),
  ...section("server", "zones", [
    whole("zones.default_ttl", { least: 0, most: 2147483647, fallback: 3600 }, "seconds"),
    whole("zones.expire", { most: 2147483647, fallback: 1209600 }, "seconds"),
    whole("zones.minimum", { least: 0, most: 2147483647, fallback: 300 }, "seconds"),
    text("zones.name_server"),
    list("zones.query_from"),
    whole("zones.refresh", { least: 60, most: 2147483647, fallback: 3600 }, "seconds"),
    text("zones.responsible", "hostmaster"),
    whole("zones.retry", { least: 0, most: 2147483647, fallback: 900 }, "seconds"),
    choice("zones.serial", ["increment", "unixtime", "date"], "increment"),
    whole("zones.soa_ttl", { least: 0, most: 2147483647, fallback: 3600 }, "seconds"),
  ]),
  ...section("node", "listeners", [
    list("listen"),
    { ...whole("udp_workers", { least: 0, most: 256, fallback: 0 }), restart: true },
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
  ...section("node", "proxy", [
    list("http_listen"),
    flag("http_socket"),
    list("http_trust"),
    text("http_client_header", "X-Forwarded-For"),
    text("http_path", "/dns-query"),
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
    whole("quic_backlog", { least: 16, most: 4096, fallback: 256 }),
    whole("quic_idle_timeout_seconds", { least: 5, most: 300, fallback: 30 }, "seconds"),
    whole("quic_max_streams", { least: 1, most: 1000, fallback: 100 }),
  ]),
  ...section("node", "acme", [
    list("acme_names"),
    choice("acme_challenge", ["http-01", "tls-alpn-01", "dns-01"], "http-01"),
    text("acme_directory", "letsencrypt"),
    list("acme_contact"),
    flag("acme_terms_agreed"),
    list("acme_http_listen"),
    list("acme_dns01_skip"),
  ]),
  ...section("node", "logging", [
    choice("log_level", ["error", "warn", "info", "debug", "trace"], "info"),
    choice("log_format", ["text", "json"], "text"),
    { ...text("metrics_listen", "127.0.0.1:9153"), restart: true },
  ]),
  ...section("node", "clock", [
    whole("clock_grace_minutes", { least: 0, most: 60, fallback: 10 }, "minutes"),
    list("clock_grace_names"),
    text("clock_synchronized_file"),
  ]),
  // The console reads the listeners of the API and of the console, and does
  // not change them: a wrong address there cuts the console off. The server
  // refuses every address in console_listen until it serves the console.
  ...section("node", "diskAndApi", [
    whole("cache_snapshot_minutes", { least: 0, most: 1440, fallback: 15 }, "minutes"),
    { ...list("console_listen"), readOnly: true },
    { ...list("api_listen"), readOnly: true },
    list("api_trust"),
    text("api_client_header", "X-Forwarded-For"),
  ]),
]

// The entries of one file, in the order of the page.
export function fieldsOf(file: SettingsFile): Field[] {
  return FIELDS.filter((field) => field.file === file)
}

// The line under the help of a field, as parts: the range or the one limit,
// then the default. "From 1 to 300 seconds." and "Default: 60." A field with
// neither gives no part. The value `unit` is the id of the unit, such as
// `seconds`, and the component puts the words of settings.unit.<unit> there.
export function limitsPhrase(field: Field): Phrase[] {
  const parts: Phrase[] = []
  const { least, most, unit } = field
  const withUnit = unit === undefined ? "" : "Unit"
  const unitValue: Record<string, string> = unit === undefined ? {} : { unit }
  if (least !== undefined && most !== undefined) {
    parts.push({ key: `settings.limits.range${withUnit}`, values: { least, most, ...unitValue } })
  } else if (least !== undefined) {
    parts.push({ key: `settings.limits.least${withUnit}`, values: { least, ...unitValue } })
  } else if (most !== undefined) {
    parts.push({ key: `settings.limits.most${withUnit}`, values: { most, ...unitValue } })
  }
  if (field.fallback !== undefined) parts.push({ key: "settings.limits.fallback", values: { value: field.fallback } })
  return parts
}
