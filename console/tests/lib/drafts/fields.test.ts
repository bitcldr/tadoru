import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import {
  FIELDS,
  type Field,
  fieldsOf,
  limitsPhrase,
  SECRETS,
  SECTIONS,
  type SettingsFile,
  sizeInWords,
  TABS,
} from "../../../lib/drafts/fields.ts"
import { otherSettings } from "../../../lib/drafts/form.ts"
import { rulesOf, withRules } from "../../../lib/drafts/rules.ts"
import { TABLE_MEMBERS } from "../../../lib/drafts/tables.ts"
import { flatten } from "../../../lib/drafts/values.ts"
import { english, readFixture } from "../../helpers.ts"

type Property = {
  type?: string | string[]
  items?: { type?: string; $ref?: string; enum?: unknown[] }
  description?: string
}

const fixture = JSON.parse(readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8")) as {
  components: {
    schemas: {
      ServerPatch: { properties: Record<string, Property> }
      NodePatch: { properties: Record<string, Property> }
      BlockingPatch: { properties: Record<string, Property> }
      SignInPatch: { properties: Record<string, Property> }
    }
  }
}

// The four lists of blocking.toml are no fields: the Blocklists page and the
// Rules page change them.
const LISTS = ["source", "block", "allow", "regex"]

// The read of blocking.toml reports the defaults of the gates, and a write
// drops them, so they are no field either. The form of a source shows them.
const REPORTED = "gate_defaults"

const SCHEMAS: Record<SettingsFile, Record<string, Property>> = {
  server: fixture.components.schemas.ServerPatch.properties,
  node: fixture.components.schemas.NodePatch.properties,
  blocking: Object.fromEntries(
    Object.entries(fixture.components.schemas.BlockingPatch.properties).filter(
      ([key]) => !LISTS.includes(key) && key !== REPORTED,
    ),
  ),
  signIn: fixture.components.schemas.SignInPatch.properties,
}

// The property of a field in the schema. A field with no property fails the
// test that each entry names a property, so here it gives an empty one.
function propertyOf(field: Field): Property {
  return SCHEMAS[field.file][field.key] ?? {}
}

const FILES: readonly SettingsFile[] = ["server", "node", "blocking", "signIn"]

function keysOf(file: SettingsFile): string[] {
  return fieldsOf(file).map((field) => field.key)
}

function typeOf(property: Property): string {
  const types = Array.isArray(property.type) ? property.type : [property.type]
  const type = types.find((name) => name !== "null") ?? ""
  if (type !== "array") return type
  if (property.items?.$ref === "#/components/schemas/PortEntry") return "array of PortEntry"
  if (property.items?.$ref !== undefined) return "array of objects"
  if (Array.isArray(property.items?.enum)) return `array of closed ${property.items.type ?? ""}`
  return `array of ${property.items?.type ?? ""}`
}

const TYPE_OF_KIND: Record<Field["kind"], string> = {
  switch: "boolean",
  whole: "integer",
  text: "string",
  choice: "string",
  list: "array of string",
  ports: "array of PortEntry",
  table: "array of objects",
  access: "array of string",
  set: "array of closed string",
  sharedKey: "string",
}

const SECTION_KEYS: Record<SettingsFile, Record<string, readonly string[]>> = {
  server: {
    resolution: [
      "resolution",
      "forwarders",
      "forwarder_timeout_ms",
      "forwarder_retries",
      "forwarder_concurrency",
      "root_hints",
      "qname_minimization",
      "ipv6",
      "local_zones",
    ],
    upstreams: [
      "max_retries",
      "upstream_timeout_ms",
      "resolution_deadline_ms",
      "latency_alpha",
      "hedge",
      "recursion_parallel",
      "case_randomization",
      "max_concurrent_resolutions",
      "lame_interval_minutes",
    ],
    payload: ["edns_answer_payload", "edns_upstream_payload"],
    forwarding: ["forward"],
    cache: [
      "cache_bytes",
      "delegation_bytes",
      "minimum_ttl",
      "maximum_ttl",
      "failure_ttl",
      "denial_without_soa_ttl",
      "prefetch_minimum_ttl",
      "prefetch_trigger_percent",
      "stale_ttl",
      "stale_answer_ttl",
      "stale_max_wait_ms",
      "stale_reset_ttl",
    ],
    dnssec: ["dnssec_validation", "dnssec_sha1", "aggressive_nsec", "negative_trust_anchor"],
    subnet: ["ecs_accept", "ecs_send", "ecs_network", "ecs_exclude"],
    rebinding: ["rebind_protection", "rebind_allow", "rebind_inside", "rebind_nat64"],
    rateLimits: [
      "rate_queries_per_minute",
      "rate_udp_queries_per_minute",
      "rate_stranger_answers_per_minute",
      "rate_stranger_answers_per_second",
      "rate_resolutions_per_minute",
      "rate_resolutions_in_flight",
      "rate_connections",
      "rate_window_minutes",
      "rate_prefix",
    ],
    privacy: [
      "store_names",
      "store_clients",
      "retention_days",
      "retention_mib",
      "stats_retention_days",
      "keep_one_row_in",
    ],
    audit: ["audit.keep_days"],
    zones: [
      "zones.default_ttl",
      "zones.expire",
      "zones.minimum",
      "zones.name_server",
      "zones.ns_ttl",
      "zones.query_from",
      "zones.refresh",
      "zones.responsible",
      "zones.retry",
      "zones.min_refresh",
      "zones.max_refresh",
      "zones.min_retry",
      "zones.max_retry",
      "zones.zonemd",
      "zones.serial",
      "zones.soa_ttl",
    ],
    transfers: ["zones.transfer.allow", "zones.notify", "zones.notify_key", "zones.notify_from"],
  },
  node: {
    identity: ["name"],
    listeners: ["listen", "udp_workers", "outbound_addresses", "exclude_ports"],
    sockets: [
      "tcp_idle_timeout_seconds",
      "tcp_read_timeout_seconds",
      "tcp_write_timeout_seconds",
      "tcp_backlog",
      "udp_receive_buffer_kib",
      "udp_send_buffer_kib",
    ],
    whoCanAsk: [
      "allow_recursion",
      "recursion_private_on_global",
      "encrypted_allow_recursion",
      "rate_bypass",
      "proxy_protocol_from",
      "ecs_trust",
    ],
    proxy: ["http_listen", "http_socket", "http_trust", "http_client_header", "http_path"],
    outboundProxy: ["outbound_proxy", "outbound_proxy_for", "outbound_proxy_bypass", "outbound_proxy_user"],
    encrypted: [
      "tls_listen",
      "https_listen",
      "quic_listen",
      "http3_listen",
      "tls_certificate_file",
      "tls_private_key_file",
      "tls_pkcs12_file",
      "tls_self_signed",
      "tls_server_name",
      "advertise_encrypted",
      "http_help_page",
      "quic_backlog",
      "quic_idle_timeout_seconds",
      "quic_max_streams",
    ],
    acme: [
      "acme_names",
      "acme_challenge",
      "acme_directory",
      "acme_contact",
      "acme_terms_agreed",
      "acme_http_listen",
      "acme_dns01_skip",
    ],
    logging: ["log_level", "log_format", "log_resolution_errors", "log_local_time", "metrics_listen"],
    logFile: ["log_file_days", "log_file_mib"],
    clock: ["clock_grace_minutes", "clock_grace_names", "clock_synchronized_file"],
    diskAndApi: [
      "cache_snapshot_minutes",
      "console_listen",
      "console_http3",
      "console_url",
      "api_listen",
      "api_trust",
      "api_client_header",
    ],
    store: ["telemetry_storage", "telemetry_memory_mib"],
    updates: ["update_check", "update_prereleases"],
  },
  blocking: {
    enabled: ["enabled"],
    answer: ["mode", "block_v4", "block_v6", "answer_ttl_seconds"],
    alsoBlocks: ["cname_blocking", "canary", "private_relay", "block_report"],
    never: ["bypass"],
    reading: ["refresh_hours", "min_refresh_minutes"],
    checks: [
      "max_source_bytes",
      "max_invalid_percent",
      "min_rules",
      "min_share_percent",
      "max_compiled_bytes",
      "max_count_drift_percent",
    ],
  },
  signIn: {
    provider: ["oidc.enabled", "oidc.name", "oidc.issuer", "oidc.metadata_url", "oidc.client_id", "oidc.client_auth"],
    asks: ["oidc.scopes", "oidc.groups_claim"],
    people: ["oidc.sign_up", "outside_login_days"],
  },
}

// The settings of the fixture whose form entry is not built yet, each with a
// reason in plain words, such as "its form entry is not built yet".
// The fixture comes from a server that can hold a setting with no form entry
// in the console. Until its entry lands, the page shows the setting read-only
// in "Other settings". The change that adds the entry takes its key out.
const WAITING: Record<SettingsFile, Record<string, string>> = {
  server: {},
  node: {},
  blocking: {},
  signIn: {},
}

for (const file of FILES) {
  test(`each property of the ${file} schema has an entry`, () => {
    const keys = new Set(keysOf(file))
    const missing = Object.keys(SCHEMAS[file]).filter((name) => !keys.has(name) && !Object.hasOwn(WAITING[file], name))
    assert.deepEqual(missing, [])
  })

  test(`each ${file} setting that waits for its entry is in the schema and has no entry yet`, () => {
    const keys = new Set(keysOf(file))
    for (const name of Object.keys(WAITING[file])) {
      assert.ok(name in SCHEMAS[file], `${name} waits (${WAITING[file][name]}), but the schema has no such property`)
      assert.ok(!keys.has(name), `${name} has its entry, so it waits no more`)
    }
  })

  test(`each ${file} entry names a property of the schema`, () => {
    const unknown = keysOf(file).filter((key) => !(key in SCHEMAS[file]))
    assert.deepEqual(unknown, [])
  })

  test(`each ${file} key is in the table once`, () => {
    const keys = keysOf(file)
    assert.equal(new Set(keys).size, keys.length)
  })

  test(`the kind of each ${file} entry matches the type of the schema`, () => {
    for (const field of fieldsOf(file)) {
      assert.equal(TYPE_OF_KIND[field.kind], typeOf(propertyOf(field)), field.key)
    }
  })

  test(`the ${file} sections hold their keys, in the order of the page`, () => {
    assert.deepEqual(SECTIONS[file], Object.keys(SECTION_KEYS[file]))
    for (const section of SECTIONS[file]) {
      const keys = fieldsOf(file)
        .filter((field) => field.section === section)
        .map((field) => field.key)
      assert.deepEqual(keys, SECTION_KEYS[file][section], section)
    }
  })

  test(`the ${file} table follows the order of its sections`, () => {
    assert.deepEqual(keysOf(file), Object.values(SECTION_KEYS[file]).flat())
  })
}

// A setting that takes the value of another setting while the file
// leaves it out names that setting. rules.test.ts holds it to no
// default in the read schema.
const INHERITS: Record<string, string> = {
  forwarder_timeout_ms: "upstream_timeout_ms",
  forwarder_retries: "max_retries",
  rate_udp_queries_per_minute: "rate_queries_per_minute",
}

test("each field that inherits names a whole field of its file, with the same unit", () => {
  const inheriting = FIELDS.filter((field) => field.inherits !== undefined)
  assert.deepEqual(Object.fromEntries(inheriting.map((field) => [field.key, field.inherits])), INHERITS)
  for (const field of inheriting) {
    const source = fieldsOf(field.file).find((other) => other.key === field.inherits)
    assert.ok(source, `${field.key} inherits ${field.inherits}, which is no field of ${field.file}`)
    assert.equal(source.kind, field.kind, field.key)
    assert.equal(source.unit, field.unit, field.key)
  }
})

test("fieldsOf gives only the entries of its file", () => {
  assert.ok(fieldsOf("server").every((field) => field.file === "server"))
  assert.ok(fieldsOf("node").every((field) => field.file === "node"))
  assert.ok(fieldsOf("blocking").every((field) => field.file === "blocking"))
  assert.equal(
    FILES.reduce((count, file) => count + fieldsOf(file).length, 0),
    FIELDS.length,
  )
})

test("fieldsOf with a scope gives only the fields of its keys, in the order of the page", () => {
  const keys = fieldsOf("server", ["negative_trust_anchor", "forward"]).map((field) => field.key)
  assert.deepEqual(keys, ["forward", "negative_trust_anchor"])
})

test("fieldsOf with no scope gives every field of the file", () => {
  assert.deepEqual(
    fieldsOf("node", undefined),
    FIELDS.filter((field) => field.file === "node"),
  )
})

test("fieldsOf with a scope leaves out a key of another file", () => {
  assert.deepEqual(
    fieldsOf("node", ["forward", "log_level"]).map((field) => field.key),
    ["log_level"],
  )
  assert.deepEqual(fieldsOf("blocking", ["forward"]), [])
})

test("blocking.toml has its 18 single settings, and no field for the four lists", () => {
  assert.equal(fieldsOf("blocking").length, 18)
  assert.deepEqual(
    fieldsOf("blocking").filter((field) => LISTS.includes(field.key)),
    [],
  )
})

// The setting Blocking: a switch of BlockingPatch, alone in the first
// section of the first tab, with the default on from Blocking.
test("enabled is a switch of BlockingPatch, first in the tab Answers", () => {
  const [first] = TABS.blocking
  assert.equal(first?.id, "answers")
  assert.equal(first.sections[0], "enabled")
  const [field] = fieldsOf("blocking")
  assert.ok(field)
  assert.equal(field.key, "enabled")
  assert.equal(field.section, "enabled")
  assert.equal(field.kind, "switch")
  assert.equal(field.readOnly, false)
  assert.equal(typeOf(propertyOf(field)), "boolean")
  const ruled = withRules(field, rulesOf(readFixture(), "blocking"))
  assert.equal(ruled.initial, true)
  assert.equal(ruled.restart, false)
})

// The section "Message size over UDP" of the tab Resolving, right after
// Upstreams, holds the two sizes of EDNS, each in bytes.
test("the section payload holds the two EDNS sizes in bytes, after Upstreams on the tab Resolving", () => {
  const resolving = TABS.server.find((group) => group.id === "resolving")
  assert.deepEqual(resolving?.sections, ["resolution", "upstreams", "payload", "forwarding"])
  const payload = fieldsOf("server").filter((field) => field.section === "payload")
  assert.deepEqual(
    payload.map((field) => [field.key, field.kind, field.unit]),
    [
      ["edns_answer_payload", "whole", "bytes"],
      ["edns_upstream_payload", "whole", "bytes"],
    ],
  )
})

// The section "Connections and buffers" of the tab Listening, right after
// Listeners, holds the three waits of a TCP connection in seconds, the
// backlog of TCP with no unit, and the two buffers of UDP in KiB.
test("the section sockets holds the TCP waits, the backlog and the UDP buffers, after Listeners on the tab Listening", () => {
  const listening = TABS.node.find((group) => group.id === "listening")
  assert.deepEqual(listening?.sections, ["identity", "listeners", "sockets", "whoCanAsk", "proxy", "outboundProxy"])
  const sockets = fieldsOf("node").filter((field) => field.section === "sockets")
  assert.deepEqual(
    sockets.map((field) => [field.key, field.kind, field.unit, field.readOnly]),
    [
      ["tcp_idle_timeout_seconds", "whole", "seconds", false],
      ["tcp_read_timeout_seconds", "whole", "seconds", false],
      ["tcp_write_timeout_seconds", "whole", "seconds", false],
      ["tcp_backlog", "whole", undefined, false],
      ["udp_receive_buffer_kib", "whole", "KiB", false],
      ["udp_send_buffer_kib", "whole", "KiB", false],
    ],
  )
})

// The section "Outbound proxy" of the tab Listening, right after Behind a
// proxy, holds the address, the set of the requests, the hosts that go direct
// and the user. The password of the user is the secret right after the user,
// and no setting of the section waits for a restart.
test("the section outboundProxy holds the proxy, its set, its bypass and its user, after Behind a proxy", () => {
  const listening = TABS.node.find((group) => group.id === "listening")
  assert.equal(listening?.sections.at(-1), "outboundProxy")
  assert.equal(listening.sections.at(-2), "proxy")
  const proxy = fieldsOf("node").filter((field) => field.section === "outboundProxy")
  assert.deepEqual(
    proxy.map((field) => [field.key, field.kind, field.unit, field.readOnly]),
    [
      ["outbound_proxy", "text", undefined, false],
      ["outbound_proxy_for", "set", undefined, false],
      ["outbound_proxy_bypass", "list", undefined, false],
      ["outbound_proxy_user", "text", undefined, false],
    ],
  )
  const rules = rulesOf(readFixture(), "node")
  for (const field of proxy) assert.equal(rules.get(field.key)?.restart, false, field.key)
  const secret = SECRETS.find((entry) => entry.name === "outbound_proxy_password")
  assert.deepEqual(secret, {
    name: "outbound_proxy_password",
    file: "node",
    section: "outboundProxy",
    after: "outbound_proxy_user",
  })
})

// The kind set is a list of the closed words of items.enum.
// Each array of the schemas
// with items.enum is a set, and a set has items.enum.
test("a set is exactly an array whose items have closed words", () => {
  const sets = FIELDS.filter((field) => field.kind === "set").map((field) => field.key)
  assert.deepEqual(sets, ["outbound_proxy_for"])
  for (const field of FIELDS) {
    const closed = Array.isArray(propertyOf(field).items?.enum)
    assert.equal(closed, field.kind === "set", field.key)
  }
})

// "Rate limits" ends with the window in minutes and the network of a client as
// text, whose lengths the server checks. The bar of UDP goes right after the
// bar that it takes while it is not set.
test("the section rateLimits ends with the window in minutes and the network of a client as text", () => {
  const limits = fieldsOf("server").filter((field) => field.section === "rateLimits")
  assert.deepEqual(
    limits.map((field) => [field.key, field.kind, field.unit]),
    [
      ["rate_queries_per_minute", "whole", undefined],
      ["rate_udp_queries_per_minute", "whole", undefined],
      ["rate_stranger_answers_per_minute", "whole", undefined],
      ["rate_stranger_answers_per_second", "whole", undefined],
      ["rate_resolutions_per_minute", "whole", undefined],
      ["rate_resolutions_in_flight", "whole", undefined],
      ["rate_connections", "whole", undefined],
      ["rate_window_minutes", "whole", "minutes"],
      ["rate_prefix", "text", undefined],
    ],
  )
})

// A switch whose on is the default sends on as null, so the
// default of the server must be on.
test("onIsDefault is only enabled, a switch whose default in the read schema is true", () => {
  const fields = FIELDS.filter((field) => field.onIsDefault === true)
  assert.deepEqual(
    fields.map((field) => field.key),
    ["enabled"],
  )
  for (const field of fields) {
    assert.equal(field.kind, "switch", field.key)
    assert.equal(withRules(field, rulesOf(readFixture(), field.file)).initial, true, field.key)
  }
})

test("readOnly is true only for api_listen, console_listen, console_url and each setting of sign-in.toml", () => {
  assert.equal(
    fieldsOf("signIn").every((field) => field.readOnly),
    true,
  )
  const keys = FIELDS.filter((field) => field.readOnly && field.file !== "signIn").map((field) => field.key)
  assert.deepEqual(keys.sort(), ["api_listen", "console_listen", "console_url"])
})

// The console has no field for the address, so no refusal at a field says its form.
test("the help of console_url says which form of the address the server takes", () => {
  const help = String(english("settingsFields.node.console_url.help"))
  assert.ok(help.includes("https, the host in lower case and the port alone, with no / at the end and no :443"))
})

test("the help of console_url says who can change it through the API", () => {
  const help = String(english("settingsFields.node.console_url.help"))
  assert.ok(
    help.includes("You can only read it here. To change it, write it in node.toml on the machine of the server."),
  )
  assert.ok(
    help.includes(
      "from a logged-in administrator alone, who sends the password again, and with a second factor also a code. An API token cannot change it.",
    ),
  )
  assert.ok(!help.includes("no account can change it"))
})

test("audit.keep_days is days for an admin alone, with no restart, and the line under it gives its limits", () => {
  const field = fieldOf("audit.keep_days")
  assert.deepEqual([field.kind, field.unit, field.restart, field.adminOnly], ["whole", "days", false, true])
  const help = String(english("settingsFields.server.audit.keep_days.help"))
  assert.ok(help.includes("records of a zone goes after 90 days, whatever this number is"))
  assert.ok(help.includes("deletes nothing until the server ran for a day with a steady clock"))
  assert.deepEqual(limitsPhrase(withRules(field, rulesOf(readFixture(), "server"))), [
    { key: "settings.limits.rangeUnit", values: { least: 30, most: 3650, unit: "days" } },
    { key: "settings.limits.fallback", values: { value: 365 } },
  ])
  assert.deepEqual(
    FIELDS.filter((other) => other.adminOnly).map((other) => other.key),
    ["audit.keep_days"],
  )
})

// PATCH /api/server takes the rules of who can transfer a zone, so the field
// reads ServerPatch as every other field does, and a writer changes it.
test("the rules of who can transfer a zone are a list of tables of ServerPatch", () => {
  const field = FIELDS.find((entry) => entry.key === "zones.transfer.allow")
  assert.ok(field)
  assert.equal(field.readOnly, false)
  assert.equal(field.kind, "table")
  assert.equal(propertyOf(field).items?.$ref, "#/components/schemas/TransferAllow")
})

// The lists that take deny entries, an entry that starts with `!`, are access
// lists. Each
// description of the server names the deny entry, so a list that the server
// gives deny entries fails here until its kind follows. The other lists of
// client addresses keep the kind list.
const ACCESS = ["allow_recursion", "encrypted_allow_recursion", "http_trust", "api_trust"]

test("an access list is a list whose description names a deny entry", () => {
  const keys = FIELDS.filter((field) => field.kind === "access").map((field) => field.key)
  assert.deepEqual(keys, ACCESS)
  for (const field of FIELDS.filter((entry) => entry.kind === "list" || entry.kind === "access")) {
    const deny = /starts with `!`|deny entries/.test(propertyOf(field).description ?? "")
    assert.equal(deny, field.kind === "access", field.key)
  }
  for (const key of ["rate_bypass", "proxy_protocol_from", "ecs_trust"]) {
    assert.equal(FIELDS.find((field) => field.key === key)?.kind, "list", key)
  }
})

test("each table field is a list of tables of lib/drafts/tables.ts", () => {
  const keys = FIELDS.filter((field) => field.kind === "table").map((field) => field.key)
  assert.deepEqual(keys.sort(), Object.keys(TABLE_MEMBERS).sort())
})

test("only a whole field has a unit, and its description names that unit", () => {
  for (const field of FIELDS) {
    if (field.unit === undefined) continue
    assert.equal(field.kind, "whole", field.key)
    // blocking.toml says "as a percentage" for a field in percent.
    assert.match(propertyOf(field).description ?? "", new RegExp(`\\b${field.unit}(age)?\\b`), field.key)
  }
})

// The tests below read the descriptions of the server. Each counts the
// fields that it checked, so a new wording that no pattern finds fails the
// test, and does not pass with nothing checked. A description can break its
// line between "in" and the unit, such as "in\nseconds".
const MIN_UNIT = 30

test("each whole field whose description says `in <unit>` has that unit", () => {
  let checked = 0
  for (const field of FIELDS.filter((entry) => entry.kind === "whole")) {
    const said = /\bin\s+(bytes|KiB|MiB|seconds|milliseconds|minutes|days|percent)\b/.exec(
      propertyOf(field).description ?? "",
    )
    if (said === null) continue
    assert.equal(field.unit, said[1], field.key)
    checked += 1
  }
  assert.ok(checked >= MIN_UNIT, `only ${checked} descriptions name a unit`)
})

const SPEC = readFixture()

// The field with the rules of the fixture.
function fieldOf(key: string): Field {
  const field = FIELDS.find((entry) => entry.key === key)
  assert.ok(field, key)
  return withRules(field, rulesOf(SPEC, field.file))
}

test("limitsPhrase gives a range with its unit, then the default", () => {
  assert.deepEqual(limitsPhrase(fieldOf("failure_ttl")), [
    { key: "settings.limits.rangeUnit", values: { least: 1, most: 300, unit: "seconds" } },
    { key: "settings.limits.fallback", values: { value: 60 } },
  ])
})

test("limitsPhrase gives a range with no unit for a field with none", () => {
  assert.deepEqual(limitsPhrase(fieldOf("max_retries")), [
    { key: "settings.limits.range", values: { least: 0, most: 10 } },
    { key: "settings.limits.fallback", values: { value: 2 } },
  ])
})

test("limitsPhrase gives a lower limit alone", () => {
  assert.deepEqual(limitsPhrase(fieldOf("cache_bytes")), [
    { key: "settings.limits.leastUnit", values: { least: 32768, unit: "bytes" } },
    { key: "settings.limits.fallback", values: { value: 67108864 } },
  ])
})

test("limitsPhrase gives an upper limit alone", () => {
  const field: Field = { ...fieldOf("zones.expire"), least: undefined }
  assert.deepEqual(limitsPhrase(field), [
    { key: "settings.limits.mostUnit", values: { most: 2147483647, unit: "seconds" } },
    { key: "settings.limits.fallback", values: { value: 1209600 } },
  ])
})

test("limitsPhrase gives a default alone", () => {
  assert.deepEqual(limitsPhrase(fieldOf("resolution")), [
    { key: "settings.limits.fallback", values: { value: "forward" } },
  ])
})

test("limitsPhrase gives nothing for a field with no limit and no default", () => {
  assert.deepEqual(limitsPhrase(fieldOf("zones.name_server")), [])
  assert.deepEqual(limitsPhrase(fieldOf("acme_contact")), [])
})

test("limitsPhrase gives ns_ttl of [zones] its range in seconds and no default, because default_ttl stands in", () => {
  assert.deepEqual(limitsPhrase(fieldOf("zones.ns_ttl")), [
    { key: "settings.limits.rangeUnit", values: { least: 0, most: 2147483647, unit: "seconds" } },
  ])
})

// The five defaults of a secondary zone stand right after the retry of
// "Zone defaults", the four times in seconds and then the choice of ZONEMD.
// Their limits, their defaults and the words of zonemd come from the schema,
// and none waits for a restart.
const SECONDARY = ["zones.min_refresh", "zones.max_refresh", "zones.min_retry", "zones.max_retry", "zones.zonemd"]

test("the defaults of a secondary zone follow the retry in Zone defaults, four times in seconds and a choice", () => {
  const zones = fieldsOf("server").filter((field) => field.section === "zones")
  const keys = zones.map((field) => field.key)
  const retry = keys.indexOf("zones.retry")
  assert.ok(keys.indexOf("zones.refresh") < retry)
  assert.deepEqual(keys.slice(retry + 1, retry + 1 + SECONDARY.length), SECONDARY)
  assert.deepEqual(
    SECONDARY.map((key) => {
      const field = fieldOf(key)
      return [key, field.kind, field.unit, field.readOnly, field.restart]
    }),
    [
      ["zones.min_refresh", "whole", "seconds", false, false],
      ["zones.max_refresh", "whole", "seconds", false, false],
      ["zones.min_retry", "whole", "seconds", false, false],
      ["zones.max_retry", "whole", "seconds", false, false],
      ["zones.zonemd", "choice", undefined, false, false],
    ],
  )
})

// With every key known, the DNS page shows no tab "Other settings": not for
// the example of GET /api/server, and not for an answer that holds each
// property of Server and each property of ZoneDefaults, the five defaults of
// a secondary zone among them. A key that waits for its entry shows there
// until its entry lands.
test("no setting of a read of GET /api/server is an other setting", () => {
  // A table that is not set comes as one null, so it waits with the settings inside it.
  const waits = (key: string) =>
    Object.keys(WAITING.server).some((waiting) => waiting === key || waiting.startsWith(`${key}.`))
  const others = (values: Record<string, unknown>) =>
    otherSettings(flatten(values), "server").filter((setting) => !waits(setting.key))
  const spec = SPEC as unknown as {
    paths: Record<
      string,
      { get: { responses: Record<string, { content: Record<string, { example: Record<string, unknown> }> }> } }
    >
    components: { schemas: Record<string, { properties: Record<string, { default?: unknown }> }> }
  }
  const example = spec.paths["/api/server"]?.get.responses["200"]?.content["application/json"]?.example
  assert.ok(example)
  assert.deepEqual(others(example), [])
  const all = (schema: string) =>
    Object.fromEntries(
      Object.entries(spec.components.schemas[schema]?.properties ?? {}).map(([key, value]) => [
        key,
        value.default ?? null,
      ]),
    )
  const zones = all("ZoneDefaults")
  for (const key of SECONDARY) assert.ok(key.slice("zones.".length) in zones, key)
  assert.deepEqual(others({ ...all("Server"), zones, audit: all("Audit") }), [])
})

test("limitsPhrase gives each time of a secondary zone its range in seconds and its default from the schema", () => {
  const phrase = (least: number, value: number) => [
    { key: "settings.limits.rangeUnit", values: { least, most: 2147483647, unit: "seconds" } },
    { key: "settings.limits.fallback", values: { value } },
  ]
  assert.deepEqual(limitsPhrase(fieldOf("zones.min_refresh")), phrase(60, 300))
  assert.deepEqual(limitsPhrase(fieldOf("zones.max_refresh")), phrase(60, 86400))
  assert.deepEqual(limitsPhrase(fieldOf("zones.min_retry")), phrase(10, 60))
  assert.deepEqual(limitsPhrase(fieldOf("zones.max_retry")), phrase(10, 3600))
})

test("zonemd takes its closed words and its default verify from the schema", () => {
  const field = fieldOf("zones.zonemd")
  assert.equal(field.kind, "choice")
  assert.deepEqual(field.choices, ["off", "verify", "require"])
  assert.equal(field.initial, "verify")
  assert.deepEqual(limitsPhrase(field), [{ key: "settings.limits.fallback", values: { value: "verify" } }])
})

test("limitsPhrase gives nothing for a field before its rules", () => {
  const field = FIELDS.find((entry) => entry.key === "failure_ttl")
  assert.ok(field)
  assert.deepEqual(limitsPhrase(field), [])
})

test("limitsPhrase counts the entries of a list", () => {
  assert.deepEqual(limitsPhrase(fieldOf("rebind_nat64")), [{ key: "settings.limits.items.most", values: { count: 4 } }])
  assert.deepEqual(limitsPhrase(fieldOf("forwarders")), [{ key: "settings.limits.items.most", values: { count: 8 } }])
  assert.deepEqual(limitsPhrase(fieldOf("listen")), [{ key: "settings.limits.items.least", values: { count: 1 } }])
  assert.deepEqual(limitsPhrase(fieldOf("root_hints")), [
    { key: "settings.limits.items.range", values: { least: 1, most: 64 } },
  ])
})

test("limitsPhrase counts the characters of a text field, then the default", () => {
  assert.deepEqual(limitsPhrase(fieldOf("name")), [
    { key: "settings.limits.chars.range", values: { least: 1, most: 63 } },
  ])
  assert.deepEqual(limitsPhrase(fieldOf("http_path")), [
    { key: "settings.limits.fallback", values: { value: "/dns-query" } },
  ])
})

test("limitsPhrase counts the entries of a list of tables", () => {
  assert.deepEqual(limitsPhrase(fieldOf("forward")), [{ key: "settings.limits.items.most", values: { count: 32 } }])
})

// A deny entry counts too: the limit of 64 counts both kinds.
test("limitsPhrase counts the entries of an access list", () => {
  assert.deepEqual(limitsPhrase(fieldOf("allow_recursion")), [
    { key: "settings.limits.items.most", values: { count: 64 } },
  ])
})

test("limitsPhrase leaves out a lower limit of 0 entries", () => {
  const field: Field = { ...fieldOf("rebind_nat64"), least: 0, most: undefined }
  assert.deepEqual(limitsPhrase(field), [])
})

test("limitsPhrase gives each part without a unit where the field has none", () => {
  const field: Field = { ...fieldOf("max_retries"), least: undefined, most: 5 }
  assert.deepEqual(limitsPhrase(field)[0], { key: "settings.limits.most", values: { most: 5 } })
  const other: Field = { ...fieldOf("max_retries"), least: 1, most: undefined }
  assert.deepEqual(limitsPhrase(other)[0], { key: "settings.limits.least", values: { least: 1 } })
  // "At least 0" says nothing, so the default comes first.
  assert.deepEqual(limitsPhrase({ ...other, least: 0 })[0], { key: "settings.limits.fallback", values: { value: 2 } })
})

test("limitsPhrase gives a field that inherits its range and no default", () => {
  assert.deepEqual(limitsPhrase(fieldOf("forwarder_timeout_ms")), [
    { key: "settings.limits.rangeUnit", values: { least: 100, most: 10000, unit: "milliseconds" } },
  ])
  assert.deepEqual(limitsPhrase(fieldOf("forwarder_retries")), [
    { key: "settings.limits.range", values: { least: 0, most: 10 } },
  ])
  assert.deepEqual(limitsPhrase(fieldOf("rate_udp_queries_per_minute")), [
    { key: "settings.limits.range", values: { least: 0, most: 1000000 } },
  ])
})

// forwarder_concurrency is a whole number, so the range and the default
// come from the schema, and a later server that allows 3 needs no change
// of the form.
test("forwarder_concurrency is a whole number with no unit, right after forwarder_retries", () => {
  const field = fieldOf("forwarder_concurrency")
  assert.equal(field.file, "server")
  assert.equal(field.section, "resolution")
  assert.equal(field.kind, "whole")
  assert.equal(field.unit, undefined)
  assert.equal(field.inherits, undefined)
  const keys = fieldsOf("server").map((entry) => entry.key)
  assert.equal(keys.indexOf("forwarder_concurrency"), keys.indexOf("forwarder_retries") + 1)
})

test("limitsPhrase gives forwarder_concurrency the range 1 to 2 of the server, then the default 1", () => {
  assert.deepEqual(limitsPhrase(fieldOf("forwarder_concurrency")), [
    { key: "settings.limits.range", values: { least: 1, most: 2 } },
    { key: "settings.limits.fallback", values: { value: 1 } },
  ])
})

// recursion_parallel is a count of 1 to 3, so the range and the default
// come from the schema, as for forwarder_concurrency.
test("recursion_parallel is a whole number with no unit, right after hedge", () => {
  const field = fieldOf("recursion_parallel")
  assert.equal(field.file, "server")
  assert.equal(field.section, "upstreams")
  assert.equal(field.kind, "whole")
  assert.equal(field.unit, undefined)
  assert.equal(field.inherits, undefined)
  const keys = fieldsOf("server").map((entry) => entry.key)
  assert.equal(keys.indexOf("recursion_parallel"), keys.indexOf("hedge") + 1)
})

test("limitsPhrase gives recursion_parallel the range 1 to 3 of the server, then the default 1", () => {
  assert.deepEqual(limitsPhrase(fieldOf("recursion_parallel")), [
    { key: "settings.limits.range", values: { least: 1, most: 3 } },
    { key: "settings.limits.fallback", values: { value: 1 } },
  ])
})

// http_help_page is a switch, on by default, with no restart, after
// "Tell clients about encrypted DNS".
test("http_help_page is a switch that is on by default, right after advertise_encrypted", () => {
  const field = fieldOf("http_help_page")
  assert.equal(field.file, "node")
  assert.equal(field.section, "encrypted")
  assert.equal(field.kind, "switch")
  assert.equal(field.initial, true)
  assert.equal(field.restart, false)
  assert.equal(field.onIsDefault, undefined)
  const keys = fieldsOf("node").map((entry) => entry.key)
  assert.equal(keys.indexOf("http_help_page"), keys.indexOf("advertise_encrypted") + 1)
})

// The two switches of the log sit after "Log format", and the section "Log
// file" follows "Logging and metrics" on the tab Logging and clock. No
// setting of the log has the restart mark, because a revision applies each
// one at once.
test("the log switches follow log_format, and the section logFile follows logging on the tab Logging and clock", () => {
  const logging = TABS.node.find((group) => group.id === "loggingAndClock")
  assert.deepEqual(logging?.sections, ["logging", "logFile", "clock"])
  const keys = fieldsOf("node").map((entry) => entry.key)
  assert.equal(keys.indexOf("log_resolution_errors"), keys.indexOf("log_format") + 1)
  assert.equal(keys.indexOf("log_local_time"), keys.indexOf("log_resolution_errors") + 1)
  const fields = ["log_resolution_errors", "log_local_time", "log_file_days", "log_file_mib"].map(fieldOf)
  assert.deepEqual(
    fields.map((field) => [field.key, field.section, field.kind, field.unit, field.restart, field.initial]),
    [
      ["log_resolution_errors", "logging", "switch", undefined, false, true],
      ["log_local_time", "logging", "switch", undefined, false, false],
      ["log_file_days", "logFile", "whole", "days", false, 0],
      ["log_file_mib", "logFile", "whole", "MiB", false, 256],
    ],
  )
  for (const field of fields) assert.equal(field.onIsDefault, undefined, field.key)
})

// 0 days writes no file, so the range starts at 0.
test("limitsPhrase gives the days of log files 0 to 365, and their room 16 to 65536 MiB, each with its default", () => {
  assert.deepEqual(limitsPhrase(fieldOf("log_file_days")), [
    { key: "settings.limits.rangeUnit", values: { least: 0, most: 365, unit: "days" } },
    { key: "settings.limits.fallback", values: { value: 0 } },
  ])
  assert.deepEqual(limitsPhrase(fieldOf("log_file_mib")), [
    { key: "settings.limits.rangeUnit", values: { least: 16, most: 65536, unit: "MiB" } },
    { key: "settings.limits.fallback", values: { value: 256 } },
  ])
})

// The section "Query log store" follows "Disk and API" on its tab. The place
// is a choice of the two closed words of the schema, and the room is a whole
// number in MiB. Both carry the restart mark, because a change of either
// waits for a restart.
test("the section store follows diskAndApi, with the place and the room of the query log, both marked for a restart", () => {
  const disk = TABS.node.find((group) => group.id === "diskAndApi")
  assert.deepEqual(disk?.sections.slice(0, 2), ["diskAndApi", "store"])
  const fields = ["telemetry_storage", "telemetry_memory_mib"].map(fieldOf)
  assert.deepEqual(
    fields.map((field) => [field.key, field.section, field.kind, field.unit, field.restart, field.initial]),
    [
      ["telemetry_storage", "store", "choice", undefined, true, "disk"],
      ["telemetry_memory_mib", "store", "whole", "MiB", true, 256],
    ],
  )
  assert.deepEqual(fieldOf("telemetry_storage").choices, ["disk", "memory"])
  assert.deepEqual(limitsPhrase(fieldOf("telemetry_memory_mib")), [
    { key: "settings.limits.rangeUnit", values: { least: 128, most: 4096, unit: "MiB" } },
    { key: "settings.limits.fallback", values: { value: 256 } },
  ])
})

// keep_one_row_in is live, so it has no restart mark. The range of 1 to 1000
// and the default of 1 come from the schema, and the console checks the shape
// alone: a 0 or a 1001 goes to the check of the server.
test("keep_one_row_in is a whole number of the privacy section, with no restart and the range of the schema", () => {
  const field = fieldOf("keep_one_row_in")
  assert.deepEqual(
    [field.section, field.kind, field.unit, field.restart, field.initial],
    ["privacy", "whole", undefined, false, 1],
  )
  assert.deepEqual(limitsPhrase(field), [
    { key: "settings.limits.range", values: { least: 1, most: 1000 } },
    { key: "settings.limits.fallback", values: { value: 1 } },
  ])
})

test("limitsPhrase gives each EDNS size the range of the server in bytes, then the default", () => {
  for (const key of ["edns_answer_payload", "edns_upstream_payload"]) {
    assert.deepEqual(
      limitsPhrase(fieldOf(key)),
      [
        { key: "settings.limits.rangeUnit", values: { least: 512, most: 4096, unit: "bytes" } },
        { key: "settings.limits.fallback", values: { value: 1232 } },
      ],
      key,
    )
  }
})

// A size in bytes shows its size in words, such as "67.1 MB", only where the
// count is large: the memory of the cache and of the zone cuts, and the two
// limits of a blocklist. A size of a message, such as 1232, stays in bytes.
test("only the four large sizes in bytes show their size in words", () => {
  assert.deepEqual(
    FIELDS.filter((field) => field.inWords === true).map((field) => field.key),
    ["cache_bytes", "delegation_bytes", "max_source_bytes", "max_compiled_bytes"],
  )
  for (const field of FIELDS.filter((entry) => entry.inWords === true)) assert.equal(field.unit, "bytes", field.key)
})

test("sizeInWords gives the size of a large field, and nothing for an EDNS size", () => {
  assert.equal(sizeInWords(fieldOf("edns_answer_payload"), 1232, "en"), null)
  assert.equal(sizeInWords(fieldOf("edns_upstream_payload"), 4096, "en"), null)
  assert.equal(sizeInWords(fieldOf("cache_bytes"), 67108864, "en"), "67.1 MB")
  assert.equal(sizeInWords(fieldOf("retention_mib"), 64, "en"), null)
})

// The server takes a new wait at the next accepted connection, so no wait
// has the restart mark.
test("limitsPhrase gives each TCP wait the range of the server in seconds, then the default", () => {
  const ranges: [string, number][] = [
    ["tcp_idle_timeout_seconds", 300],
    ["tcp_read_timeout_seconds", 60],
    ["tcp_write_timeout_seconds", 60],
  ]
  for (const [key, most] of ranges) {
    const field = fieldOf(key)
    assert.equal(field.restart, false, key)
    assert.deepEqual(
      limitsPhrase(field),
      [
        { key: "settings.limits.rangeUnit", values: { least: 1, most, unit: "seconds" } },
        { key: "settings.limits.fallback", values: { value: 10 } },
      ],
      key,
    )
  }
})

// The server applies the backlog and the buffers to the sockets that run, so
// none has the restart mark. A buffer has no default in the schema, because
// the kernel gives the size while the file leaves it out.
test("limitsPhrase gives the backlog its range and default, and each UDP buffer its range in KiB alone", () => {
  const backlog = fieldOf("tcp_backlog")
  assert.equal(backlog.restart, false)
  assert.deepEqual(limitsPhrase(backlog), [
    { key: "settings.limits.range", values: { least: 16, most: 4096 } },
    { key: "settings.limits.fallback", values: { value: 128 } },
  ])
  for (const key of ["udp_receive_buffer_kib", "udp_send_buffer_kib"]) {
    const field = fieldOf(key)
    assert.equal(field.restart, false, key)
    assert.equal(field.inherits, undefined, key)
    assert.deepEqual(
      limitsPhrase(field),
      [{ key: "settings.limits.rangeUnit", values: { least: 64, most: 65536, unit: "KiB" } }],
      key,
    )
  }
})

// A secret is no setting of node.toml, so the test holds its name to the closed set of the
// secret routes (SecretName), and never to NodePatch.
test("each name of SECRETS is in the closed set of the secret routes, once, and no secret is a field or a setting", () => {
  const names = SECRETS.map((secret) => secret.name)
  const closed = (fixture.components.schemas as unknown as Record<string, { enum?: string[] }>).SecretName?.enum ?? []
  assert.ok(closed.length > 0, "the schema has no closed set of the names of the secrets")
  for (const name of names) assert.ok(closed.includes(name), `${name} is not a name of the secret routes`)
  assert.equal(new Set(names).size, names.length)
  assert.deepEqual([...names].sort(), [...closed].sort(), "each name of the secret routes has its entry in SECRETS")
  const keys = new Set(FIELDS.map((field) => field.key))
  for (const name of names) {
    assert.ok(!keys.has(name), `${name} is a field`)
    assert.ok(!(name in SCHEMAS.node), `${name} is a setting of NodePatch`)
  }
})

test("each secret follows a field of its file and its section", () => {
  for (const secret of SECRETS) {
    const field = fieldsOf(secret.file).find((entry) => entry.key === secret.after)
    assert.ok(field, `${secret.name} follows ${secret.after}, which is no field of ${secret.file}`)
    assert.equal(field.section, secret.section, secret.name)
  }
})

test("tls_pkcs12_file is a text field right after tls_private_key_file, and its password follows it", () => {
  const keys = fieldsOf("node").map((field) => field.key)
  assert.equal(keys[keys.indexOf("tls_private_key_file") + 1], "tls_pkcs12_file")
  assert.equal(fieldsOf("node").find((field) => field.key === "tls_pkcs12_file")?.kind, "text")
  assert.equal(SECRETS.find((secret) => secret.name === "tls_pkcs12_password")?.after, "tls_pkcs12_file")
})

// console_http3 is a switch right after console_listen, off by default. Unlike
// console_listen, the console can change it: the doors over TCP stay.
test("console_http3 is a switch that the console can change, right after console_listen", () => {
  const field = fieldOf("console_http3")
  assert.equal(field.file, "node")
  assert.equal(field.section, "diskAndApi")
  assert.equal(field.restart, false)
  assert.equal(field.kind, "switch")
  assert.equal(field.initial, false)
  assert.equal(field.readOnly, false)
  assert.equal(field.onIsDefault, undefined)
  const keys = fieldsOf("node").map((entry) => entry.key)
  assert.equal(keys.indexOf("console_http3"), keys.indexOf("console_listen") + 1)
})

// The section "Updates" ends the tab Disk and API, after "Query log store". Both
// settings are switches, off by default, with no restart mark.
test("the section updates follows store on the tab Disk and API, with two switches that are off", () => {
  assert.deepEqual(TABS.node.find((group) => group.id === "diskAndApi")?.sections, ["diskAndApi", "store", "updates"])
  for (const key of ["update_check", "update_prereleases"]) {
    const field = fieldOf(key)
    assert.equal(field.file, "node", key)
    assert.equal(field.section, "updates", key)
    assert.equal(field.kind, "switch", key)
    assert.equal(field.initial, false, key)
    assert.equal(field.restart, false, key)
    assert.equal(field.onIsDefault, undefined, key)
  }
})

// tls_self_signed is a switch, off by default, with no restart. It is the last source of the
// certificate, so it follows the PKCS #12 file, and the password of that file still comes
// right after the file.
test("tls_self_signed is a switch that is off by default, right after tls_pkcs12_file", () => {
  const field = fieldOf("tls_self_signed")
  assert.equal(field.file, "node")
  assert.equal(field.section, "encrypted")
  assert.equal(field.kind, "switch")
  assert.equal(field.initial, false)
  assert.equal(field.restart, false)
  assert.equal(field.onIsDefault, undefined)
  const keys = fieldsOf("node").map((entry) => entry.key)
  assert.equal(keys.indexOf("tls_self_signed"), keys.indexOf("tls_pkcs12_file") + 1)
  assert.equal(SECRETS.find((secret) => secret.name === "tls_pkcs12_password")?.after, "tls_pkcs12_file")
})

// A set shows a check box for each word that it can hold, so it has no line
// of limits, though the schema caps it at 4 entries.
test("limitsPhrase gives a set no part, and the list of the hosts that go direct its count", () => {
  assert.deepEqual(limitsPhrase(fieldOf("outbound_proxy_for")), [])
  assert.deepEqual(limitsPhrase(fieldOf("outbound_proxy_bypass")), [
    { key: "settings.limits.items.most", values: { count: 64 } },
  ])
})

// A text whose schema counts bytes says bytes in its limits, and a text
// with no x-max-bytes keeps characters.
test("limitsPhrase gives the user of the proxy its range in bytes, not characters", () => {
  const [phrase] = limitsPhrase(fieldOf("outbound_proxy_user"))
  assert.deepEqual(phrase, { key: "settings.limits.bytes.range", values: { least: 1, most: 255 } })
  const words = JSON.stringify(english(phrase.key))
  assert.match(words, /bytes/)
  assert.doesNotMatch(words, /character/)
  assert.equal(limitsPhrase(fieldOf("name"))[0]?.key.startsWith("settings.limits.chars."), true)
})

// A sharedKey field offers the shared keys of the server, so each text whose
// description says that GET /api/tsig-keys lists it is one, and no other.
test("a shared key is exactly a text that names a key of GET /api/tsig-keys", () => {
  assert.deepEqual(
    FIELDS.filter((field) => field.kind === "sharedKey").map((field) => field.key),
    ["zones.notify_key"],
  )
  for (const field of FIELDS) {
    const named = typeOf(propertyOf(field)) === "string" && /tsig-keys/.test(propertyOf(field).description ?? "")
    assert.equal(named, field.kind === "sharedKey", field.key)
  }
})

// The limits, the defaults and the restart mark that the server gives the
// settings of this group, as the form shows them.
test("the answers to strangers, the key and the senders of NOTIFY, and the private addresses take the rules of the server", () => {
  const ruled = (file: SettingsFile, key: string) => {
    const field = fieldsOf(file).find((entry) => entry.key === key)
    assert.ok(field, key)
    const { least, most, initial, restart, readOnly } = withRules(field, rulesOf(readFixture(), file))
    return { least, most, initial, restart, readOnly }
  }
  const live = { restart: false, readOnly: false }
  const none = undefined
  assert.deepEqual(ruled("server", "rate_stranger_answers_per_minute"), {
    least: 0,
    most: 1000000,
    initial: 60,
    ...live,
  })
  assert.deepEqual(ruled("server", "rate_stranger_answers_per_second"), {
    least: 0,
    most: 1000000,
    initial: 500,
    ...live,
  })
  assert.deepEqual(ruled("server", "zones.notify_from"), { least: none, most: 64, initial: [], ...live })
  assert.deepEqual(ruled("server", "zones.notify_key"), { least: none, most: none, initial: none, ...live })
  assert.deepEqual(ruled("node", "recursion_private_on_global"), {
    least: none,
    most: none,
    initial: false,
    ...live,
  })
})

test("the server only reports the defaults of the gates, and a write takes none", () => {
  const schemas = fixture.components.schemas as unknown as Record<string, { readOnly?: boolean }>
  assert.equal(schemas.GateDefaults?.readOnly, true)
  assert.equal(
    FIELDS.some((field) => field.key === REPORTED),
    false,
  )
})
