import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { FIELDS, type Field, fieldsOf, limitsPhrase, SECTIONS, type SettingsFile } from "../../../lib/drafts/fields.ts"
import { rulesOf, withRules } from "../../../lib/drafts/rules.ts"
import { TABLE_MEMBERS } from "../../../lib/drafts/tables.ts"
import { readFixture } from "../../helpers.ts"

type Property = {
  type?: string | string[]
  items?: { type?: string; $ref?: string }
  description?: string
  $ref?: string
  oneOf?: { $ref?: string }[]
}

const fixture = JSON.parse(readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8")) as {
  components: {
    schemas: {
      ServerPatch: { properties: Record<string, Property> }
      NodePatch: { properties: Record<string, Property> }
      BlockingPatch: { properties: Record<string, Property> }
    }
  }
}

// The four lists of blocking.toml are no fields: the Blocklists page and the
// Rules page change them (ADR-040).
const LISTS = ["source", "block", "allow", "regex"]

const SCHEMAS: Record<SettingsFile, Record<string, Property>> = {
  server: fixture.components.schemas.ServerPatch.properties,
  node: fixture.components.schemas.NodePatch.properties,
  blocking: Object.fromEntries(
    Object.entries(fixture.components.schemas.BlockingPatch.properties).filter(([key]) => !LISTS.includes(key)),
  ),
}

// The fields that the console reads and does not change yet, because PATCH
// /api/server does not take them. ServerPatch has no property for them, so
// the tests read each one from the read schema, by its path from Server:
// the member allow of ZoneTransfer, through transfer of ZoneDefaults. A test
// below fails once ServerPatch gains one, so its field turns editable in the
// release that adds the key (docs/06-serve/04-zone-replication.md, task 4).
const READ_ONLY_PATHS: Record<string, readonly string[]> = {
  "zones.transfer.allow": ["zones", "transfer", "allow"],
}

const ALL_SCHEMAS = fixture.components.schemas as unknown as Record<string, { properties?: Record<string, Property> }>

// The property at the end of a path from the schema Server. Each step but
// the last goes to the schema that its property refers to.
function readProperty(path: readonly string[]): Property | undefined {
  let schema = "Server"
  for (const [index, name] of path.entries()) {
    const property = ALL_SCHEMAS[schema]?.properties?.[name]
    if (property === undefined || index === path.length - 1) return property
    const ref = property.$ref ?? property.oneOf?.find((part) => part.$ref !== undefined)?.$ref
    if (ref === undefined) return undefined
    schema = ref.replace("#/components/schemas/", "")
  }
  return undefined
}

// The property of a field in the schema, or undefined where it has none.
function propertyIn(field: Field): Property | undefined {
  const path = field.file === "server" ? READ_ONLY_PATHS[field.key] : undefined
  return path === undefined ? SCHEMAS[field.file][field.key] : readProperty(path)
}

// The property of a field in the schema. A field with no property fails the
// test that each entry names a property, so here it gives an empty one.
function propertyOf(field: Field): Property {
  return propertyIn(field) ?? {}
}

const FILES: readonly SettingsFile[] = ["server", "node", "blocking"]

function keysOf(file: SettingsFile): string[] {
  return fieldsOf(file).map((field) => field.key)
}

function typeOf(property: Property): string {
  const types = Array.isArray(property.type) ? property.type : [property.type]
  const type = types.find((name) => name !== "null") ?? ""
  if (type !== "array") return type
  if (property.items?.$ref === "#/components/schemas/PortEntry") return "array of PortEntry"
  if (property.items?.$ref !== undefined) return "array of objects"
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
}

const SECTION_KEYS: Record<SettingsFile, Record<string, readonly string[]>> = {
  server: {
    resolution: ["resolution", "forwarders", "root_hints", "qname_minimization", "ipv6", "local_zones"],
    upstreams: [
      "max_retries",
      "upstream_timeout_ms",
      "resolution_deadline_ms",
      "latency_alpha",
      "hedge",
      "case_randomization",
      "max_concurrent_resolutions",
      "lame_interval_minutes",
    ],
    forwarding: ["forward"],
    cache: [
      "cache_bytes",
      "delegation_bytes",
      "minimum_ttl",
      "maximum_ttl",
      "failure_ttl",
      "prefetch_minimum_ttl",
      "prefetch_trigger_percent",
      "stale_ttl",
      "stale_answer_ttl",
      "stale_max_wait_ms",
      "stale_reset_ttl",
    ],
    dnssec: ["dnssec_validation", "dnssec_sha1", "aggressive_nsec", "negative_trust_anchor"],
    subnet: ["ecs_accept", "ecs_send", "ecs_exclude"],
    rebinding: ["rebind_protection", "rebind_allow", "rebind_inside", "rebind_nat64"],
    rateLimits: [
      "rate_queries_per_minute",
      "rate_resolutions_per_minute",
      "rate_resolutions_in_flight",
      "rate_connections",
    ],
    privacy: ["store_names", "store_clients", "retention_days"],
    zones: [
      "zones.default_ttl",
      "zones.expire",
      "zones.minimum",
      "zones.name_server",
      "zones.query_from",
      "zones.refresh",
      "zones.responsible",
      "zones.retry",
      "zones.serial",
      "zones.soa_ttl",
    ],
    transfers: ["zones.transfer.allow", "zones.notify"],
  },
  node: {
    identity: ["name"],
    listeners: ["listen", "udp_workers", "outbound_addresses", "exclude_ports"],
    whoCanAsk: ["allow_recursion", "encrypted_allow_recursion", "rate_bypass", "proxy_protocol_from", "ecs_trust"],
    proxy: ["http_listen", "http_socket", "http_trust", "http_client_header", "http_path"],
    encrypted: [
      "tls_listen",
      "https_listen",
      "quic_listen",
      "http3_listen",
      "tls_certificate_file",
      "tls_private_key_file",
      "tls_server_name",
      "advertise_encrypted",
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
    logging: ["log_level", "log_format", "metrics_listen"],
    clock: ["clock_grace_minutes", "clock_grace_names", "clock_synchronized_file"],
    diskAndApi: ["cache_snapshot_minutes", "console_listen", "api_listen", "api_trust", "api_client_header"],
  },
  blocking: {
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
}

for (const file of FILES) {
  test(`each property of the ${file} schema has an entry`, () => {
    const keys = new Set(keysOf(file))
    const missing = Object.keys(SCHEMAS[file]).filter((name) => !keys.has(name))
    assert.deepEqual(missing, [])
  })

  test(`each ${file} entry names a property of the schema`, () => {
    const unknown = fieldsOf(file)
      .filter((field) => propertyIn(field) === undefined)
      .map((field) => field.key)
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

test("fieldsOf gives only the entries of its file", () => {
  assert.ok(fieldsOf("server").every((field) => field.file === "server"))
  assert.ok(fieldsOf("node").every((field) => field.file === "node"))
  assert.ok(fieldsOf("blocking").every((field) => field.file === "blocking"))
  assert.equal(fieldsOf("server").length + fieldsOf("node").length + fieldsOf("blocking").length, FIELDS.length)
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

test("blocking.toml has its 17 single settings, and no field for the four lists", () => {
  assert.equal(fieldsOf("blocking").length, 17)
  assert.deepEqual(
    fieldsOf("blocking").filter((field) => LISTS.includes(field.key)),
    [],
  )
})

test("readOnly is true only for api_listen, console_listen and zones.transfer.allow", () => {
  const keys = FIELDS.filter((field) => field.readOnly).map((field) => field.key)
  assert.deepEqual(keys.sort(), ["api_listen", "console_listen", "zones.transfer.allow"])
})

test("each field read from the read schema is read-only, and has a property there", () => {
  for (const key of Object.keys(READ_ONLY_PATHS)) {
    const field = FIELDS.find((entry) => entry.key === key)
    assert.equal(field?.readOnly, true, key)
    assert.ok(propertyIn(field), key)
  }
})

// This test fails once the server takes the rules in PATCH /api/server.
// Then the field reads ServerPatch, is no longer read-only, and gets its
// entry form (docs/06-serve/04-zone-replication.md, task 4).
test("ServerPatch has no field that the console reads only from the read schema", () => {
  for (const key of Object.keys(READ_ONLY_PATHS)) {
    assert.equal(key in SCHEMAS.server, false, `ServerPatch now has ${key}: make the field editable`)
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
// test, and does not pass with nothing checked.
const MIN_UNIT = 22

test("each whole field whose description says `in <unit>` has that unit", () => {
  let checked = 0
  for (const field of FIELDS.filter((entry) => entry.kind === "whole")) {
    const said = /\bin (bytes|seconds|milliseconds|minutes|days|percent)\b/.exec(propertyOf(field).description ?? "")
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

test("limitsPhrase leaves out a lower limit of 0 entries", () => {
  const field: Field = { ...fieldOf("rebind_nat64"), least: 0, most: undefined }
  assert.deepEqual(limitsPhrase(field), [])
})

test("limitsPhrase gives each part without a unit where the field has none", () => {
  const field: Field = { ...fieldOf("max_retries"), least: undefined, most: 5 }
  assert.deepEqual(limitsPhrase(field)[0], { key: "settings.limits.most", values: { most: 5 } })
  const other: Field = { ...fieldOf("max_retries"), most: undefined }
  assert.deepEqual(limitsPhrase(other)[0], { key: "settings.limits.least", values: { least: 0 } })
})
