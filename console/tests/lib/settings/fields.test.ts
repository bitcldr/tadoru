import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { FIELDS, type Field, fieldsOf, SECTIONS, type SettingsFile } from "../../../lib/settings/fields.ts"

type Property = {
  type?: string | string[]
  items?: { type?: string; $ref?: string }
  description?: string
}

const fixture = JSON.parse(readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8")) as {
  components: {
    schemas: { ServerPatch: { properties: Record<string, Property> }; Node: { properties: Record<string, Property> } }
  }
}

const SCHEMAS: Record<SettingsFile, Record<string, Property>> = {
  server: fixture.components.schemas.ServerPatch.properties,
  node: fixture.components.schemas.Node.properties,
}

// The property of a field in the schema. A field with no property fails the
// test that each entry names a property, so here it gives an empty one.
function propertyOf(field: Field): Property {
  return SCHEMAS[field.file][field.key] ?? {}
}

const FILES: readonly SettingsFile[] = ["server", "node"]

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
  },
  node: {
    listeners: ["listen", "udp_workers", "outbound_addresses", "exclude_ports"],
    whoCanAsk: ["allow_recursion", "encrypted_allow_recursion", "rate_bypass", "proxy_protocol_from", "ecs_trust"],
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
    proxy: ["http_listen", "http_socket", "http_trust", "http_client_header", "http_path"],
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
    diskAndApi: ["cache_snapshot_minutes", "api_listen"],
  },
}

const CHOICES: Record<string, readonly string[]> = {
  resolution: ["forward", "recurse"],
  ipv6: ["enabled", "disabled", "preferred"],
  qname_minimization: ["relaxed", "strict", "off"],
  ecs_accept: ["off", "trusted"],
  dnssec_sha1: ["insecure", "validate"],
  "zones.serial": ["increment", "unixtime", "date"],
  acme_challenge: ["http-01", "tls-alpn-01", "dns-01"],
  log_level: ["error", "warn", "info", "debug", "trace"],
  log_format: ["text", "json"],
}

for (const file of FILES) {
  test(`each property of the ${file} schema has an entry`, () => {
    const keys = new Set(keysOf(file))
    const missing = Object.keys(SCHEMAS[file]).filter((name) => !keys.has(name))
    assert.deepEqual(missing, [])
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

test("fieldsOf gives only the entries of its file", () => {
  assert.ok(fieldsOf("server").every((field) => field.file === "server"))
  assert.ok(fieldsOf("node").every((field) => field.file === "node"))
  assert.equal(fieldsOf("server").length + fieldsOf("node").length, FIELDS.length)
})

test("restart is true only for metrics_listen and udp_workers", () => {
  const keys = FIELDS.filter((field) => field.restart).map((field) => field.key)
  assert.deepEqual(keys.sort(), ["metrics_listen", "udp_workers"])
})

test("readOnly is true only for forward, negative_trust_anchor and api_listen", () => {
  const keys = FIELDS.filter((field) => field.readOnly).map((field) => field.key)
  assert.deepEqual(keys.sort(), ["api_listen", "forward", "negative_trust_anchor"])
})

test("each table field is read-only", () => {
  assert.ok(FIELDS.filter((field) => field.kind === "table").every((field) => field.readOnly))
})

test("each choice field has the choices of the field table", () => {
  const choiceFields = FIELDS.filter((field) => field.kind === "choice")
  assert.deepEqual(choiceFields.map((field) => field.key).sort(), Object.keys(CHOICES).sort())
  for (const field of choiceFields) {
    assert.deepEqual(field.choices, CHOICES[field.key], field.key)
  }
})

test("only a choice field has choices", () => {
  const others = FIELDS.filter((field) => field.kind !== "choice" && field.choices !== undefined)
  assert.deepEqual(others, [])
})

test("only a whole field has a unit, and its description names that unit", () => {
  for (const field of FIELDS) {
    if (field.unit === undefined) continue
    assert.equal(field.kind, "whole", field.key)
    assert.match(propertyOf(field).description ?? "", new RegExp(`\\b${field.unit}\\b`), field.key)
  }
})

test("each whole field whose description says `in <unit>` has that unit", () => {
  for (const field of FIELDS.filter((entry) => entry.kind === "whole")) {
    const said = /\bin (bytes|seconds|milliseconds|minutes|days|percent)\b/.exec(propertyOf(field).description ?? "")
    if (said !== null) assert.equal(field.unit, said[1], field.key)
  }
})
