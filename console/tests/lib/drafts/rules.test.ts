import assert from "node:assert/strict"
import { test } from "node:test"

import type { OpenApiDocument } from "../../../lib/api/openapi.ts"
import { GATES } from "../../../features/blocklists/sources.ts"
import { FIELDS, type Field } from "../../../lib/drafts/fields.ts"
import { NO_RULES, rulesOf, withRules } from "../../../lib/drafts/rules.ts"
import { readFixture } from "../../helpers.ts"

const SPEC = readFixture()
const SERVER = rulesOf(SPEC, "server")
const NODE = rulesOf(SPEC, "node")
const BOOKS = { server: SERVER, node: NODE, blocking: rulesOf(SPEC, "blocking") }

function field(key: string): Field {
  const entry = FIELDS.find((item) => item.key === key)
  assert.ok(entry, key)
  return entry
}

test("rulesOf takes the limits from the body schema and the default from the read schema", () => {
  assert.deepEqual(SERVER.get("failure_ttl"), { restart: false, least: 1, most: 300, fallback: 60, initial: 60 })
  assert.deepEqual(SERVER.get("cache_bytes"), {
    restart: false,
    least: 32768,
    fallback: 67108864,
    initial: 67108864,
  })
})

test("rulesOf reads BlockingPatch for the limits and Blocking for the defaults of blocking.toml", () => {
  const blocking = rulesOf(SPEC, "blocking")
  assert.deepEqual(blocking.get("refresh_hours"), { restart: false, least: 1, most: 8760, fallback: 24, initial: 24 })
  assert.deepEqual(blocking.get("mode")?.choices, ["zero", "nodata", "nxdomain", "address"])
  assert.equal(blocking.get("mode")?.fallback, "zero")
  assert.deepEqual(blocking.get("min_rules"), { restart: false, least: 1, most: 10000000 })
})

test("rulesOf gives the closed words without null, in the order of the server", () => {
  assert.deepEqual(SERVER.get("dnssec_sha1")?.choices, ["validate", "insecure"])
  assert.deepEqual(NODE.get("log_format")?.choices, ["text", "json"])
})

test("rulesOf finds the default of a [zones] setting in the schema that zones refers to", () => {
  assert.deepEqual(SERVER.get("zones.retry"), {
    restart: false,
    least: 0,
    most: 2147483647,
    fallback: 900,
    initial: 900,
  })
  assert.equal(SERVER.get("zones.serial")?.fallback, "increment")
  assert.equal(SERVER.get("zones.name_server")?.fallback, undefined)
})

test("rulesOf counts the entries of a list and the characters of a text", () => {
  assert.deepEqual(SERVER.get("rebind_nat64"), { restart: false, most: 4, initial: [] })
  assert.deepEqual(NODE.get("name"), { restart: false, least: 1, most: 63 })
})

// The window of the rate limits is 1 to 60 minutes, 1 by default, and the
// network of a client is a text of two lengths, 24/56 by default. The server
// checks the lengths, so the form takes no limit of a text.
test("rulesOf gives the window and the network of the rate limits from the schema", () => {
  assert.deepEqual(SERVER.get("rate_window_minutes"), { restart: false, least: 1, most: 60, fallback: 1, initial: 1 })
  assert.deepEqual(SERVER.get("rate_prefix"), { restart: false, fallback: "24/56", initial: "24/56" })
})

test("rulesOf keeps the default of any type as initial, and none where there is none", () => {
  assert.deepEqual(NODE.get("listen")?.initial, ["127.0.0.1:5300"])
  assert.equal(SERVER.get("hedge")?.initial, true)
  assert.equal(NODE.get("name")?.initial, undefined)
  assert.equal(SERVER.get("zones.name_server")?.initial, undefined)
})

// The six DNS listen lists carry x-restart: a change of the device of an
// address that serves waits for a restart. The check names a list in
// waits_for_restart only where its change waits.
test("rulesOf marks x-restart, and keeps no list as a default", () => {
  const restart = [...NODE].filter(([, rules]) => rules.restart).map(([key]) => key)
  assert.deepEqual(restart.sort(), [
    "clock_grace_minutes",
    "http3_listen",
    "http_listen",
    "https_listen",
    "listen",
    "metrics_listen",
    "quic_listen",
    "telemetry_memory_mib",
    "telemetry_storage",
    "tls_listen",
    "udp_workers",
  ])
  assert.deepEqual(NODE.get("listen"), { restart: true, least: 1, initial: ["127.0.0.1:5300"] })
  for (const key of ["acme_http_listen", "console_listen", "api_listen"]) {
    assert.equal(NODE.get(key)?.restart, false, key)
  }
  assert.equal(NODE.get("allow_recursion")?.fallback, undefined)
  // In server.toml, only the time and the room of the query log and of its hourly counts wait
  // for a restart.
  assert.deepEqual(
    [...SERVER].filter(([, rules]) => rules.restart).map(([key]) => key),
    ["retention_days", "retention_mib", "stats_retention_days"],
  )
  assert.deepEqual(SERVER.get("retention_mib"), {
    restart: true,
    least: 64,
    most: 262144,
    fallback: 1024,
    initial: 1024,
  })
})

// The server marks both settings of the query log store for a restart.
// The check names telemetry_memory_mib in waits_for_restart only where
// the start and the revision both ask for memory, so the mark of the
// schema is the most that the form can say.
test("from the fixture, the place and the room of the query log both have the restart mark", () => {
  assert.deepEqual(NODE.get("telemetry_storage"), {
    restart: true,
    choices: ["disk", "memory"],
    fallback: "disk",
    initial: "disk",
  })
  assert.deepEqual(NODE.get("telemetry_memory_mib"), {
    restart: true,
    least: 128,
    most: 4096,
    fallback: 256,
    initial: 256,
  })
})

test("each choice field of the table has closed words in the schema", () => {
  for (const entry of FIELDS.filter((item) => item.kind === "choice")) {
    assert.ok((BOOKS[entry.file].get(entry.key)?.choices?.length ?? 0) > 1, entry.key)
  }
})

// The six gates of blocking.toml have no default in the schema, and their
// help gives it. zones.ns_ttl has no default either: without it, a new NS
// set takes zones.default_ttl. A field with `inherits` takes the value of its
// other field, so it has no default of its own and keeps its limits. The two
// UDP buffers of node.toml have no default either: without them, each socket
// keeps the size that the kernel gives.
test("each default of a whole field is a whole number within its limits", () => {
  for (const entry of FIELDS.filter((item) => item.kind === "whole")) {
    const rules = BOOKS[entry.file].get(entry.key)
    assert.ok(rules, entry.key)
    const { least, most, fallback } = rules
    if (entry.file === "blocking" && (GATES as readonly string[]).includes(entry.key)) {
      assert.equal(fallback, undefined, entry.key)
      continue
    }
    if (entry.key === "zones.ns_ttl") {
      assert.deepEqual(rules, { restart: false, least: 0, most: 2147483647 })
      continue
    }
    if (entry.key === "udp_receive_buffer_kib" || entry.key === "udp_send_buffer_kib") {
      assert.deepEqual(rules, { restart: false, least: 64, most: 65536 }, entry.key)
      continue
    }
    // The help of the field names its range and its default, because the schema does not. A schema
    // that gives them fails here, and unsaidDefault of the field then goes.
    if (entry.unsaidDefault === true) {
      assert.deepEqual([entry.key, rules], ["audit.keep_days", { restart: false, least: 0 }])
      continue
    }
    if (entry.inherits !== undefined) {
      assert.equal(fallback, undefined, entry.key)
      assert.equal(Object.hasOwn(rules, "initial"), false, entry.key)
      assert.ok(least !== undefined && most !== undefined, entry.key)
      continue
    }
    assert.ok(Number.isInteger(fallback), entry.key)
    if (typeof fallback !== "number") continue
    if (least !== undefined) assert.ok(fallback >= least, entry.key)
    if (most !== undefined) assert.ok(fallback <= most, entry.key)
  }
})

test("rulesOf of a document with no settings schemas gives no rules", () => {
  assert.equal(rulesOf({}, "server").size, 0)
  const broken: OpenApiDocument = { components: { schemas: { NodePatch: { properties: { listen: "x" } } } } }
  assert.equal(rulesOf(broken, "node").size, 0)
})

test("withRules puts the rules on the field", () => {
  assert.deepEqual(withRules(field("udp_workers"), NODE), {
    ...field("udp_workers"),
    restart: true,
    least: 0,
    most: 256,
    fallback: 0,
    initial: 0,
    ruled: true,
  })
})

test("withRules keeps a field with no rules as it is", () => {
  assert.equal(withRules(field("udp_workers"), NO_RULES), field("udp_workers"))
})

test("withRules makes a choice a text field when the document gave no rules", () => {
  assert.equal(withRules(field("log_format"), NO_RULES).kind, "text")
  assert.equal(withRules(field("log_format"), NODE).kind, "choice")
})

test("withRules makes a choice with no closed words a text field", () => {
  const book = new Map([["log_format", { restart: false }]])
  assert.equal(withRules(field("log_format"), book).kind, "text")
})

// outbound_proxy_for is an array whose items have closed words.
// items.enum gives the choices
// in the order of the server, and the default of the read schema stays a list.
test("items.enum of an array gives the choices of a set, in the order of the server", () => {
  assert.deepEqual(NODE.get("outbound_proxy_for"), {
    restart: false,
    most: 4,
    initial: ["blocklists", "acme", "updates"],
    choices: ["blocklists", "acme", "updates", "forwarders"],
  })
  const ruled = withRules(field("outbound_proxy_for"), NODE)
  assert.equal(ruled.kind, "set")
  assert.deepEqual(ruled.choices, ["blocklists", "acme", "updates", "forwarders"])
})

test("an array with no items.enum gives no choices, and a list stays a list", () => {
  assert.equal(NODE.get("outbound_proxy_bypass")?.choices, undefined)
  assert.equal(withRules(field("outbound_proxy_bypass"), NODE).kind, "list")
  const spec: OpenApiDocument = {
    components: {
      schemas: {
        NodePatch: { properties: { outbound_proxy_for: { type: ["array", "null"], items: { enum: [1, null] } } } },
      },
    },
  }
  assert.equal(rulesOf(spec, "node").get("outbound_proxy_for")?.choices, undefined)
})

test("with no items.enum, a set becomes a list, one word on each line", () => {
  assert.equal(withRules(field("outbound_proxy_for"), NO_RULES).kind, "list")
  const book = new Map([["outbound_proxy_for", { restart: false, most: 4 }]])
  const ruled = withRules(field("outbound_proxy_for"), book)
  assert.equal(ruled.kind, "list")
  assert.equal(ruled.most, 4)
  assert.equal(ruled.ruled, true)
})

test("none of the four settings of the outbound proxy waits for a restart", () => {
  for (const key of ["outbound_proxy", "outbound_proxy_for", "outbound_proxy_bypass", "outbound_proxy_user"]) {
    assert.equal(NODE.get(key)?.restart, false, key)
  }
})

// The server counts the user of the proxy in bytes (x-max-bytes), so
// its limits say bytes and never characters.
test("x-max-bytes makes the length of a text count bytes", () => {
  assert.deepEqual(NODE.get("outbound_proxy_user"), { restart: false, least: 1, most: 255, bytes: true })
  assert.equal(NODE.get("outbound_proxy")?.bytes, undefined)
})
