import assert from "node:assert/strict"
import { test } from "node:test"

import {
  type AskFields,
  changedOptions,
  fieldOf,
  FORM_ORDER,
  firstError,
  NEW_FIELDS,
  opensOptions,
  PAYLOAD_SIZE_DEFAULT,
  queryOf,
  SETTING_FIELDS,
  TIMEOUT_DEFAULT_MS,
  TRANSPORT_CHOICES,
} from "../../../features/dns-client/ask.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import { readFixture } from "../../helpers.ts"

const fields = (change: Partial<AskFields> = {}): AskFields => ({
  ...NEW_FIELDS,
  server: "192.0.2.53",
  name: "example.com",
  ...change,
})

const SWITCHES = { recursion: true, checking_disabled: false, edns: true, tcp_after_truncation: true, dnssec: false }

test("the fields as the page opens give the server, the name and the four switches", () => {
  assert.deepEqual(queryOf(fields()), { ok: true, query: { server: "192.0.2.53", name: "example.com", ...SWITCHES } })
})

test("an empty server and an empty name give their errors and no body", () => {
  assert.deepEqual(queryOf(fields({ server: "  ", name: "" })), {
    ok: false,
    errors: {
      server: { key: "dnsClient.serverMissing", values: {} },
      name: { key: "dnsClient.nameMissing", values: {} },
    },
  })
})

test("an ASCII name goes trimmed and in the case that the user typed, and the server checks it", () => {
  for (const [typed, sent] of [
    [" ExAmple.COM ", "ExAmple.COM"],
    ["a b.example", "a b.example"],
    ["_dmarc.example.", "_dmarc.example."],
  ]) {
    const check = queryOf(fields({ name: typed }))
    assert.ok(check.ok, typed)
    assert.equal(check.query.name, sent)
  }
})

test("a name outside ASCII that has no A-label gives its error", () => {
  const check = queryOf(fields({ name: "bü cher.example" }))
  assert.deepEqual(check, { ok: false, errors: { name: { key: "dnsClient.nameInvalid", values: {} } } })
})

test("a Unicode name goes as its A-label, and the server goes trimmed", () => {
  const check = queryOf(fields({ server: " tls://dns.example (192.0.2.53) ", name: "bücher.example" }))
  assert.ok(check.ok)
  assert.equal(check.query.name, "xn--bcher-kva.example")
  assert.equal(check.query.server, "tls://dns.example (192.0.2.53)")
})

test("From the server sends no transport, and each other choice sends its word", () => {
  const auto = queryOf(fields())
  assert.ok(auto.ok)
  assert.equal("transport" in auto.query, false)
  for (const transport of ["udp", "tcp", "tls", "https", "h3", "quic"] as const) {
    const check = queryOf(fields({ transport }))
    assert.ok(check.ok)
    assert.equal(check.query.transport, transport)
  }
})

test("an empty type, payload size and time send nothing, and typed ones go", () => {
  const empty = queryOf(fields())
  assert.ok(empty.ok)
  for (const key of ["type", "class", "payload_size", "timeout_ms"]) assert.equal(key in empty.query, false, key)
  const typed = queryOf(fields({ type: " MX ", class: "CH", payloadSize: "4096", timeout: " 500 " }))
  assert.ok(typed.ok)
  assert.equal(typed.query.type, "MX")
  assert.equal(typed.query.class, "CH")
  assert.equal(typed.query.payload_size, 4096)
  assert.equal(typed.query.timeout_ms, 500)
})

test("a payload size or a time that is not a whole number gives its error", () => {
  for (const text of ["12.5", "-1", "1e3", "abc", "99999999999999999999"]) {
    assert.deepEqual(queryOf(fields({ payloadSize: text, timeout: text })), {
      ok: false,
      errors: {
        payloadSize: { key: "dnsClient.wholeNumber", values: {} },
        timeout: { key: "dnsClient.wholeNumber", values: {} },
      },
    })
  }
})

test("with EDNS off, the body has no dnssec and no payload size, and a hidden payload size is not checked", () => {
  const check = queryOf(fields({ edns: false, dnssec: true, payloadSize: "nope" }))
  assert.ok(check.ok)
  assert.equal(check.query.edns, false)
  assert.equal("dnssec" in check.query, false)
  assert.equal("payload_size" in check.query, false)
})

test("RD, CD, EDNS and the switch of TCP after a cut reply always go with their values, and DO with EDNS", () => {
  const check = queryOf(fields({ recursion: false, dnssec: true, checkingDisabled: true, tcpAfterTruncation: false }))
  assert.ok(check.ok)
  assert.deepEqual(
    [check.query.recursion, check.query.dnssec, check.query.checking_disabled, check.query.tcp_after_truncation],
    [false, true, true, false],
  )
})

const refusal = (type: string, setting?: string, status = 422): Problem => ({
  type,
  title: "Refused",
  status,
  detail: "words",
  ...(setting === undefined ? {} : { setting }),
})

test("fieldOf gives the field of each setting that the server names", () => {
  const settings = {
    server: "server",
    transport: "transport",
    name: "name",
    type: "type",
    class: "class",
    dnssec: "dnssec",
    payload_size: "payloadSize",
    timeout_ms: "timeout",
  }
  for (const [setting, field] of Object.entries(settings)) {
    assert.equal(fieldOf(refusal("/problems/unusable-query", setting)), field, setting)
  }
  assert.equal(fieldOf(refusal("/problems/target-refused", "server")), "server")
})

test("fieldOf gives null for a setting that the form does not have, and for other problems", () => {
  assert.equal(fieldOf(refusal("/problems/unusable-query", "later_field")), null)
  assert.equal(fieldOf(refusal("/problems/unusable-query")), null)
  assert.equal(fieldOf(refusal("/problems/unreadable-body", "name")), null)
  assert.equal(fieldOf(refusal("/problems/unusable-query", "name", 400)), null)
})

// The schema of the body in the OpenAPI document of the server.
function querySchema(): { properties: Record<string, unknown> } {
  const schema = readFixture().components?.schemas?.DnsClientQuery as
    { properties?: Record<string, unknown> } | undefined
  assert.ok(schema?.properties, "the fixture has no DnsClientQuery")
  return { properties: schema.properties }
}

test("queryOf can send each field of DnsClientQuery, and no other", () => {
  const check = queryOf(
    fields({ transport: "tls", type: "MX", class: "CH", dnssec: true, payloadSize: "1232", timeout: "3000" }),
  )
  assert.ok(check.ok)
  assert.deepEqual(Object.keys(check.query).toSorted(), Object.keys(querySchema().properties).toSorted())
})

test("each setting that fieldOf knows is a field of DnsClientQuery", () => {
  const properties = Object.keys(querySchema().properties)
  for (const setting of Object.keys(SETTING_FIELDS)) assert.ok(properties.includes(setting), setting)
})

test("the transports of the field are those of DnsClientTransport", () => {
  const schema = readFixture().components?.schemas?.DnsClientTransport as { enum?: string[] } | undefined
  assert.ok(schema?.enum, "the fixture has no DnsClientTransport")
  assert.deepEqual(TRANSPORT_CHOICES.filter((choice) => choice !== "auto").toSorted(), schema.enum.toSorted())
})

test("an error of a field under Options opens Options, and an error of another field does not", () => {
  for (const field of ["class", "dnssec", "payloadSize", "timeout"] as const) {
    assert.equal(opensOptions({ [field]: "words" }), true, field)
  }
  for (const field of ["server", "transport", "name", "type"] as const) {
    assert.equal(opensOptions({ [field]: "words" }), false, field)
  }
  assert.equal(opensOptions({}), false)
  assert.equal(opensOptions({ server: "words", timeout: { key: "dnsClient.wholeNumber", values: {} } }), true)
})

// docs/07-parity/04-tools.md, "The form of the DNS client": the button "Options" gives the count
// of the options that the query sends with a value other than the default.
test("no option differs from the defaults as the page opens", () => {
  assert.equal(changedOptions(NEW_FIELDS), 0)
  assert.equal(changedOptions(fields()), 0)
})

test("each switch away from its default and a class of CH count once each", () => {
  assert.equal(changedOptions(fields({ recursion: false })), 1)
  assert.equal(changedOptions(fields({ checkingDisabled: true })), 1)
  assert.equal(changedOptions(fields({ dnssec: true })), 1)
  assert.equal(changedOptions(fields({ tcpAfterTruncation: false })), 1)
  assert.equal(changedOptions(fields({ class: "CH" })), 1)
  assert.equal(
    changedOptions(
      fields({ recursion: false, checkingDisabled: true, dnssec: true, tcpAfterTruncation: false, class: "CH" }),
    ),
    5,
  )
})

test("a payload size or a time counts where it is a whole number other than the default", () => {
  assert.equal(changedOptions(fields({ payloadSize: "4096" })), 1)
  assert.equal(changedOptions(fields({ timeout: "500" })), 1)
  assert.equal(changedOptions(fields({ payloadSize: " 512 ", timeout: "5000" })), 2)
})

test("an empty field, the default typed, and text that is no whole number do not count", () => {
  assert.equal(changedOptions(fields({ payloadSize: "1232" })), 0)
  assert.equal(changedOptions(fields({ payloadSize: String(PAYLOAD_SIZE_DEFAULT) })), 0)
  assert.equal(changedOptions(fields({ timeout: "3000" })), 0)
  assert.equal(changedOptions(fields({ timeout: String(TIMEOUT_DEFAULT_MS) })), 0)
  assert.equal(changedOptions(fields({ payloadSize: "abc", timeout: "12.5" })), 0)
  assert.equal(changedOptions(fields({ payloadSize: "  ", timeout: "" })), 0)
})

test("with EDNS off, EDNS counts and the hidden DO bit and payload size do not", () => {
  assert.equal(changedOptions(fields({ edns: false })), 1)
  assert.equal(changedOptions(fields({ edns: false, dnssec: true, payloadSize: "4096" })), 1)
  assert.equal(changedOptions(fields({ edns: false, dnssec: true, payloadSize: "4096", timeout: "500" })), 2)
})

test("a change of the server, the transport, the name or the type is not an option", () => {
  assert.equal(
    changedOptions(
      fields({ server: "tls://dns.quad9.net (9.9.9.9)", transport: "tls", name: "a.example", type: "MX" }),
    ),
    0,
  )
})

// The focus of a refusal of the form goes to the first field on the screen: Name and Server, then
// Transport and Type, then Options.
test("the first error is the first field of the form on the screen", () => {
  assert.equal(firstError({}), null)
  assert.equal(firstError({ server: "s", name: "n" }), "name")
  assert.equal(firstError({ timeout: "t", server: "s" }), "server")
  assert.equal(firstError({ transport: "t", server: "s" }), "server")
  assert.equal(firstError({ type: "t", server: "s" }), "server")
  assert.equal(firstError({ type: "t", transport: "t" }), "transport")
  assert.equal(firstError({ timeout: "t", payloadSize: "p" }), "payloadSize")
  const check = queryOf(fields({ server: "", name: "" }))
  assert.equal(check.ok ? null : firstError(check.errors), "name")
})

test("the order of the form holds each field once", () => {
  assert.deepEqual([...FORM_ORDER].sort(), Object.keys(NEW_FIELDS).sort())
})
