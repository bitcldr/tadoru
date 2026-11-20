import assert from "node:assert/strict"
import { test } from "node:test"

import {
  type AskFields,
  changedOptions,
  fieldOf,
  FORM_ORDER,
  firstError,
  lockedFields,
  NEW_FIELDS,
  opensOptions,
  PAYLOAD_SIZE_DEFAULT,
  queryOf,
  schemeTransport,
  SETTING_FIELDS,
  shownErrors,
  shownTransport,
  TIMEOUT_DEFAULT_MS,
  TRANSPORT_CHOICES,
  transportAfterPick,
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
    assert.ok(check.ok, String(typed))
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

// Task 8h: the options stand in three groups, each in the order of the screen (ADR-086): the
// switches of the question, then "Class"; "Send EDNS", then the DO bit and the payload size under
// it; the switch of TCP, then the time of one attempt.
test("the order of the form follows the groups of Options", () => {
  assert.deepEqual(FORM_ORDER.slice(FORM_ORDER.indexOf("type") + 1), [
    "recursion",
    "checkingDisabled",
    "class",
    "edns",
    "dnssec",
    "payloadSize",
    "tcpAfterTruncation",
    "timeout",
  ])
})

test("the order of the form holds each field once", () => {
  assert.deepEqual([...FORM_ORDER].sort(), Object.keys(NEW_FIELDS).sort())
})

// Task 8f: "Transport" follows the scheme at the start of "Server" (ADR-084). The server reads five
// schemes, in lower case alone (Forwarder::parse of crates/core/src/forwarder.rs).
const SCHEMES = [
  ["tcp://1.1.1.1", "tcp"],
  ["tls://dns.quad9.net (9.9.9.9)", "tls"],
  ["https://cloudflare-dns.com/dns-query (1.1.1.1)", "https"],
  ["quic://dns.example (192.0.2.53)", "quic"],
  ["h3://dns.example/dns-query (192.0.2.53)", "h3"],
] as const

test("schemeTransport gives the transport of each scheme that the server reads", () => {
  for (const [server, transport] of SCHEMES) {
    assert.equal(schemeTransport(server), transport, server)
    // The body is the text after a trim, so a space before the scheme does not hide it.
    assert.equal(schemeTransport(`  ${server}`), transport, server)
    // A scheme alone, as the user types it, already names its transport.
    assert.equal(schemeTransport(`${transport}://`), transport, transport)
  }
})

test("schemeTransport gives null for text with no scheme that the server reads", () => {
  const texts = [
    "",
    "1.1.1.1",
    "192.0.2.53:5353",
    "2606:4700:4700::1111",
    "[2606:4700:4700::1111]:53",
    "dns.google",
    "dns.google:5353",
    // The server refuses these schemes as schemes that it does not know.
    "udp://1.1.1.1",
    "http://dns.example/dns-query (192.0.2.53)",
    "doh://dns.example",
    // One slash, no slash, and a scheme that is not at the start.
    "tcp:/1.1.1.1",
    "tcp:1.1.1.1",
    "tcp//1.1.1.1",
    "x tcp://1.1.1.1",
    "dns.example (tls://192.0.2.53)",
  ]
  for (const text of texts) assert.equal(schemeTransport(text), null, text)
})

test("schemeTransport reads a scheme in lower case alone, as the server does", () => {
  for (const [server] of SCHEMES) {
    const [scheme = "", rest = ""] = server.split("://")
    for (const cased of [scheme.toUpperCase(), scheme.charAt(0).toUpperCase() + scheme.slice(1)]) {
      assert.equal(schemeTransport(`${cased}://${rest}`), null, `${cased}://`)
    }
  }
})

test("queryOf sends no transport beside a scheme, whatever the choice", () => {
  for (const [server] of SCHEMES) {
    for (const transport of TRANSPORT_CHOICES) {
      const check = queryOf(fields({ server, transport }))
      assert.ok(check.ok)
      assert.equal("transport" in check.query, false, `${server} with ${transport}`)
      assert.equal(check.query.server, server)
    }
  }
})

test("a choice comes back in the body when the scheme goes", () => {
  // The user picks TCP for a plain address, then types a scheme, then deletes it again. The fields
  // keep the choice the whole time, and only the body beside the scheme leaves it out.
  const picked = fields({ server: "1.1.1.1", transport: "tcp" })
  const withScheme = { ...picked, server: "tls://one.one.one.one (1.1.1.1)" }
  const withoutScheme = { ...withScheme, server: "1.1.1.1" }
  const sent = (each: AskFields) => {
    const check = queryOf(each)
    assert.ok(check.ok)
    return check.query.transport
  }
  assert.equal(sent(picked), "tcp")
  assert.equal(sent(withScheme), undefined)
  assert.equal(withScheme.transport, "tcp")
  assert.equal(sent(withoutScheme), "tcp")
})

test("queryOf sends the choice beside text whose scheme the server does not read", () => {
  // The server then refuses the scheme under Server, and the choice goes as the user made it.
  for (const server of ["TCP://1.1.1.1", "udp://1.1.1.1", "dns.google"]) {
    const check = queryOf(fields({ server, transport: "tcp" }))
    assert.ok(check.ok)
    assert.equal(check.query.transport, "tcp", server)
  }
})

test("each transport of a scheme is a choice of the field", () => {
  for (const [, transport] of SCHEMES) assert.ok(TRANSPORT_CHOICES.includes(transport), transport)
})

test("shownTransport gives the transport of the scheme over each choice, and else the choice", () => {
  for (const [server, transport] of SCHEMES) {
    for (const choice of TRANSPORT_CHOICES) assert.equal(shownTransport({ server, transport: choice }), transport)
  }
  for (const server of ["1.1.1.1", "dns.google", "TCP://1.1.1.1", "udp://1.1.1.1", ""]) {
    for (const choice of TRANSPORT_CHOICES) assert.equal(shownTransport({ server, transport: choice }), choice)
  }
})

test("a pick keeps the choice for an entry with a scheme, and sets From the server for one with none", () => {
  for (const [server] of SCHEMES) {
    for (const choice of TRANSPORT_CHOICES) assert.equal(transportAfterPick(choice, server), choice, server)
  }
  for (const server of ["1.1.1.1", "2606:4700:4700::1111", "127.0.0.1:5300"]) {
    for (const choice of TRANSPORT_CHOICES) assert.equal(transportAfterPick(choice, server), "auto", server)
  }
})

test("the choice survives a pick of an entry with a scheme, and shows again after an edit to an address", () => {
  // As the form runs it: the input gives the text of the pick, and the pick then sets the choice.
  const pick = (now: AskFields, text: string): AskFields => ({
    ...now,
    server: text,
    transport: transportAfterPick(now.transport, text),
  })
  const typed = fields({ server: "1.1.1.1", transport: "tcp" })
  assert.equal(shownTransport(typed), "tcp")
  const picked = pick(typed, "tls://one.one.one.one (1.1.1.1)")
  assert.equal(shownTransport(picked), "tls")
  const edited = { ...picked, server: "1.1.1.1" }
  assert.equal(shownTransport(edited), "tcp")
  const sent = queryOf(edited)
  assert.ok(sent.ok)
  assert.equal(sent.query.transport, "tcp")
  // A pick of the UDP entry, an address alone, sets From the server.
  assert.equal(shownTransport(pick(edited, "1.1.1.1")), "auto")
})

// Task 8h: while EDNS is off, the DO bit and the payload size stay on the screen, disabled, in
// place of a hide, so no field moves when EDNS changes (ADR-086). "Transport" is locked by a
// scheme of "Server" (ADR-084). The form sends no locked field.
test("lockedFields gives the DO bit and the payload size while EDNS is off, and Transport under a scheme", () => {
  assert.deepEqual([...lockedFields(fields())], [])
  assert.deepEqual([...lockedFields(fields({ edns: false }))].sort(), ["dnssec", "payloadSize"])
  assert.deepEqual([...lockedFields(fields({ server: "tcp://1.1.1.1" }))], ["transport"])
  assert.deepEqual([...lockedFields(fields({ server: " tls://dns.quad9.net", edns: false }))].sort(), [
    "dnssec",
    "payloadSize",
    "transport",
  ])
  // A plain address and a scheme that the server does not read lock nothing.
  assert.deepEqual([...lockedFields(fields({ server: "udp://1.1.1.1" }))], [])
})

// The key of the body of each field that the form can lock.
const BODY_KEYS: Partial<Record<keyof AskFields, string>> = {
  transport: "transport",
  dnssec: "dnssec",
  payloadSize: "payload_size",
}

test("each locked field is a field that queryOf does not send", () => {
  const all = fields({ server: "tcp://1.1.1.1", transport: "udp", edns: false, dnssec: true, payloadSize: "4096" })
  const locked = lockedFields(all)
  assert.equal(locked.size, 3)
  const check = queryOf(all)
  assert.ok(check.ok)
  for (const field of locked) {
    const key = BODY_KEYS[field]
    assert.ok(key !== undefined, `no key of the body for ${field}`)
    assert.equal(Object.hasOwn(check.query, key), false, `${field} goes in the body`)
  }
  // Unlocked, the same values go.
  const open = queryOf(fields({ transport: "udp", dnssec: true, payloadSize: "4096" }))
  assert.ok(open.ok)
  assert.deepEqual([open.query.transport, open.query.dnssec, open.query.payload_size], ["udp", true, 4096])
})

test("lockedFields gives the same set for the same lock, so an effect on it runs only on a change", () => {
  assert.equal(lockedFields(fields({ server: "192.0.2.1" })), lockedFields(fields({ server: "192.0.2.2" })))
  assert.equal(lockedFields(fields({ edns: false })), lockedFields(fields({ edns: false, server: "x" })))
  assert.notEqual(lockedFields(fields({ edns: false })), lockedFields(fields()))
})

test("shownErrors drops the error of a locked field and keeps every other", () => {
  const errors = { payloadSize: "too large", dnssec: "refused", timeout: "too long", transport: "no" }
  assert.deepEqual(shownErrors(errors, fields()), errors)
  assert.deepEqual(shownErrors(errors, fields({ edns: false })), { timeout: "too long", transport: "no" })
  assert.deepEqual(shownErrors(errors, fields({ server: "h3://dns.example" })), {
    payloadSize: "too large",
    dnssec: "refused",
    timeout: "too long",
  })
  // The error shows again when EDNS comes back on, until the next ask: shownErrors keeps no state,
  // and the errors keep the error of the locked field.
  const off = shownErrors(errors, fields({ edns: false }))
  assert.equal(off.payloadSize, undefined)
  assert.equal(errors.payloadSize, "too large")
  assert.equal(shownErrors(errors, fields({ edns: true })).payloadSize, "too large")
  // Text that is no whole number in a locked field gives no error, because queryOf skips it.
  const check = queryOf(fields({ edns: false, payloadSize: "abc" }))
  assert.ok(check.ok)
})
