import assert from "node:assert/strict"
import { test } from "node:test"

import {
  ednsFacts,
  ednsShown,
  headerFacts,
  outcomeOf,
  sectionsOf,
  stopsOf,
  transportWord,
} from "../../../features/dns-client/reply.ts"
import type { DnsClientAttempt, DnsClientMessage, DnsClientReply } from "../../../lib/api/dns-client.ts"
import { laterWord } from "../../helpers.ts"

const NO_FLAGS = { qr: false, aa: false, tc: false, rd: false, ra: false, ad: false, cd: false }

const MESSAGE: DnsClientMessage = {
  id: 4660,
  opcode: "QUERY",
  rcode: "NOERROR",
  flags: { ...NO_FLAGS, qr: true, rd: true, ra: true },
  counts: { question: 1, answer: 1, authority: 0, additional: 1 },
  question: [{ name: "example.com.", class: "IN", type: "A" }],
  answer: [{ owner: "example.com.", ttl: 300, class: "IN", type: "A", data: "192.0.2.1", zone_line: "x" }],
  authority: [],
  additional: [],
}

const UDP: DnsClientAttempt = { transport: "udp", outcome: "answered", elapsed_us: 23_400 }

function reply(change: Partial<DnsClientReply> = {}): DnsClientReply {
  return {
    server: { address: "192.0.2.53", port: 53, resolved: [] },
    outcome: "answered",
    attempts: [UDP],
    message: MESSAGE,
    ...change,
  }
}

const keyOf = (phrase: { key: string }) => phrase.key

test("an answer gives its time and its response code, and no help", () => {
  assert.deepEqual(outcomeOf(reply(), "en"), {
    title: { key: "dnsClient.outcome.answered", values: { time: "23 ms" } },
    help: null,
    words: null,
    failed: false,
    code: "NOERROR",
  })
})

test("the time of the query is the time of its last attempt", () => {
  const two = reply({
    attempts: [
      { ...UDP, elapsed_us: 1000 },
      { transport: "tcp", outcome: "answered", elapsed_us: 5000 },
    ],
  })
  assert.deepEqual(outcomeOf(two, "en").title.values, { time: "5 ms" })
})

test("each other outcome gives its title and its help, and the words of the server", () => {
  for (const outcome of [
    "timeout",
    "unreachable",
    "refused",
    "tls",
    "http",
    "malformed",
    "local",
    "unresolved",
    "too-large",
  ]) {
    const line = outcomeOf(reply({ outcome: laterWord(outcome), problem: "the words", message: undefined }), "en")
    assert.deepEqual(line, {
      title: { key: `dnsClient.outcome.${outcome}.title`, values: {} },
      help: { key: `dnsClient.outcome.${outcome}.help`, values: {} },
      words: "the words",
      failed: true,
      code: null,
    })
  }
})

test("a reply that is too large keeps the code of its header", () => {
  assert.equal(outcomeOf(reply({ outcome: "too-large" }), "en").code, "NOERROR")
})

test("an outcome of a later server gives the word as it came, with no help", () => {
  const line = outcomeOf(reply({ outcome: laterWord("filtered") }), "en")
  assert.deepEqual(
    [line.title, line.help, line.failed],
    [{ key: "dnsClient.outcome.other", values: { outcome: "filtered" } }, null, true],
  )
})

test("the stop of a server named by its address says what was asked", () => {
  const [server] = stopsOf(reply(), "en")
  assert.deepEqual(server, {
    label: { key: "dnsClient.stop.server", values: {} },
    transport: null,
    stop: { key: "dnsClient.target.asked", values: { address: "192.0.2.53", port: 53 }, details: [] },
    color: null,
  })
})

test("the stop of a host name gives the lookup, then the address, the certificate and the path", () => {
  const server = {
    address: "192.0.2.53",
    port: 443,
    host_name: "dns.example",
    resolved: ["192.0.2.53", "2001:db8::53", "192.0.2.54"],
    certificate_name: "dns.example",
    path: "/dns-query",
  }
  const [stop] = stopsOf(reply({ server }), "en")
  assert.deepEqual(stop?.stop, {
    key: "dnsClient.target.lookedUp",
    values: { name: "dns.example", address: "192.0.2.53, 2001:db8::53, and 192.0.2.54" },
    details: [
      { key: "dnsClient.target.asked", values: { address: "192.0.2.53", port: 443 } },
      { key: "dnsClient.target.certificate", values: { name: "dns.example" } },
      { key: "dnsClient.target.path", values: { path: "/dns-query" } },
    ],
  })
})

test("a host name with no address and no query ends the path at the server, in crimson", () => {
  const unresolved = reply({
    server: { port: 853, host_name: "dns.example", resolved: [] },
    outcome: "unresolved",
    attempts: [],
    message: undefined,
  })
  const stops = stopsOf(unresolved, "en")
  assert.deepEqual(
    stops.map((each) => [keyOf(each.label), keyOf(each.stop), each.color]),
    [
      ["dnsClient.stop.server", "dnsClient.target.noAddress", "crimson"],
      ["dnsClient.stop.reply", "dnsClient.reply.none", "crimson"],
    ],
  )
  assert.deepEqual(stops[0]?.stop.details, [{ key: "dnsClient.target.notAsked", values: {} }])
})

test("a query that a UDP reply cut short has two attempts, and the first says so", () => {
  const stops = stopsOf(
    reply({
      attempts: [
        { ...UDP, size: 512 },
        { transport: "tcp", outcome: "answered", elapsed_us: 9000 },
      ],
    }),
    "en",
  )
  assert.deepEqual(
    stops.map((each) => [keyOf(each.label), each.label.values, each.transport && keyOf(each.transport)]),
    [
      ["dnsClient.stop.server", {}, null],
      ["dnsClient.stop.attempt", { place: 1 }, "dnsClient.transports.udp"],
      ["dnsClient.stop.attempt", { place: 2 }, "dnsClient.transports.tcp"],
      ["dnsClient.stop.reply", {}, null],
    ],
  )
  assert.deepEqual(stops[1]?.stop.details.map(keyOf), ["dnsClient.attempt.size", "dnsClient.attempt.cutShort"])
  assert.deepEqual(stops[2]?.stop.details, [])
})

test("an attempt gives each fact that it holds, in order, and its problem last", () => {
  const full: DnsClientAttempt = {
    transport: "https",
    outcome: "http",
    elapsed_us: 3_000_000,
    handshake_us: 12_100,
    size: 2048,
    status: 403,
    content_type: "text/html",
    age: 30,
    dropped_datagrams: 1,
    problem: "the status is 403",
  }
  const [, stop] = stopsOf(reply({ outcome: "http", attempts: [full], message: undefined }), "en")
  assert.deepEqual(stop?.stop.key, "dnsClient.attempt.outcome.http")
  assert.deepEqual(stop?.stop.values, { time: "3.0 s" })
  assert.deepEqual(stop?.stop.details, [
    { key: "dnsClient.attempt.handshake", values: { time: "12 ms" } },
    { key: "dnsClient.attempt.size", values: { count: 2048 } },
    { key: "dnsClient.attempt.status", values: { status: 403 } },
    { key: "dnsClient.attempt.contentType", values: { type: "text/html" } },
    { key: "dnsClient.attempt.age", values: { count: 30 } },
    { key: "dnsClient.attempt.dropped", values: { count: 1 } },
    { key: "dnsClient.serverWords", values: { words: "the status is 403" } },
  ])
  assert.equal(stop?.color, "crimson")
})

test("an attempt with no optional fact has no line under it, and an answered one keeps the neutral dot", () => {
  const [, stop] = stopsOf(reply(), "en")
  assert.deepEqual([stop?.stop.details, stop?.color], [[], null])
})

test("an attempt outcome and a transport of a later server give their words as they came", () => {
  const later: DnsClientAttempt = { transport: laterWord("doh4"), outcome: laterWord("lost"), elapsed_us: 100 }
  const [, stop] = stopsOf(reply({ attempts: [later] }), "en")
  assert.deepEqual(stop?.stop.key, "dnsClient.attempt.outcome.other")
  assert.deepEqual(stop?.stop.values, { outcome: "lost", time: "0.1 ms" })
  assert.deepEqual(stop?.transport, { key: "dnsClient.transports.other", values: { transport: "doh4" } })
  assert.equal(stop?.color, "crimson")
})

test("the reply stop gives the code with its description, in pine for an answer and crimson for the rest", () => {
  const answered = stopsOf(reply(), "en").at(-1)
  assert.deepEqual(answered, {
    label: { key: "dnsClient.stop.reply", values: {} },
    transport: null,
    stop: {
      key: "dnsClient.reply.code",
      values: { code: "NOERROR" },
      details: [{ key: "queries.path.rcodeInfo.NOERROR", values: {} }],
    },
    color: "pine",
  })
  const servfail = stopsOf(reply({ message: { ...MESSAGE, rcode: "SERVFAIL" } }), "en").at(-1)
  assert.equal(servfail?.color, "pine")
  const unknown = stopsOf(reply({ message: { ...MESSAGE, rcode: "RCODE23" } }), "en").at(-1)
  assert.deepEqual(unknown?.stop.details, [])
  const timeout = stopsOf(reply({ outcome: "timeout", message: undefined }), "en").at(-1)
  assert.deepEqual([timeout?.stop.key, timeout?.color], ["dnsClient.reply.none", "crimson"])
})

test("the header gives each flag that is set, in order, with its description", () => {
  const facts = headerFacts(MESSAGE)
  assert.deepEqual(
    [facts.id, facts.opcode, facts.rcode, facts.rcodeInfo],
    [4660, "QUERY", "NOERROR", "queries.path.rcodeInfo.NOERROR"],
  )
  assert.deepEqual(facts.flags, [
    { code: "QR", info: "dnsClient.flags.qr" },
    { code: "RD", info: "dnsClient.flags.rd" },
    { code: "RA", info: "dnsClient.flags.ra" },
  ])
  const all = headerFacts({
    ...MESSAGE,
    flags: { qr: true, aa: true, tc: true, rd: true, ra: true, ad: true, cd: true },
  })
  assert.deepEqual(
    all.flags.map((flag) => flag.code),
    ["QR", "AA", "TC", "RD", "RA", "AD", "CD"],
  )
  assert.deepEqual(headerFacts({ ...MESSAGE, flags: NO_FLAGS }).flags, [])
})

test("the opcode of a name has the key of its description, and an opcode with no name has none", () => {
  for (const opcode of ["QUERY", "IQUERY", "STATUS", "NOTIFY", "UPDATE"]) {
    assert.equal(headerFacts({ ...MESSAGE, opcode }).opcodeInfo, `dnsClient.opcodes.${opcode}`)
  }
  assert.equal(headerFacts({ ...MESSAGE, opcode: "OPCODE7" }).opcodeInfo, null)
})

test("EDNS shows its facts, says where the reply has no OPT record, and where it is too large to show it", () => {
  const edns = { version: 0, payload_size: 1232, dnssec_ok: false, extended_errors: [], options: [] }
  const answered = reply({ message: { ...MESSAGE, edns } })
  assert.equal(ednsShown(answered, { ...MESSAGE, edns }).kind, "facts")
  assert.deepEqual(ednsShown(answered, { ...MESSAGE, edns: undefined }), {
    kind: "line",
    line: { key: "dnsClient.edns.none", values: {} },
  })
  const big = { ...MESSAGE, question: [], answer: [], authority: [], additional: [], edns: undefined }
  assert.deepEqual(ednsShown(reply({ outcome: "too-large", message: big }), big), {
    kind: "line",
    line: { key: "dnsClient.edns.tooLarge", values: {} },
  })
})

test("Additional says that the header counts the OPT record, where its count differs from its records by it", () => {
  const edns = { version: 0, payload_size: 1232, dnssec_ok: false, extended_errors: [], options: [] }
  const note = (message: DnsClientMessage) => sectionsOf(reply({ message })).sections.at(-1)?.note ?? null
  const counted = { ...MESSAGE, edns, additional: [], counts: { ...MESSAGE.counts, additional: 1 } }
  assert.deepEqual(note(counted), { key: "dnsClient.sections.optCounted", values: {} })
  assert.equal(note({ ...counted, edns: undefined }), null)
  assert.equal(note({ ...counted, counts: { ...MESSAGE.counts, additional: 0 } }), null)
  assert.equal(note({ ...counted, counts: { ...MESSAGE.counts, additional: 3 } }), null)
  for (const section of sectionsOf(reply({ message: counted })).sections.slice(0, 3)) assert.equal(section.note, null)
})

test("the header gives the four counts with their labels", () => {
  assert.deepEqual(
    headerFacts(MESSAGE).counts.map((count) => [keyOf(count.label), count.count]),
    [
      ["dnsClient.sections.question", 1],
      ["dnsClient.sections.answer", 1],
      ["dnsClient.sections.authority", 0],
      ["dnsClient.sections.additional", 1],
    ],
  )
})

test("EDNS gives its facts, each extended error with a name, with none and with an empty one, and each option", () => {
  assert.equal(ednsFacts(undefined), null)
  assert.equal(ednsFacts(null), null)
  const facts = ednsFacts({
    version: 0,
    payload_size: 1232,
    dnssec_ok: true,
    extended_errors: [
      { code: 18, name: "Prohibited", text: "" },
      { code: 77, text: "a reason" },
      { code: 5, name: "", text: "" },
    ],
    options: [
      { code: 10, length: 1 },
      { code: 8, length: 7 },
      { code: 12, length: 3 },
      { code: 65001, length: 4 },
    ],
  })
  assert.deepEqual(facts, {
    version: 0,
    payloadSize: 1232,
    dnssecOk: { key: "dnsClient.edns.set", values: {} },
    errors: [
      { line: { key: "dnsClient.edns.error", values: { code: 18, name: "Prohibited" } }, text: null },
      {
        line: { key: "dnsClient.edns.errorUnknown", values: { code: 77 } },
        text: "a reason",
      },
      { line: { key: "dnsClient.edns.errorUnknown", values: { code: 5 } }, text: null },
    ],
    options: [
      { key: "dnsClient.edns.cookie", values: { code: 10, count: 1 } },
      { key: "dnsClient.edns.clientSubnet", values: { code: 8, count: 7 } },
      { key: "dnsClient.edns.padding", values: { code: 12, count: 3 } },
      { key: "dnsClient.edns.option", values: { code: 65001, count: 4 } },
    ],
  })
  const plain = ednsFacts({ version: 0, payload_size: 512, dnssec_ok: false, extended_errors: [], options: [] })
  assert.deepEqual(plain?.dnssecOk, { key: "dnsClient.edns.notSet", values: {} })
})

test("the sections come in their order, with the question as a line with no TTL and no data", () => {
  const { tooLarge, sections } = sectionsOf(reply())
  assert.equal(tooLarge, false)
  assert.deepEqual(
    sections.map((each) => [keyOf(each.title), each.rows.length]),
    [
      ["dnsClient.sections.question", 1],
      ["dnsClient.sections.answer", 1],
      ["dnsClient.sections.authority", 0],
      ["dnsClient.sections.additional", 0],
    ],
  )
  assert.deepEqual(sections[0]?.rows, [
    { parts: { owner: "example.com.", ttl: "", type: "A", data: "" }, wireTtl: null },
  ])
  assert.deepEqual(sections[1]?.rows, [
    { parts: { owner: "example.com.", ttl: "300", type: "A", data: "192.0.2.1" }, wireTtl: null },
  ])
})

test("a record of class CH puts the class before the type, and a record keeps its wire TTL", () => {
  const message: DnsClientMessage = {
    ...MESSAGE,
    question: [{ name: "id.server.", class: "CH", type: "TXT" }],
    answer: [{ owner: "id.server.", ttl: 0, class: "CH", type: "TXT", data: '"ns1"', wire_ttl: 2_147_483_648 }],
  }
  const { sections } = sectionsOf(reply({ message }))
  assert.equal(sections[0]?.rows[0]?.parts.type, "CH TXT")
  assert.deepEqual(sections[1]?.rows[0], {
    parts: { owner: "id.server.", ttl: "0", type: "CH TXT", data: '"ns1"' },
    wireTtl: 2_147_483_648,
  })
})

test("a reply that is too large, and a reply with no message, give no section", () => {
  assert.deepEqual(sectionsOf(reply({ outcome: "too-large" })), { tooLarge: true, sections: [] })
  assert.deepEqual(sectionsOf(reply({ outcome: "timeout", message: undefined })), { tooLarge: false, sections: [] })
})

test("transportWord gives the words of each transport", () => {
  for (const transport of ["udp", "tcp", "tls", "https", "h3", "quic"]) {
    assert.deepEqual(transportWord(transport), { key: `dnsClient.transports.${transport}`, values: {} })
  }
})

test("the size of a reply is its exact count of bytes, also under 1 kB", () => {
  for (const size of [1, 45, 512]) {
    const [, stop] = stopsOf(reply({ attempts: [{ ...UDP, size }] }), "en")
    assert.deepEqual(stop?.stop.details, [{ key: "dnsClient.attempt.size", values: { count: size } }])
  }
})

test("an Age of one second gives the count to its plural", () => {
  const [, stop] = stopsOf(reply({ attempts: [{ ...UDP, age: 1 }] }), "en")
  assert.deepEqual(stop?.stop.details, [{ key: "dnsClient.attempt.age", values: { count: 1 } }])
})

test("a host name with no address names the host alone where the query did not end unresolved", () => {
  for (const outcome of ["timeout", "local"] as const) {
    const [stop] = stopsOf(
      reply({
        server: { port: 853, host_name: "dns.example", resolved: [] },
        outcome,
        attempts: [],
        message: undefined,
      }),
      "en",
    )
    assert.deepEqual(
      [stop?.stop.key, stop?.stop.values, stop?.color],
      ["dnsClient.target.host", { name: "dns.example" }, "crimson"],
    )
  }
})

test("each text of the other server or of the path shows its hidden characters as escapes", () => {
  const hidden = "a\u202Eb\nc\u0000"
  const shown = "a\\u{202E}b\\u{A}c\\u{0}"
  const asked = reply({
    server: { address: "192.0.2.53", port: 443, resolved: [], path: `/q${hidden}` },
    outcome: "http",
    problem: hidden,
    attempts: [{ transport: "https", outcome: "http", elapsed_us: 10, content_type: hidden, problem: hidden }],
    message: undefined,
  })
  assert.equal(outcomeOf(asked, "en").words, shown)
  const [server, attempt] = stopsOf(asked, "en")
  assert.deepEqual(server?.stop.details, [{ key: "dnsClient.target.path", values: { path: `/q${shown}` } }])
  assert.deepEqual(attempt?.stop.details, [
    { key: "dnsClient.attempt.contentType", values: { type: shown } },
    { key: "dnsClient.serverWords", values: { words: shown } },
  ])
  const edns = ednsFacts({
    version: 0,
    payload_size: 1232,
    dnssec_ok: false,
    extended_errors: [{ code: 18, name: "Prohibited", text: hidden }],
    options: [],
  })
  assert.equal(edns?.errors[0]?.text, shown)
})
