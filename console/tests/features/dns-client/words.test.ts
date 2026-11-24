// Holds the words of the DNS client to DNS_CLIENT_WORDS, its table of words. Each key of the table
// has its text in common.json, and each key that the helpers of features/dns-client/ can give has a
// text and a row. A scan of the source of the feature holds what the page never keeps.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { NEW_FIELDS, queryOf } from "../../../features/dns-client/ask.ts"
import {
  ednsFacts,
  ednsShown,
  headerFacts,
  outcomeOf,
  sectionsOf,
  stopsOf,
  transportWord,
} from "../../../features/dns-client/reply.ts"
import { DEFAULT_PORTS, localServers, PUBLIC_SERVERS, serverGroups } from "../../../features/dns-client/servers.ts"
import { pickErrors, reasonOf } from "../../../features/dns-client/zone-pick.ts"
import type { DnsClientAttempt, DnsClientReply } from "../../../lib/api/dns-client.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import type { RecordsHanded } from "../../../lib/records-handoff.ts"
import { DNS_CLIENT_WORDS } from "../../fixtures/words/dns-client.ts"
import { english, laterWord, ROOT } from "../../helpers.ts"
import { MESSAGE_KEY, MESSAGE_WORDS } from "./message-words.ts"

// The rows of the section of the DNS client only, so the table of Search lists does not count.
const rows = () => DNS_CLIENT_WORDS

test("each key of the table has the text of the table", () => {
  const table = rows()
  assert.ok(table.length >= 140, `the table gave only ${table.length} rows`)
  for (const [key, text] of table) assert.equal(english(key), text, key)
})

// server-box.tsx builds the keys of a provider, a transport and what a service does from the list
// of known servers. Each such key has its text and its row.
test("each key that the list of Server builds has its text and its row", () => {
  const table = new Map(rows())
  const local = localServers({
    listen: ["127.0.0.1:5300"],
    tls_listen: ["127.0.0.1"],
    https_listen: ["127.0.0.1"],
    http3_listen: ["127.0.0.1"],
    quic_listen: ["127.0.0.1"],
    tls_server_name: "dns.example",
  })
  const groups = serverGroups(local)
  assert.equal(groups.length, PUBLIC_SERVERS.length + 1, "the node gave no group This server")
  const keys = new Set<string>()
  for (const group of groups) {
    keys.add(`dnsClient.servers.${group.provider}`)
    for (const server of group.items) keys.add(`dnsClient.servers.does.${server.does}`)
  }
  for (const transport of Object.keys(DEFAULT_PORTS)) keys.add(`dnsClient.servers.transport.${transport}`)
  for (const key of keys) {
    assert.equal(typeof english(key), "string", `${key} has no text`)
    assert.equal(table.get(key), english(key), `${key} has no row`)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = rows().map(([key]) => key)
  for (const key of keys) assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
})

test("each value of a text of the table is a value that the helpers give", () => {
  const given = new Set([
    "time",
    "outcome",
    "transport",
    "count",
    "name",
    "address",
    "port",
    "path",
    "size",
    "status",
    "type",
    "words",
    "code",
    "text",
    "reason",
    "ttl",
    "place",
    // The label of a field, which the info button names (dnsClient.about).
    "label",
    // The scheme at the start of Server, which sets Transport (dnsClient.transportSet).
    "scheme",
  ])
  for (const [key, text] of rows()) {
    for (const [, value] of text.matchAll(/\{\{(\w+)\}\}/g))
      assert.ok(given.has(value ?? ""), `${key} has {{${value}}}`)
  }
})

const OUTCOMES = [
  "answered",
  "timeout",
  "unreachable",
  "refused",
  "tls",
  "http",
  "malformed",
  "local",
  "unresolved",
  "too-large",
  "later",
]
const TRANSPORTS = ["udp", "tcp", "tls", "https", "h3", "quic", "later"]

function attempt(transport: string, outcome: string): DnsClientAttempt {
  return {
    transport: laterWord(transport),
    outcome: laterWord(outcome),
    elapsed_us: 1500,
    handshake_us: 700,
    size: 512,
    status: 200,
    content_type: "application/dns-message",
    age: 30,
    dropped_datagrams: 2,
    problem: "words of the server",
  }
}

function replies(): DnsClientReply[] {
  return OUTCOMES.flatMap((outcome) =>
    TRANSPORTS.map((transport): DnsClientReply => ({
      server: {
        address: "192.0.2.53",
        port: 853,
        host_name: "dns.example",
        resolved: transport === "later" ? [] : ["192.0.2.53"],
        certificate_name: "dns.example",
        path: "/dns-query",
      },
      outcome: laterWord(outcome),
      problem: "words of the server",
      attempts: [attempt("udp", outcome), attempt(transport, outcome)],
      message: {
        id: 0,
        opcode: "QUERY",
        rcode: transport === "later" ? "RCODE23" : "NOERROR",
        flags: { qr: true, aa: true, tc: true, rd: true, ra: true, ad: true, cd: true },
        counts: { question: 1, answer: 0, authority: 0, additional: 1 },
        question: [{ name: "example.com.", class: "IN", type: "A" }],
        answer: [],
        authority: [],
        additional: [],
        edns: {
          version: 0,
          payload_size: 1232,
          dnssec_ok: transport === "tls",
          extended_errors: [
            { code: 18, name: "Prohibited", text: "no" },
            { code: 99, text: "" },
          ],
          options: [
            { code: 8, length: 7 },
            { code: 10, length: 8 },
            { code: 12, length: 1 },
            { code: 99, length: 2 },
          ],
        },
      },
    })),
  )
}

// Each phrase that the helpers of features/dns-client/ give for the replies above, for the forms
// of a check that fails, and for each transport.
function helperPhrases(): Phrase[] {
  const phrases: Phrase[] = []
  for (const reply of replies()) {
    const outcome = outcomeOf(reply, "en")
    phrases.push(outcome.title)
    if (outcome.help !== null) phrases.push(outcome.help)
    for (const each of stopsOf(reply, "en")) {
      phrases.push(each.label, each.stop, ...each.stop.details)
      if (each.transport !== null) phrases.push(each.transport)
    }
    const { message } = reply
    if (message !== undefined && message !== null) {
      const header = headerFacts(message)
      phrases.push(...header.flags.map((flag) => ({ key: flag.info, values: {} })))
      phrases.push(...header.counts.map((count) => count.label))
      if (header.opcodeInfo !== null) phrases.push({ key: header.opcodeInfo, values: {} })
      const edns = ednsFacts(message.edns)
      assert.ok(edns)
      phrases.push(edns.dnssecOk, ...edns.options)
      for (const error of edns.errors) phrases.push(error.line)
      for (const edns of [message.edns, undefined]) {
        const shown = ednsShown(reply, { ...message, edns })
        if (shown.kind === "line") phrases.push(shown.line)
      }
      for (const opcode of ["QUERY", "IQUERY", "STATUS", "NOTIFY", "UPDATE", "OPCODE7"]) {
        const info = headerFacts({ ...message, opcode }).opcodeInfo
        if (info !== null) phrases.push({ key: info, values: {} })
      }
    }
    for (const section of sectionsOf(reply).sections) {
      phrases.push(section.title, ...(section.note === null ? [] : [section.note]))
    }
  }
  for (const transport of TRANSPORTS) phrases.push(transportWord(transport))
  const checked = queryOf({ ...NEW_FIELDS, name: "bü cher", payloadSize: "x", timeout: "y" })
  assert.ok(!checked.ok)
  for (const error of Object.values(checked.errors)) if (typeof error !== "string") phrases.push(error)
  const missing = queryOf(NEW_FIELDS)
  assert.ok(!missing.ok)
  for (const error of Object.values(missing.errors)) if (typeof error !== "string") phrases.push(error)
  return phrases
}

test("each key that the helpers give has a text and a row", () => {
  const table = new Map(rows())
  for (const key of new Set(helperPhrases().map((phrase) => phrase.key))) {
    // A description of a response code is a word of the query log.
    if (key.startsWith("queries.path.rcodeInfo.")) continue
    // A text with a count has its keys with an ending, such as dnsClient.attempt.dropped_one.
    assert.ok(table.has(key), `the words table has no ${key}`)
    assert.equal(typeof english(key), "string", key)
  }
})

// The view of the message names some words itself, and message.test.tsx holds that it shows each
// of them. The helpers give every other word of the message, so no row of the message is left
// with no use.
test("each row of the message is a word that the view of the message names, or a key that the helpers give", () => {
  const table = new Map(rows())
  for (const key of MESSAGE_WORDS) assert.ok(table.has(key) || table.has(`${key}_one`), `the words table has no ${key}`)
  const given = new Set(helperPhrases().map((phrase) => phrase.key))
  const keys = rows()
    .map(([key]) => key)
    .filter((key) => MESSAGE_KEY.test(key))
  assert.ok(keys.length >= 30, `the table gave only ${keys.length} keys of the message`)
  for (const key of keys) {
    // A text with a count has its form for one in the key that ends in _one, and the code names the
    // key with no ending.
    const named = key.replace(/_one$/, "")
    assert.ok(MESSAGE_WORDS.includes(named) || given.has(named), `neither the view nor the helpers give ${key}`)
  }
})

// The source of each file under features/dns-client/, with no comments, so a word in a comment
// does not count. The walk goes into each folder.
function featureSources(folder = join(ROOT, "features", "dns-client")): [string, string][] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry): [string, string][] => {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) return featureSources(path)
    if (!/\.(ts|tsx)$/.test(entry.name)) return []
    return [[path.slice(ROOT.length + 1), withoutComments(readFileSync(path, "utf8"))]]
  })
}

function withoutComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1")
}

// What the page never keeps: no toast, no log, no storage, no write of the address, and no key of
// the cache. Each pattern has lines that it must catch, so a test shows that the scan can fail.
const REFUSED: { what: string; pattern: RegExp; caught: string[] }[] = [
  { what: "a toast helper", pattern: /lib\/feedback\/toast/, caught: ['import { info } from "@/lib/feedback/toast"'] },
  { what: "sonner", pattern: /\bsonner\b/, caught: ['import { toast } from "sonner"'] },
  { what: "a console call", pattern: /\bconsole\.\w+\(/, caught: ["console.log(reply)", "console.error(problem)"] },
  {
    what: "web storage",
    pattern: /\b(localStorage|sessionStorage|indexedDB)\b/,
    caught: ['localStorage.setItem("server", text)', "sessionStorage.clear()", 'indexedDB.open("x")'],
  },
  { what: "a cookie", pattern: /\bdocument\.cookie\b/, caught: ["document.cookie = text"] },
  { what: "the cache storage", pattern: /\bcaches\.\w+/, caught: ['caches.open("dns")'] },
  { what: "a broadcast channel", pattern: /\bBroadcastChannel\b/, caught: ['new BroadcastChannel("dns")'] },
  {
    what: "a read of the query string",
    pattern: /\b(useSearch|validateSearch)\b/,
    caught: ['useSearch({ from: "/dashboard/tools/dns-client" })', "validateSearch: askSearch"],
  },
  {
    what: "a write of the query string",
    pattern: /\bsearch\s*[:=]|\bhistory\.(pushState|replaceState)\b|\blocation\.(assign|replace|href|search|hash)\b/,
    caught: [
      'navigate({ to: "/tools/dns-client/", search: { server } })',
      "<NavLink to={DNS_CLIENT_PATH} search={{ server }} />",
      'history.pushState(null, "", url)',
      'window.history.replaceState({}, "", url)',
      "location.href = url",
      "location.search = text",
    ],
  },
  { what: "a query key", pattern: /\bqueryKey\b/, caught: ['useQuery({ queryKey: ["dns", server] })'] },
  { what: "a mutation key", pattern: /\bmutationKey\b/, caught: ['useMutation({ mutationKey: ["dns", server] })'] },
]

test("each pattern of the scan catches its lines, and none catches the code of a plain ask", () => {
  for (const { what, pattern, caught } of REFUSED) {
    for (const line of caught) assert.ok(pattern.test(line), `${what} misses: ${line}`)
  }
  const plain = [
    "const ask = useAsk()",
    "ask.mutate(query, { onSettled })",
    "useMutation<DnsClientReply, Problem, DnsClientQuery>({ gcTime: 0, mutationFn })",
    'const page = { to: "/zones/$id/", params: { id } }',
  ]
  for (const line of plain) {
    for (const { what, pattern } of REFUSED) assert.ok(!pattern.test(line), `${what} catches: ${line}`)
  }
})

// The files of the handoff to the page of a zone, which hold the lines of a reply too.
const HANDOFF_FILES = ["contexts/records-handoff.tsx", "lib/records-handoff.ts"]

test("the source of the DNS client keeps nothing of a query outside the state of its page", () => {
  const sources: [string, string][] = [
    ...featureSources(),
    ...HANDOFF_FILES.map((path): [string, string] => [path, withoutComments(readFileSync(join(ROOT, path), "utf8"))]),
  ]
  assert.ok(sources.length >= 3 + HANDOFF_FILES.length, "the scan found no file of the feature")
  for (const [name, source] of sources) {
    for (const { what, pattern } of REFUSED) assert.ok(!pattern.test(source), `${name} uses ${what}`)
  }
})

// The handoff to the page of a zone carries the id of the zone and the zone lines of the picked
// records, and nothing else. A field more or a field less, or another type of a field, fails the
// type check. add-drawer.test.tsx holds that the drawer hands those two alone.
// Two types are the same where no type tells them apart, an optional field too.
type Same<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
const HANDED_ALONE: Same<RecordsHanded, { zone: string; lines: readonly string[] }> = true

test("the handoff carries the id of the zone and the lines for it alone", () => {
  assert.equal(HANDED_ALONE, true)
})

test("each key of the drawer that zone-pick.ts gives has a text and a row", () => {
  const table = new Map(rows())
  const keys = [
    ...["class", "soa", "signer-type", "opt", "not-data", "data", "glue"].map((reason) => reasonOf(reason).key),
    ...Object.values(pickErrors(0, null) ?? {}).map((phrase) => phrase.key),
  ]
  for (const key of keys) {
    assert.ok(table.has(key), `the words table has no ${key}`)
    assert.equal(typeof english(key), "string", key)
  }
})
