// Holds the words of the DNS client to its table "Words on the screen" in the section "DNS client"
// of docs/07-parity/04-tools.md. Each key of the table has its text in common.json, and each key
// that the helpers of features/dns-client/ can give has a text and a row. A scan of the source of
// the feature holds the rules of "What the page never keeps".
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
import { english, laterWord, ROOT, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/07-parity/04-tools.md"

// The text of the section of the DNS client, so the table of Search lists does not count.
function section(): string {
  const text = readFileSync(join(ROOT, FEATURE), "utf8")
  const start = text.indexOf("\n## DNS client")
  assert.ok(start >= 0, "the file has no section DNS client")
  return text.slice(start, text.indexOf("\n## ", start + 1))
}

const rows = () => wordsTable(FEATURE, section())

test("each key of the table has the text of the table", () => {
  const table = rows()
  assert.ok(table.length >= 140, `the table gave only ${table.length} rows`)
  for (const [key, text] of table) assert.equal(english(key), text, key)
})

// server-box.tsx builds the keys of a provider, a transport and what a service does in template
// literals, which the scan of t("dnsClient...") does not find. Each such key has its text and its
// row (C77-A-209).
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

test("each key that the helpers give has a text and a row", () => {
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
  const table = new Map(rows())
  for (const key of new Set(phrases.map((phrase) => phrase.key))) {
    // A description of a response code is a word of the query log.
    if (key.startsWith("queries.path.rcodeInfo.")) continue
    // A text with a count has its keys with an ending, such as dnsClient.attempt.dropped_one.
    assert.ok(table.has(key), `the words table has no ${key}`)
    assert.equal(typeof english(key), "string", key)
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

// What the page never keeps (docs/07-parity/04-tools.md): no toast, no log, no storage, no write
// of the address, and no key of the cache. Each pattern has lines that it must catch, so a test
// shows that the scan can fail.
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

// The files of the handoff to the page of a zone, which hold the lines of a reply too (ADR-080).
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

// The route of the page in app/router.tsx: the options of its createRoute.
function routeOptions(): string {
  const router = withoutComments(readFileSync(join(ROOT, "app", "router.tsx"), "utf8"))
  const at = router.indexOf('path: "tools/dns-client"')
  assert.ok(at >= 0, "app/router.tsx has no route tools/dns-client")
  const start = router.lastIndexOf("createRoute({", at)
  const end = router.indexOf("})", at)
  assert.ok(start >= 0 && end > at, "the route of the DNS client does not read")
  return router.slice(start, end)
}

test("the route of the DNS client reads no query string", () => {
  assert.ok(!/\bvalidateSearch\b/.test(routeOptions()), "the route has a validateSearch")
})

// The input of "Server" in server-box.tsx, from its opening tag to its end. The form gives the
// field its id, and the box gives it to the input.
const SERVER_BOX = () => withoutComments(readFileSync(join(ROOT, "features", "dns-client", "server-box.tsx"), "utf8"))

function serverInput(): string {
  const form = withoutComments(readFileSync(join(ROOT, "features", "dns-client", "form.tsx"), "utf8"))
  assert.match(form, /<ServerBox\s+id=\{fieldId\(id, "server"\)\}/, "form.tsx gives Server no ServerBox")
  const box = SERVER_BOX()
  const at = box.indexOf("<Autocomplete.Input")
  assert.ok(at >= 0, "server-box.tsx has no input of Server")
  return box.slice(at, box.indexOf("/>", box.indexOf("aria-describedby", at)))
}

test("the browser keeps no list of what the user types in Server, and does not check its spelling", () => {
  const input = serverInput()
  assert.ok(input.includes("id={id}"), "the input of Server has not the id of the field")
  assert.ok(input.includes('autoComplete="off"'), "Server has no autoComplete off")
  assert.ok(input.includes("spellCheck={false}"), "Server has no spellCheck off")
})

// ADR-079 and ADR-081: no hidden input of the form holds the text of Server, and the list never
// takes it in. A name on the root of the Autocomplete gives the form a hidden input.
// The opening tag of a JSX element, from its < to the > that ends it. A > inside braces, such as
// the arrow of a callback, or inside a string, does not end the tag (C77-A-207).
function openingTag(source: string, name: string): string {
  const start = source.indexOf(`<${name}`)
  assert.ok(start >= 0, `the source has no ${name}`)
  let depth = 0
  let quote: string | null = null
  for (let at = start + 1; at < source.length; at += 1) {
    const char = source[at]
    if (quote !== null) {
      if (char === quote) quote = null
    } else if (char === '"' || char === "'" || char === "`") quote = char
    else if (char === "{") depth += 1
    else if (char === "}") depth -= 1
    else if (char === ">" && depth === 0) return source.slice(start, at + 1)
  }
  assert.fail(`the tag ${name} does not end`)
}

test("the reader of a tag reads past the arrow of a callback, to the end of the tag", () => {
  const source = `<Root
      value={value}
      onValueChange={(text, details) => {
        if (details.reason === "a>b") return
      }}
      name="server"
    >
      <Input />`
  const tag = openingTag(source, "Root")
  assert.ok(tag.endsWith('name="server"\n    >'), tag)
  assert.match(tag, /\bname=/)
  assert.doesNotMatch(openingTag("<Root value={a} onChange={() => b}>x</Root>", "Root"), /\bname=/)
})

test("the list of Server has no name for the form, and is made of the static list and the node", () => {
  const box = SERVER_BOX()
  const root = openingTag(box, "Autocomplete.Root")
  assert.match(root, /\bonValueChange=/, "the tag of Autocomplete.Root ends too soon")
  assert.doesNotMatch(root, /\bname=/)
  assert.doesNotMatch(box, /\binputRef\b|\bsubmitOnItemClick\b/)
  // C77-A-201: a change that textChangeOf keeps returns before the text of the form changes.
  const change = box.slice(box.indexOf("onValueChange="), box.indexOf("onChange(text)"))
  assert.match(change, /const change = textChangeOf\(details\.reason\)\s+if \(change === "keep"\) return\s/)
  assert.match(box, /const groups = useMemo\(\(\) => serverGroups\(local\), \[local\]\)/)
  assert.match(box, /useQuery\(settingsQuery\("node"\)\)/)
})

// The rows of the table for the message of a reply: the header, EDNS and the sections.
const MESSAGE_KEY = /^dnsClient\.(header|edns|sections)\.|^dnsClient\.(ttlInfo|wireTtl)$/

// The words of the message that message.tsx names itself. The helpers of reply.ts give the rest.
const MESSAGE_WORDS = [
  "dnsClient.header.title",
  "dnsClient.header.id",
  "dnsClient.header.opcode",
  "dnsClient.header.rcode",
  "dnsClient.header.flags",
  "dnsClient.header.noFlags",
  "dnsClient.header.counts",
  "dnsClient.edns.title",
  "dnsClient.edns.version",
  "dnsClient.edns.payloadSize",
  "dnsClient.edns.bytes",
  "dnsClient.edns.dnssecOk",
  "dnsClient.edns.errorText",
  "dnsClient.sections.title",
  "dnsClient.sections.empty",
  "dnsClient.sections.tooLarge",
  "dnsClient.ttlInfo",
  "dnsClient.wireTtl",
]

const featureFile = (name: string) => withoutComments(readFileSync(join(ROOT, "features", "dns-client", name), "utf8"))

// Each key that a component of the feature names as a literal, such as t("dnsClient.header.id").
function componentKeys(): [string, string][] {
  return featureSources()
    .filter(([path]) => path.endsWith(".tsx"))
    .flatMap(([path, source]) =>
      [...source.matchAll(/\bt\("(dnsClient\.[\w.-]+)"/g)].map((match): [string, string] => [path, match[1] ?? ""]),
    )
}

test("each key that a component of the feature names has a text and a row", () => {
  const table = new Map(rows())
  const keys = componentKeys()
  assert.ok(keys.length >= 40, `the components gave only ${keys.length} keys`)
  for (const [path, key] of keys) {
    // A text with a count has its key with no ending and its form for one.
    assert.ok(table.has(key) || table.has(`${key}_one`), `${path} names ${key}, which the words table does not have`)
    assert.equal(typeof english(key), "string", `${path}: ${key}`)
  }
})

test("message.tsx shows each word of the message that it names, and reply.ts gives each other one", () => {
  const table = new Map(rows())
  for (const key of MESSAGE_WORDS) assert.ok(table.has(key), `the words table has no ${key}`)
  const message = featureFile("message.tsx")
  for (const key of MESSAGE_WORDS) assert.ok(message.includes(`"${key}"`), `message.tsx does not show ${key}`)
  const helpers = featureFile("reply.ts")
  const keys = rows()
    .map(([key]) => key)
    .filter((key) => MESSAGE_KEY.test(key))
  assert.ok(keys.length >= 30, `the table gave only ${keys.length} keys of the message`)
  for (const key of keys) {
    // A text with a count has its form for one in the key that ends in _one, and the code names the
    // key with no ending.
    const named = key.replace(/_one$/, "")
    assert.ok(MESSAGE_WORDS.includes(named) || helpers.includes(`"${named}"`), `neither file shows ${key}`)
  }
})

// The handoff to the page of a zone (ADR-080): its type holds the id of the zone and the lines
// alone, and the drawer gives it the zone lines of the picked records and nothing else.
test("the handoff carries the id of the zone and the lines for it alone", () => {
  const rules = withoutComments(readFileSync(join(ROOT, "lib", "records-handoff.ts"), "utf8"))
  const type = /export type RecordsHanded = \{([^}]*)\}/.exec(rules)?.[1]
  assert.ok(type !== undefined, "lib/records-handoff.ts has no type RecordsHanded")
  const context = withoutComments(readFileSync(join(ROOT, "contexts", "records-handoff.tsx"), "utf8"))
  assert.ok(!/\btype RecordsHanded\s*=/.test(context), "the context makes a type of its own")
  assert.deepEqual(
    type
      .split(";")
      .map((field) => field.trim())
      .filter((field) => field !== ""),
    ["zone: string", "lines: readonly string[]"],
  )
  const drawer = withoutComments(readFileSync(join(ROOT, "features", "dns-client", "add-drawer.tsx"), "utf8"))
  assert.deepEqual(drawer.match(/\bgive\(.*\)/g), ["give({ zone, lines })"])
  assert.ok(
    drawer.includes("const lines = pickedLines(picks.records, picked)"),
    "the lines do not come from pickedLines",
  )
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

// A record line holds the tips of TTL and of the type, which are buttons. Inside the label of a
// checkbox, a click on a tip would open it in place of ticking the box.
test("no record line of the drawer sits inside a label", () => {
  const drawer = withoutComments(readFileSync(join(ROOT, "features", "dns-client", "add-drawer.tsx"), "utf8"))
  assert.ok(drawer.includes("<LabeledRecord"), "the drawer shows no record line")
  for (const label of drawer.match(/<label\b[\s\S]*?<\/label>/g) ?? []) {
    assert.ok(!label.includes("<LabeledRecord"), "a record line sits inside a label")
  }
  assert.ok(drawer.includes("aria-labelledby={`${id}-${record.id}-line`}"), "the checkbox takes no name from its line")
})
