// Holds the words of the query log to WORDS, its table of words. The parts of the page that are
// built have their keys in common.json, with the text of the table.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Query } from "../../../lib/api/queries.ts"
import { pathOf, rcodeInfoKey } from "../../../features/query-log/path.ts"
import { typeInfoKey } from "../../../lib/path-line.ts"
import { english, laterWord } from "../../helpers.ts"

// The words of the Query log page. Each row is a key and its English text, and a key with "*"
// stands for a family of keys. A change of a word changes this table and common.json together.
const WORDS: readonly (readonly [string, string])[] = [
  ["queries.range.label", "Time range"],
  ["queries.range.1h", "Last hour"],
  ["queries.range.24h", "Last 24 hours"],
  ["queries.range.7d", "Last 7 days"],
  ["queries.range.30d", "Last 30 days"],
  ["queries.range.all", "Everything"],
  ["queries.device", "Device"],
  ["queries.deviceAny", "Any device"],
  ["queries.deviceInvalid", "Type one IPv4 or IPv6 address."],
  ["queries.deviceApply", "Apply"],
  ["queries.name", "Name"],
  ["queries.find.label", "Find a name"],
  ["queries.find.hint", "Part of a name"],
  ["queries.find.clear", "Clear the search"],
  ["queries.type", "Type"],
  ["queries.typeAny", "Any type"],
  ["queries.resultLabel", "Result"],
  ["queries.resultAny", "Any result"],
  ["queries.resultFailed", "Failed"],
  ["queries.code", "Response code"],
  ["queries.codeShort", "Code"],
  ["queries.codeAny", "Any code"],
  ["queries.head.label", "Filters of the columns"],
  ["queries.head.filtered", "{{name}}, filtered"],
  ["queries.policyLabel", "Blocking"],
  ["queries.policyAny", "Any blocking"],
  ["queries.on.label", "Filters that are on"],
  ["queries.on.filter", "{{name}}: {{value}}"],
  ["queries.on.remove", "Take this filter off"],
  ["queries.on.clear", "Clear filters"],
  ["queries.emptyFiltered", "No query in this time range matches the filters."],
  ["queries.policy.applied", "Blocking ran"],
  ["queries.policy.bypassed", "The device skips blocking"],
  ["queries.policy.disabled", "Blocking was off"],
  ["queries.policy.group-off", "The group blocks nothing"],
  ["queries.group", "Group"],
  ["queries.groupAny", "Any group"],
  ["queries.time", "Time"],
  ["queries.elapsed", "Time taken"],
  ["queries.hidden", "Hidden by privacy settings"],
  ["queries.openPath", "Show the path of the answer to {{name}}"],
  ["queries.openPathHidden", "Show the path of this answer"],
  ["queries.fresh.newest", "{{count}} new queries. Show the newest"],
  ["queries.fresh.newest_one", "{{count}} new query. Show the newest"],
  ["queries.fresh.newestMore", "More than {{size}} new queries. Show the newest"],
  ["queries.fresh.sorted", "{{count}} new queries. Sort again"],
  ["queries.fresh.sorted_one", "{{count}} new query. Sort again"],
  ["queries.fresh.sortedMore", "More than {{size}} new queries. Sort again"],
  ["queries.pages.label", "Pages of queries"],
  ["queries.pages.size", "Rows per page"],
  ["pages.newer", "Newer"],
  ["pages.older", "Older"],
  ["pages.newest", "Back to newest"],
  ["pages.previous", "Previous"],
  ["pages.next", "Next"],
  ["pages.first", "Back to the first page"],
  ["pages.size", "Rows per page"],
  ["pages.place", "{{first, number}}–{{last, number}} of {{total, number}}"],
  ["forms.clearSearch", "Clear the search"],
  ["queries.pages.empty", "No queries on this page. Try the next page."],
  ["queries.pages.end", "No more queries in this time range."],
  ["queries.sorted.time.desc", "Sorted by time, newest first."],
  ["queries.sorted.time.asc", "Sorted by time, oldest first."],
  ["queries.sorted.duration.desc", "Sorted by time taken, slowest first."],
  ["queries.sorted.duration.asc", "Sorted by time taken, fastest first."],
  ["queries.sorted.reset", "Show newest first"],
  ["queries.empty", "No queries in this time range."],
  [
    "queries.emptyHelp",
    "After a device asks this server for a name, the question shows here. To send the questions of your network here, set the address of this machine as the DNS server on your router.",
  ],
  ["queries.offered.label", "Busiest devices in this range"],
  ["queries.offered.none", "No busy device matches."],
  ["queries.result.answered", "Answered"],
  ["queries.result.cached", "Cached"],
  ["queries.result.local", "Local"],
  ["queries.result.blocked", "Blocked"],
  ["queries.result.failed", "Failed: {{code}}"],
  ["queries.result.stale", "Stale"],
  ["queries.result.update", "Update"],
  ["queries.clear.menu", "Clear"],
  ["queries.clear.names", "Clear the names"],
  ["queries.clear.devices", "Clear the devices"],
  ["queries.clear.namesQuestion", "Clear the name from every row of the query log?"],
  ["queries.clear.devicesQuestion", "Clear the device from every row of the query log?"],
  ["queries.clear.*Description", "What a row keeps and loses, no undo, the setting"],
  ["queries.clear.namesPurge", "Also clear the top lists of names on the overview"],
  ["queries.clear.devicesPurge", "Also clear the top list of devices on the overview"],
  ["queries.clear.namesButton", "Clear names"],
  ["queries.clear.devicesButton", "Clear devices"],
  ["queries.clear.namesDone", "Names cleared from {{count, number}} rows"],
  ["queries.clear.devicesDone", "Devices cleared from {{count, number}} rows"],
  ["queries.clear.namesStill", "{{count, number}} newer rows still hold a name."],
  ["queries.clear.devicesStill", "{{count, number}} newer rows still hold a device."],
  ["queries.clear.stillClearing", "The server still clears the rows. Reload in a minute."],
  ["queries.path.title", "Path of this answer"],
  ["queries.path.actions", "Actions"],
  ["queries.path.nameDevice", "Name this device"],
  ["queries.path.byDevice", "Show queries of this device"],
  ["queries.path.searchLists", "Search lists for this name"],
  ["queries.rule.allow", "Allow this name"],
  ["queries.rule.block", "Block this name"],
  ["queries.rule.add.allow", "Add to allowed names"],
  ["queries.rule.add.block", "Add to blocked names"],
  ["queries.rule.show", "Show in Rules"],
  ["queries.rule.about.*", "What the dialog does, for each list"],
  ["queries.rule.saved.*", "The toast of a saved name, which names its list"],
  ["queries.rule.unknown.*", "A save with no answer, for each list"],
  ["queries.rule.line.*", "A line of the dialog: a newer read, or no revision"],
  ["queries.path.description", "The query for {{name}}, record type {{type}}"],
  ["queries.path.meaning.*", "The meaning of a code, for the rows of answerMeaning"],
  ["queries.path.stop.device", "Device"],
  ["queries.path.stop.group", "Group and policy"],
  ["queries.path.stop.decision", "Decision"],
  ["queries.path.stop.answer", "Answer"],
  ["queries.path.typeInfo.*", 'What a record type holds, such as "IPv6 address"'],
  ["queries.path.rcodeInfo.*", "What a response code means, for each code"],
  ["queries.path.device.named", "{{device}} ({{address}})"],
  ["queries.path.device.name", "{{device}}"],
  ["queries.path.device.address", "{{address}}"],
  ["queries.path.via", "Relayed by {{via}}"],
  ["queries.path.group.applied", "Group {{group}}. Blocking ran"],
  ["queries.path.group.bypassed", "Group {{group}}. The device skips blocking"],
  ["queries.path.group.disabled", "Group {{group}}. Blocking was off"],
  ["queries.path.group.group-off", "Group {{group}}. The group blocks nothing"],
  ["queries.path.group.other", "Group {{group}}. Policy {{policy}}"],
  ["queries.path.group.update", "Group {{group}}"],
  ["queries.path.groupUnknown.*", "Without the group. Update: Group not known"],
  ["queries.path.decision.blocked", "Blocked"],
  ["queries.path.decision.cache", "Answered from the cache"],
  ["queries.path.decision.forwarded", "Forwarded to an upstream server"],
  ["queries.path.decision.local", "Answered from a local zone"],
  ["queries.path.decision.update", "Dynamic update"],
  ["queries.path.decision.other", "Source {{source}}"],
  ["queries.path.upstream", "Upstream {{upstream}}"],
  ["queries.path.origin.source", "A rule on a list"],
  ["queries.path.origin.baseline", "A rule of blocking.toml"],
  ["queries.path.origin.group", "A rule of the group"],
  ["queries.path.origin.regex", "A pattern rule"],
  ["queries.path.origin.private-relay", "A name that Apple devices ask for to start Private Relay"],
  ["queries.path.origin.other", "Origin {{origin}}"],
  ["queries.path.rule", "Rule {{rule}}"],
  ["queries.path.list", "List {{list}}"],
  ["queries.path.blockName", "Matched name {{name}}"],
  ["queries.path.chain", "Alias chain {{chain}}"],
  ["queries.path.answer", "{{code}}, {{count}} records, in {{elapsed}}"],
  ["queries.path.answer_one", "{{code}}, {{count}} record, in {{elapsed}}"],
  ["queries.path.extendedError", "Extended error {{code}}: {{name}}"],
  ["queries.path.extendedErrorUnknown", "Extended error {{code}}"],
  ["queries.path.stop.server", "Server asked"],
  ["queries.path.step.server.udp", "{{server}} over UDP (plain DNS)"],
  ["queries.path.step.server.tcp", "{{server}} over TCP (plain DNS)"],
  ["queries.path.step.server.tls", "{{server}} over DoT (DNS over TLS, encrypted)"],
  ["queries.path.step.server.https", "{{server}} over DoH (DNS over HTTPS, encrypted)"],
  ["queries.path.step.server.quic", "{{server}} over DoQ (DNS over QUIC, encrypted)"],
  ["queries.path.step.server.h3", "{{server}} over HTTP/3 (DNS over HTTPS on HTTP/3, encrypted)"],
  ["queries.path.step.server.other", "{{server}} over {{protocol}}"],
  ["queries.path.step.question", "Asked for {{name}}, record type {{type}}"],
  ["queries.path.step.zone", "In the zone {{zone}}"],
  ["queries.path.step.for.lookup", "To find the address of a name server"],
  [
    "queries.path.step.for.chain",
    "To check the chain of trust, the DNSSEC signatures that prove that the answer is real",
  ],
  [
    "queries.path.step.for.probe",
    "A check of an upstream server that this server stopped using for a while, to see if it works again",
  ],
  ["queries.path.step.for.other", "Purpose {{purpose}}"],
  ["queries.path.step.answer.answer", "Replied with the answer"],
  ["queries.path.step.answer.referral", "Replied with a referral to the name servers of a zone further down"],
  ["queries.path.step.answer.nodata", "Replied that the name has no record of this type"],
  ["queries.path.step.answer.nxdomain", "Replied that the name does not exist"],
  ["queries.path.step.answer.unusable", "Replied with an answer that this server refused to use"],
  ["queries.path.step.answer.timeout", "Gave no reply in time"],
  ["queries.path.step.answer.failed", "The connection failed"],
  ["queries.path.step.answer.lost", "Not read, because another server replied first"],
  ["queries.path.step.answer.code", "Replied {{code}}"],
  ["queries.path.step.answer.other", "Reply {{answer}}"],
  ["queries.path.step.took", "{{count}} queries, in {{elapsed}}"],
  ["queries.path.step.took_one", "Took {{elapsed}}"],
  ["queries.path.leftOut", "{{count}} more exchanges are not in the log. It keeps the first {{kept}}."],
  ["queries.path.leftOut_one", "{{count}} more exchange is not in the log. It keeps the first {{kept}}."],
  [
    "queries.nameInvalid",
    "Type part of a name with no space, 255 characters at most, such as ads. Write letters outside ASCII as the log shows them: in the xn-- form, or as escapes such as \\195.",
  ],
  ["queries.busy", "The server is busy with other searches of the query log. Try again in a moment."],
  [
    "queries.dropped",
    "The log is missing {{count}} queries of this time range. A burst filled the queue of the log, so their rows were not written. The devices still got their answers.",
  ],
  [
    "queries.dropped_one",
    "The log is missing {{count}} query of this time range. A burst filled the queue of the log, so its row was not written. The device still got its answer.",
  ],
  [
    "queries.resultInfo.answered",
    "Another server gave the answer: an upstream server that this server asks, or the name servers that it walks to from the root.",
  ],
  [
    "queries.resultInfo.cached",
    "From the cache, the answers that this server got before, with no question to another server.",
  ],
  [
    "queries.resultInfo.local",
    "This server answered from its own data: a zone of yours, its own names such as localhost, or signed proofs that it checked before, such as a proof that the name does not exist.",
  ],
  [
    "queries.resultLocalFilter",
    "This server answered from its own data: a zone of yours or its own names, such as localhost. The dynamic updates show here too.",
  ],
  ["queries.resultInfo.blocked", "A blocklist or a rule matched the name, so the device got the blocked answer."],
  ["queries.resultInfo.failed", "The answer holds the code of an error, so the device got no records."],
  [
    "queries.resultInfo.stale",
    "From the cache, past its time to live (TTL), because no new answer came in time. Many of them can show that your internet link was down.",
  ],
  [
    "queries.resultInfo.update",
    "A dynamic update: a program asked to change a zone, such as a DHCP server, the program that gives each device its address that adds the name of a new device.",
  ],
  ["queries.path.rcodeExample.FORMERR", "For example, a program sent one query with two questions."],
  [
    "queries.path.rcodeExample.SERVFAIL",
    "For example, no server that this one asks replied in time, or the answer failed the DNSSEC check, the check of the signatures that prove that an answer is real.",
  ],
  ["queries.path.rcodeExample.NXDOMAIN", "For example, the name has a typo, such as exmaple.com."],
  ["queries.path.rcodeExample.NOTIMP", "For example, a program sent a kind of request that this server does not take."],
  [
    "queries.path.rcodeExample.REFUSED",
    'For example, a device outside "Who can use the resolver" in This node, or "Who can use the encrypted resolver" for DoT, DoH or DoQ, asked for a name on the internet.',
  ],
  [
    "queries.path.rcodeExample.update",
    "This code answers a dynamic update: a change of a zone that a program sends over DNS, such as a DHCP server, the program that gives each device its address.",
  ],
  [
    "queries.path.decision.synthesized",
    "Made by this server from signed proofs that it checked before, with no question to another server",
  ],
  ["queries.path.decision.recursed", "Resolved from the root servers down"],
  ["queries.path.decision.stale", "Answered from the cache, past its time to live, because no new answer came in time"],
  ["queries.path.origin.canary", "The canary name, whose answer keeps Firefox on the DNS of this network"],
  ["queries.path.meaning.filtered", "The upstream server, the server that this one asks, blocks this name itself."],
  [
    "queries.path.meaning.nameTooLong",
    "A DNAME record, which renames a whole branch of names, made a name that is too long.",
  ],
]

// The origins of a block, and one of a later server.
const ORIGINS: Query["block_origin"][] = [
  "source",
  "baseline",
  "group",
  "regex",
  "canary",
  "private-relay",
  laterWord("something-new"),
]

// The parts of the page that are built: the filters, the columns, the result
// words, the lines above the table, the line of new rows, the pager, the path
// panel, and the buttons of a rule in it.
const BUILT = [
  "queries.range.",
  "queries.device",
  "queries.name",
  "queries.type",
  "queries.resultLabel",
  "queries.resultAny",
  "queries.resultFailed",
  "queries.busy",
  "queries.code",
  "queries.policy",
  "queries.group",
  "queries.result.",
  "queries.resultInfo.",
  "queries.head.",
  "queries.find.",
  "queries.on.",
  "queries.time",
  "queries.elapsed",
  "queries.hidden",
  "queries.dropped",
  "queries.empty",
  "queries.fresh.",
  "queries.pages.",
  // The words of the pager of the core (components/tables/pager.tsx).
  "pages.",
  "queries.offered.",
  "queries.sorted.",
  "queries.path.",
  "queries.rule.",
]

test("each key of the built parts has the text of the table", () => {
  // A key with "*" stands for a family of keys, which a test below checks.
  const rows = WORDS.filter(([key]) => !key.includes("*") && BUILT.some((prefix) => key.startsWith(prefix)))
  assert.ok(rows.length >= 25, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

// i18next cannot give a key both a text and keys below it. So the label of
// the result filter has a key of its own, apart from the result words.
test("no key of the table is both a text and the parent of other keys", () => {
  const keys = WORDS.map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// "queries.path.groupUnknown.*" holds the texts of "queries.path.group.*"
// with no group. The update stop has nothing but its group, so its text says
// that the group is not known.
test("each text of a group has a text with no group", () => {
  const groups = english("queries.path.group") as Record<string, string>
  const unknown = english("queries.path.groupUnknown") as Record<string, string>
  assert.deepEqual(Object.keys(unknown).sort(), Object.keys(groups).sort())
  for (const [policy, text] of Object.entries(groups)) {
    const rest = text.replace(/^Group \{\{group\}\}(\. )?/, "")
    if (rest === "") {
      assert.equal(typeof unknown[policy], "string", policy)
      assert.ok(!unknown[policy]?.includes("{{group}}"), policy)
    } else {
      assert.equal(unknown[policy], rest.charAt(0).toUpperCase() + rest.slice(1), policy)
    }
  }
})

function logRow(parts: Partial<Query>): Query {
  return {
    at: 1_760_000_000_000,
    id: 1,
    kind: "query",
    name: "example.com",
    qtype: 1,
    rcode: 0,
    answers: 1,
    elapsed_us: 1_000,
    source: "forwarded",
    policy: "applied",
    client: "192.168.1.20",
    client_name: "laptop",
    via: "10.0.0.1",
    upstream: "9.9.9.9",
    extended_errors: [15, 99],
    ...parts,
  }
}

type Step = NonNullable<Query["path"]>["steps"][number]

function step(parts: Partial<Step>): Step {
  return {
    server: "192.0.2.1:53",
    protocol: "udp",
    for: "answer",
    name: "example.com",
    qtype: 1,
    answer: "answer",
    elapsed_us: 1_000,
    queries: 1,
    ...parts,
  }
}

// Every key that the path panel can show has a text.
test("each key of the path of one answer has a text", () => {
  const rows = [
    logRow({}),
    logRow({ client_name: "default", client: undefined, via: undefined }),
    logRow({ client: undefined, client_name: undefined }),
    logRow({ kind: "update" }),
    logRow({ kind: "update", client_name: undefined }),
    logRow({ policy: laterWord("something-new"), client_name: undefined }),
    logRow({ source: laterWord("something-new") }),
    ...(["cache", "stale", "recursed", "local", "synthesized"] as const).map((source) => logRow({ source })),
    ...(["applied", "bypassed", "disabled", "group-off"] as const).flatMap((policy) => [
      logRow({ policy }),
      logRow({ policy, client_name: undefined }),
    ]),
    // A path with each reply, each purpose, a zone, an exchange of two queries, and steps left out.
    logRow({
      source: "recursed",
      path: {
        left_out: 1,
        steps: [
          ...["answer", "referral", "nodata", "nxdomain", "unusable", "timeout", "failed", "lost"].map(
            (answer, index) => step({ answer, queries: 1 + (index % 2), zone: "com." }),
          ),
          ...["SERVFAIL", "RCODE23", "truncated"].map((answer) => step({ answer })),
          ...(["lookup", "chain", "probe", laterWord<Step["for"]>("prefetch")] as const).map((purpose) =>
            step({ for: purpose }),
          ),
        ],
      },
    }),
    logRow({ path: { left_out: 2, steps: [step({}), step({ protocol: "tls" })] } }),
    ...ORIGINS.map((origin) =>
      logRow({
        source: "blocked",
        block_group: "kids",
        block_origin: origin,
        block_rule: "||ads.example^",
        block_list: "ads",
        block_name: "ads.example",
        chain: ["a.example", "ads.example"],
      }),
    ),
  ]
  const devices = {
    clients: [{ name: "laptop", group: "family", addresses: ["192.168.1.40"], subnets: [], arrived_on: [] }],
    file: {
      client: [{ name: "laptop", group: "family", addresses: ["192.168.1.40"], subnets: null, arrived_on: null }],
    },
    groups: [],
  }
  for (const row of rows) {
    const path = pathOf(row, devices, "en")
    for (const stop of [path.device, path.group, path.decision, ...path.servers, path.answer]) {
      for (const line of [stop, ...stop.details]) {
        assert.equal(typeof english(line.key), "string", line.key)
      }
    }
  }
})

// Each description that the panel can give has a text, and each text of a
// description is one that the panel can give.
test("each description of a record type and a response code has a text", () => {
  const typeKeys = [...Array(65536).keys()].map(typeInfoKey).filter((key) => key !== null)
  const rcodeKeys = [...Array(4096).keys()].map(rcodeInfoKey).filter((key) => key !== null)
  for (const key of [...typeKeys, ...rcodeKeys]) {
    assert.equal(typeof english(key), "string", key)
  }
  const types = english("queries.path.typeInfo") as Record<string, string>
  const rcodes = english("queries.path.rcodeInfo") as Record<string, string>
  assert.deepEqual(
    Object.keys(types)
      .map((name) => `queries.path.typeInfo.${name}`)
      .sort(),
    [...typeKeys].sort(),
  )
  assert.deepEqual(
    Object.keys(rcodes)
      .map((name) => `queries.path.rcodeInfo.${name}`)
      .sort(),
    [...rcodeKeys].sort(),
  )
})
