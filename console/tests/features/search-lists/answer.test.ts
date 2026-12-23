import assert from "node:assert/strict"
import { test } from "node:test"

import { cardLine, cardOpen, matchRows, matchTabs, shownTab, stopsOf } from "../../../features/search-lists/answer.ts"
import type { SearchAnswer, SearchAsk, SearchMatch } from "../../../lib/api/search.ts"
import { laterWord } from "../../helpers.ts"

type SearchRule = NonNullable<SearchAnswer["by"]>

const BY_ADDRESS: SearchAsk = { name: "ads.example.com", device: "192.168.1.20" }
const BY_NAME: SearchAsk = { name: "ads.example.com", client: "kids-tablet" }

function answer(parts: Partial<SearchAnswer> = {}): SearchAnswer {
  return {
    name: "ads.example.com",
    qtype: 28,
    client: "kids-tablet",
    group: "kids",
    bypass: "not-listed",
    policy: "applied",
    decision: "blocked",
    by: { action: "block", origin: "source", list: "hagezi-pro", rule: "ads.example.com" },
    matches: [],
    ...parts,
  }
}

const line = (key: string, values: Record<string, string> = {}) => ({ key, values })

test("the facts give the name of the answer, and the type with its description", () => {
  assert.deepEqual(stopsOf(answer(), BY_ADDRESS).facts, {
    name: "ads.example.com",
    type: "AAAA",
    typeInfo: "queries.path.typeInfo.AAAA",
  })
  assert.deepEqual(stopsOf(answer({ qtype: 65280 }), BY_ADDRESS).facts.typeInfo, null)
})

test("the device stop says how the device was picked, and the bypass under it", () => {
  assert.deepEqual(stopsOf(answer(), BY_ADDRESS).device, {
    ...line("search.picked.address", { client: "kids-tablet", address: "192.168.1.20" }),
    details: [line("search.bypass.not-listed")],
  })
  assert.deepEqual(stopsOf(answer({ client: "default", bypass: "listed" }), BY_ADDRESS).device, {
    ...line("search.picked.otherAddress", { address: "192.168.1.20" }),
    details: [line("search.bypass.listed")],
  })
  assert.deepEqual(stopsOf(answer({ bypass: "not-tested" }), BY_NAME).device, {
    ...line("search.picked.name", { client: "kids-tablet" }),
    details: [line("search.bypass.not-tested")],
  })
  const other = { name: "ads.example.com", client: "default" }
  assert.deepEqual(stopsOf(answer({ client: "default", group: "default", bypass: "not-tested" }), other).device, {
    ...line("search.picked.other"),
    details: [line("search.bypass.not-tested")],
  })
})

test("a bypass word of a later server gives no line", () => {
  assert.deepEqual(stopsOf(answer({ bypass: laterWord("maybe") }), BY_ADDRESS).device.details, [])
})

test("the group stop gives the group and the policy", () => {
  for (const policy of ["applied", "bypassed", "disabled", "group-off"] as const) {
    assert.deepEqual(stopsOf(answer({ policy }), BY_ADDRESS).group, {
      ...line(`search.policy.${policy}`, { group: "kids" }),
      details: [],
    })
  }
  assert.deepEqual(stopsOf(answer({ policy: laterWord("paused") }), BY_ADDRESS).group, {
    ...line("search.policy.other", { group: "kids", policy: "paused" }),
    details: [],
  })
})

const RULE_LINES = [line("search.origin.source"), line("search.rule", { rule: "ads.example.com" })]

test("the decision stop gives the decision, the origin, the rule and the list of the rule that decided", () => {
  assert.deepEqual(stopsOf(answer(), BY_ADDRESS).decision, {
    ...line("search.decision.blocked"),
    details: [...RULE_LINES, line("search.list", { list: "hagezi-pro" })],
  })
  const allow: SearchRule = { action: "allow", origin: "regex", rule: "^ads\\." }
  assert.deepEqual(stopsOf(answer({ decision: "allowed", by: allow }), BY_ADDRESS).decision, {
    ...line("search.decision.allowed"),
    details: [line("search.origin.regex"), line("search.rule", { rule: "^ads\\." })],
  })
  const canary: SearchRule = { action: "block", origin: "canary" }
  assert.deepEqual(stopsOf(answer({ by: canary }), BY_ADDRESS).decision.details, [line("search.origin.canary")])
  const later: SearchRule = { action: "block", origin: laterWord("feed"), rule: "ads.example.com" }
  assert.deepEqual(stopsOf(answer({ by: later }), BY_ADDRESS).decision.details, [
    line("search.origin.other", { origin: laterWord("feed") }),
    line("search.rule", { rule: "ads.example.com" }),
  ])
})

test("a decision of a later server shows as the server sent it, with the neutral dot", () => {
  const path = stopsOf(answer({ decision: laterWord("rewritten") }), BY_ADDRESS)
  assert.deepEqual(path.decision, {
    ...line("search.decision.other", { decision: "rewritten" }),
    details: [...RULE_LINES, line("search.list", { list: "hagezi-pro" })],
  })
  assert.equal(path.color, null)
  assert.deepEqual(path.answer, { ...line("search.outcome.answered"), details: [] })
})

test("no rule gives the decision unlisted with no line under it", () => {
  const unlisted = answer({ decision: "unlisted" })
  delete unlisted.by
  assert.deepEqual(stopsOf(unlisted, BY_ADDRESS).decision, { ...line("search.decision.unlisted"), details: [] })
})

const POLICIES: SearchAnswer["policy"][] = ["applied", "bypassed", "disabled", "group-off", laterWord("paused")]
const DECISIONS: SearchAnswer["decision"][] = ["blocked", "allowed", "unlisted"]

// The rules decide only where blocking runs. Elsewhere the decision waits, and its dot stays neutral.
test("each policy with each decision gives the color, the line notRun and what a query gets", () => {
  for (const policy of POLICIES) {
    for (const decision of DECISIONS) {
      const path = stopsOf(answer({ policy, decision }), BY_ADDRESS)
      const runs = policy === "applied"
      const color = runs && decision === "blocked" ? "crimson" : runs && decision === "allowed" ? "pine" : null
      assert.equal(path.color, color, `${policy} ${decision}`)
      const notRun = path.decision.details.some((each) => each.key === "search.decision.notRun")
      assert.equal(notRun, !runs, `${policy} ${decision}`)
      const outcome = runs && decision === "blocked" ? "search.outcome.blocked" : "search.outcome.answered"
      assert.deepEqual(path.answer, { ...line(outcome), details: [] }, `${policy} ${decision}`)
    }
  }
})

test("the line notRun comes after the lines of the rule", () => {
  assert.deepEqual(stopsOf(answer({ policy: "disabled" }), BY_ADDRESS).decision.details, [
    ...RULE_LINES,
    line("search.list", { list: "hagezi-pro" }),
    line("search.decision.notRun"),
  ])
})

function match(parts: Partial<SearchMatch>): SearchMatch {
  return { action: "block", origin: "source", list: "hagezi-pro", rule: "ads.example.com", effect: "unused", ...parts }
}

test("a rule of a list links to the Blocklists page", () => {
  assert.deepEqual(matchRows(answer({ matches: [match({ effect: "decides" })] })), [
    {
      effect: line("search.effect.decides"),
      action: line("search.action.block"),
      rule: { kind: "rule", rule: "ads.example.com" },
      where: { ...line("search.where.list", { list: "hagezi-pro" }), link: { to: "/blocklists/" } },
      origin: line("search.origin.source"),
      decides: true,
    },
  ])
})

test("the rows keep the order of the answer, with the effect and the action of each", () => {
  const rows = matchRows(
    answer({
      matches: [
        match({ effect: "decides" }),
        match({ effect: "cancelled", rule: "*.example.com", list: "oisd" }),
        match({ effect: "cancels", action: "allow", rule: "*.example.com", list: "oisd" }),
        match({ effect: "unused", origin: "regex", list: undefined, rule: "ads\\." }),
      ],
    }),
  )
  assert.deepEqual(
    rows.map((row) => [row.effect.key, row.action.key, row.decides]),
    [
      ["search.effect.decides", "search.action.block", true],
      ["search.effect.cancelled", "search.action.block", false],
      ["search.effect.cancels", "search.action.allow", false],
      ["search.effect.unused", "search.action.block", false],
    ],
  )
})

test("an entry of blocking.toml, a pattern and an own rule of the group link to the page that changes them", () => {
  const where = (parts: Partial<SearchMatch>) => matchRows(answer({ matches: [match(parts)] }))[0]?.where
  assert.deepEqual(where({ origin: "baseline", list: undefined }), {
    ...line("search.where.baselineBlock"),
    link: { to: "/rules/", search: { tab: "block" } },
  })
  assert.deepEqual(where({ origin: "baseline", action: "allow", list: undefined }), {
    ...line("search.where.baselineAllow"),
    link: { to: "/rules/", search: { tab: "allow" } },
  })
  assert.deepEqual(where({ origin: "regex", list: undefined }), {
    ...line("search.where.regex"),
    link: { to: "/rules/", search: { tab: "regex" } },
  })
  assert.deepEqual(where({ origin: "group", list: undefined }), {
    ...line("search.where.group", { group: "kids" }),
    link: { to: "/devices/" },
  })
})

test("a built-in name has its origin in words, and names no place", () => {
  for (const origin of ["canary", "private-relay"] as const) {
    const [row] = matchRows(answer({ matches: [match({ origin, list: undefined, rule: undefined })] }))
    assert.deepEqual(row?.rule, { kind: "origin", origin: line(`search.origin.${origin}`) })
    assert.deepEqual(row?.where, { ...line("search.where.builtIn"), link: null })
  }
})

test("a match with no rule gives its origin in words", () => {
  const [row] = matchRows(answer({ matches: [match({ rule: undefined })] }))
  assert.deepEqual(row?.rule, { kind: "origin", origin: line("search.origin.source") })
})

test("an unknown effect, action and origin show as the server sent them", () => {
  const [row] = matchRows(
    answer({
      matches: [match({ effect: laterWord("shadowed"), action: laterWord("rewrite"), origin: laterWord("feed") })],
    }),
  )
  assert.deepEqual(row?.effect, line("search.effect.other", { effect: "shadowed" }))
  assert.deepEqual(row?.action, line("search.action.other", { action: "rewrite" }))
  assert.deepEqual(row?.where, { ...line("search.where.other", { origin: laterWord("feed") }), link: null })
  const [bare] = matchRows(answer({ matches: [match({ origin: laterWord("feed"), rule: undefined })] }))
  assert.deepEqual(bare?.rule, { kind: "origin", origin: line("search.origin.other", { origin: laterWord("feed") }) })
})

// The place of a known origin that the page cannot name gives the words of the origin.
test("an entry of blocking.toml with an unknown action, and a source with no list, give their origin in words", () => {
  const [entry] = matchRows(
    answer({ matches: [match({ origin: "baseline", action: laterWord("rewrite"), list: undefined })] }),
  )
  assert.deepEqual(entry?.where, { ...line("search.origin.baseline"), link: null })
  const [source] = matchRows(answer({ matches: [match({ list: undefined })] }))
  assert.deepEqual(source?.where, { ...line("search.origin.source"), link: null })
})

test("no match gives no row", () => {
  assert.deepEqual(matchRows(answer()), [])
})

// The matches of the five places of the test: two rules of lists, a pattern, an own rule of the
// group and a built-in name.
const MIXED = [
  match({ effect: "decides" }),
  match({ origin: "regex", list: undefined, rule: "^ads\\." }),
  match({ effect: "cancelled", rule: "*.example.com", list: "oisd" }),
  match({ origin: "group", list: undefined }),
  match({ origin: "private-relay", list: undefined, rule: undefined }),
]

test("matchTabs puts each rule of a blocklist in the tab lists, and every other rule in the tab rules", () => {
  const tabs = matchTabs(answer({ matches: MIXED }))
  const rows = matchRows(answer({ matches: MIXED }))
  assert.deepEqual(tabs.lists, [rows[0], rows[2]])
  assert.deepEqual(tabs.rules, [rows[1], rows[3], rows[4]])
})

test("matchTabs keeps the order of the test in each tab, and a later origin in the tab rules", () => {
  const later = [match({ origin: laterWord("feed") }), match({ list: "b" }), match({ list: "a" })]
  const tabs = matchTabs(answer({ matches: later }))
  assert.deepEqual(
    tabs.lists.map((row) => row.where.values),
    [{ list: "b" }, { list: "a" }],
  )
  assert.deepEqual(
    tabs.rules.map((row) => row.where.key),
    ["search.where.other"],
  )
  assert.deepEqual(matchTabs(answer()), { rules: [], lists: [] })
})

// The page opens on the tab of the rule that decides. Where no rule decides, it
// opens on the first tab with a match, the rules first.
test("shownTab opens the tab of the rule that decides", () => {
  const onList = matchTabs(answer({ matches: MIXED }))
  assert.equal(shownTab(undefined, onList), "lists")
  const pattern = [match({}), match({ origin: "regex", list: undefined, effect: "decides" })]
  assert.equal(shownTab(undefined, matchTabs(answer({ matches: pattern }))), "rules")
})

test("shownTab opens the rules first where no rule decides", () => {
  const both = [match({}), match({ origin: "regex", list: undefined })]
  assert.equal(shownTab(undefined, matchTabs(answer({ matches: both, decision: "unlisted" }))), "rules")
  const rules = matchTabs(answer({ matches: [match({ origin: "regex", list: undefined })] }))
  assert.equal(shownTab(undefined, rules), "rules")
  assert.equal(shownTab(undefined, matchTabs(answer())), "rules")
})

test("shownTab opens the blocklists where no rule decides and only they have a match", () => {
  assert.equal(shownTab(undefined, matchTabs(answer({ matches: [match({})] }))), "lists")
})

// A tab of the address wins, also where it has no match, so a link and Back show what they named.
test("shownTab keeps the tab of the address", () => {
  const rules = matchTabs(answer({ matches: [match({ origin: "regex", list: undefined })] }))
  assert.equal(shownTab("lists", rules), "lists")
  assert.equal(shownTab("rules", matchTabs(answer({ matches: [match({})] }))), "rules")
})

// The one line of a closed card: the list or the rule that leads it, and the key fact after what
// it does. A blocklist leads with the list and gives the rule. Every other rule leads with the
// rule and gives its place. "List hagezi-pro" and "Rule ads.example.com" name themselves, and the
// place of a rule, such as "Patterns", takes the label "Where".
test("cardLine leads a card of a blocklist with the list, and gives the rule", () => {
  const [row] = matchRows(answer({ matches: [match({ effect: "decides" })] }))
  assert.ok(row)
  assert.deepEqual(cardLine(row, "lists"), {
    lead: line("search.where.list", { list: "hagezi-pro" }),
    fact: line("search.rule", { rule: "ads.example.com" }),
    factLabel: null,
  })
})

test("cardLine leads every other card with the rule, and gives its place", () => {
  const [pattern] = matchRows(answer({ matches: [match({ origin: "regex", list: undefined, rule: "^ads\\." })] }))
  assert.ok(pattern)
  assert.deepEqual(cardLine(pattern, "rules"), {
    lead: line("search.rule", { rule: "^ads\\." }),
    fact: line("search.where.regex"),
    factLabel: "search.matches.where",
  })
  const [relay] = matchRows(answer({ matches: [match({ origin: "private-relay", list: undefined, rule: undefined })] }))
  assert.ok(relay)
  assert.deepEqual(cardLine(relay, "rules"), {
    lead: line("search.origin.private-relay"),
    fact: line("search.where.builtIn"),
    factLabel: "search.matches.where",
  })
})

test("a card of a blocklist with no rule gives its origin in words", () => {
  const [row] = matchRows(answer({ matches: [match({ rule: undefined })] }))
  assert.ok(row)
  assert.deepEqual(cardLine(row, "lists").fact, line("search.origin.source"))
})

// A tab with one rule opens its card at once. A tab with several shows each card closed. A click
// turns a card from that start.
test("cardOpen opens the one card of a tab, and closes each card of several", () => {
  assert.equal(cardOpen(1, false), true)
  assert.equal(cardOpen(1, true), false)
  assert.equal(cardOpen(2, false), false)
  assert.equal(cardOpen(5, true), true)
})

test("each row gives its origin in words, for the open card", () => {
  const rows = matchRows(
    answer({ matches: [match({ origin: "group", list: undefined }), match({ origin: laterWord("feed") })] }),
  )
  assert.deepEqual(
    rows.map((row) => row.origin),
    [line("search.origin.group"), line("search.origin.other", { origin: laterWord("feed") })],
  )
})
