// Holds the words of the blocklists page to WORDS, its table of words. Each key of the table has
// its text in common.json, and each key that the helpers of features/blocklists/ can give has a
// text.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { SourceReport } from "../../../lib/api/blocklists.ts"
import { refreshAllSummary, type RunOutcome } from "../../../features/blocklists/refresh-run.ts"
import { actionWords } from "../../../features/blocklists/sources.ts"
import {
  acceptQuestion,
  attemptOf,
  countParts,
  fetchedPhrase,
  intervalPhrase,
  passPhrase,
  rowLabels,
  troubleLines,
  ruleParts,
  stateInfoKey,
  stateOf,
  unreadParts,
} from "../../../features/blocklists/view.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { english } from "../../helpers.ts"

// The words of the Blocklists page. Each row is a key of common.json and its English text. A change
// of a word changes this table and common.json together.
const WORDS: readonly (readonly [string, string])[] = [
  ["blocklists.title", "Blocklists"],
  [
    "blocklists.intro",
    "Add the lists of names that this server blocks or allows, such as lists of ads and trackers, and see whether each one works.",
  ],
  ["blocklists.totalLists", "{{count, number}} lists"],
  ["blocklists.totalRules", "{{count, number}} rules"],
  ["blocklists.totalSize", "{{size}} in memory"],
  ["blocklists.readAgain", "Read again"],
  ["blocklists.list", "List"],
  ["blocklists.state", "State"],
  ["blocklists.rules", "Rules"],
  ["blocklists.size", "Size"],
  ["blocklists.lastRead", "Last read"],
  ["blocklists.stateOf.ok", "Serving"],
  ["blocklists.stateOf.old", "Serves its old copy"],
  ["blocklists.panel.about", "What the server does with this list, and the counts of its copy."],
  ["blocklists.panel.actions", "Actions"],
  ["blocklists.panel.copy", "Copy"],
  ["blocklists.open", "Show {{id}}"],
  ["blocklists.stateOf.refused", "Refused"],
  ["blocklists.stateOf.empty", "No rules"],
  ["blocklists.stateOf.other", "{{state}}"],
  ["blocklists.attempt.read", "Read"],
  ["blocklists.attempt.unchanged", "Unchanged"],
  ["blocklists.attempt.recompiled", "Recompiled"],
  ["blocklists.attempt.refused", "Refused"],
  ["blocklists.attempt.unreachable", "Unreachable"],
  ["blocklists.attempt.failed", "Failed"],
  ["blocklists.attempt.other", "{{state}}"],
  ["blocklists.attempt.none", "Not read yet"],
  ["blocklists.sameAs", "Same list as {{id}}"],
  ["blocklists.notStored", "The server did not save this list to disk. A restart loses it."],
  ["blocklists.everyHours", "Read every {{count, number}} hours"],
  ["blocklists.everyMinutes", "Read every {{count, number}} minutes"],
  ["blocklists.details", "Details"],
  ["blocklists.fetchedAt", "The copy of {{time}}"],
  ["blocklists.counts.lines", "{{count, number}} lines"],
  ["blocklists.counts.candidates", "{{count, number}} lines meant as rules"],
  ["blocklists.counts.duplicates", "{{count, number}} duplicates"],
  ["blocklists.counts.ignored", "{{count, number}} comments and blank lines"],
  ["blocklists.counts.unsupported", "{{count, number}} rules in a syntax that the server cannot read"],
  ["blocklists.counts.invalid", "{{count, number}} lines with no usable name"],
  ["blocklists.counts.cancelled", "{{count, number}} rules that a badfilter line took out"],
  ["blocklists.counts.cancelsUnmatched", "{{count, number}} badfilter lines that matched no rule"],
  ["blocklists.unread.modifier", "{{count, number}} rules with a modifier"],
  ["blocklists.unread.regex", "{{count, number}} regular expressions"],
  ["blocklists.unread.wildcard", "{{count, number}} rules with a wildcard"],
  ["blocklists.unread.leadingDot", "{{count, number}} rules that start with a dot"],
  ["blocklists.unread.cosmetic", "{{count, number}} rules for the elements of a page"],
  ["blocklists.unread.url", "{{count, number}} rules for a URL"],
  ["blocklists.unread.other", "{{count, number}} rules of another shape"],
  ["blocklists.notRunning", "This server keeps no blocklists."],
  ["blocklists.refresh", "Refresh"],
  ["blocklists.refreshAll", "Refresh all"],
  ["blocklists.refreshing", "Refreshing {{current, number}} of {{total, number}}"],
  ["blocklists.accept", "Accept this copy"],
  ["blocklists.noChecksum", "The server did not read all of this copy, so it cannot be accepted."],
  ["blocklists.askAccept", "Serve the refused copy of {{id}}?"],
  ["blocklists.askAcceptDetail", "{{problem}} The server skips four of its checks for this one copy."],
  ["blocklists.askAcceptDetailNone", "The server skips four of its checks for this one copy."],
  ["blocklists.askAcceptButton", "Serve this copy"],
  ["blocklists.serves", "{{id}} serves {{count, number}} rules"],
  ["blocklists.servesNone", "{{id}} serves no rules"],
  ["blocklists.keepsOld", "{{id}} still serves its last good copy"],
  ["blocklists.running", "The read of {{id}} goes on. Read again in a minute."],
  ["blocklists.refreshed", "{{count, number}} lists refreshed"],
  ["blocklists.refreshingAll", "Refreshing all lists"],
  ["blocklists.refreshPartly", "{{done, number}} of {{count, number}} lists refreshed"],
  ["blocklists.notKept", "Changed or removed during the run, so nothing was kept: {{ids}}."],
  ["blocklists.runGoesOn", "The run goes on. The page reads the lists again until it ends."],
  ["blocklists.runLate", "The run still goes on. Read again in a minute."],
  [
    "blocklists.refreshFault",
    "{{done, number}} of {{count, number}} lists refreshed. A fault ended the run. Read the log of the server.",
  ],
  [
    "blocklists.refreshFaultUnread",
    "A fault ended the run. The lists before it keep what they read. Read the log of the server.",
  ],
  ["blocklists.refreshBusy", "No list was refreshed. Try again in a moment."],
  ["blocklists.refreshNone", "No list was refreshed."],
  ["blocklists.saveWaits", 'The save waits until "Refresh all" ends.'],
  ["blocklists.empty", "No blocklists yet."],
  [
    "blocklists.emptyHelp",
    "A blocklist names the ads and the trackers that the server blocks. Pick one that the server knows, or add a list by its address.",
  ],
  ["blocklists.emptyViewer", "A person who can change the blocklists can add a list."],
  ["blocklists.add", "Add a list"],
  ["blocklists.edit", "Edit"],
  ["blocklists.moveUp", "Move up"],
  ["blocklists.moveDown", "Move down"],
  ["blocklists.remove", "Remove"],
  ["blocklists.undo", "Undo"],
  ["blocklists.rowActions", "Actions of {{id}}"],
  ["blocklists.notReadYet", "Not read yet"],
  ["blocklists.stateUnknown", "State unknown"],
  ["blocklists.conflict", "Another change of blocking.toml came first, in revision {{revision}}."],
  ["lists.keepMine", "Keep your list"],
  ["lists.takeTheirs", "Take the list of revision {{revision}}"],
  ["blocklists.pickFirst", "Pick a list first: keep your list, or take the list of the newer revision."],
  ["blocklists.toDevices", "Open the Devices page"],
  ["blocklists.reviewAbout", '"Save changes" sends the new list of blocklists to the server.'],
  ["blocklists.askRemove", "Remove {{id}}?"],
  ["blocklists.askRemoveDetail", "After the save, the server stops blocking the names of this list."],
  [
    "blocklists.askRemoveGroups_one",
    "The group {{groups}} names this list. The server refuses the save until it stops naming it.",
  ],
  [
    "blocklists.askRemoveGroups",
    "The groups {{groups}} name this list. The server refuses the save until they stop naming it.",
  ],
  ["blocklists.mark.new", "new"],
  ["blocklists.mark.changed", "changed"],
  ["blocklists.mark.moved", "moved"],
  ["blocklists.mark.removed", "removed"],
  ["blocklists.dialog.newTitle", "Add a list"],
  ["blocklists.dialog.editTitle", "Change {{id}}"],
  ["blocklists.dialog.id", "Name"],
  ["blocklists.dialog.where", "Where the list is"],
  ["blocklists.dialog.url", "A web address"],
  ["blocklists.dialog.path", "A file in the config root"],
  ["blocklists.dialog.urlLabel", "Web address"],
  ["blocklists.dialog.pathLabel", "File"],
  ["blocklists.dialog.format", "Read as"],
  ["blocklists.dialog.formatOf.auto", "Find the format of each line"],
  ["blocklists.dialog.formatOf.abp", "Adblock Plus"],
  ["blocklists.dialog.exceptions", "Its allow rules cancel"],
  ["blocklists.dialog.exceptionsOf.source", "Blocks of this list only"],
  ["blocklists.dialog.exceptionsOf.global", "Blocks of every list"],
  ["blocklists.dialog.subtree", "Block the names under each name"],
  ["blocklists.dialog.refresh", "Read every"],
  ["blocklists.dialog.checks", "Checks of a new copy"],
  ["blocklists.dialog.idTaken", "Another list has this name."],
  ["blocklists.dialog.gate.max_source_bytes", "Largest copy, in bytes"],
  ["blocklists.dialog.gate.max_invalid_percent", "Most unreadable lines, in percent"],
  ["blocklists.dialog.gate.min_rules", "Fewest rules"],
  ["blocklists.dialog.gate.min_share_percent", "Least share of the old copy, in percent"],
  ["blocklists.dialog.gate.max_compiled_bytes", "Largest compiled set, in bytes"],
  ["blocklists.dialog.gate.max_count_drift_percent", "Most rules short of the declared count, in percent"],
  [
    "blocklists.dialog.help.id",
    "Lower case letters, digits and hyphens, 40 at most. The query log names each block by it.",
  ],
  [
    "blocklists.dialog.help.path",
    "A file in the config root of the server, such as lists/mine.txt. The config root is the directory that holds the settings files of the server. The file must be there already.",
  ],
  ["blocklists.dialog.help.subtree", "A rule for example.com also blocks ads.example.com."],
  [
    "blocklists.stateInfo.refused",
    'The list blocks nothing now. A check of the server refused the copy that it read, and no older copy of the list serves now. The line under the row says which check. For example, a list from a web address with 3 rules fails "Fewest rules", which asks for 100 by default.',
  ],
  [
    "blocklists.stateInfo.old",
    "The last read of the list failed, so the server keeps the copy that it had before. The line under the row says why. An old copy still blocks, or allows, its names, and misses what the publisher changed since.",
  ],
  [
    "blocklists.dialog.help.url",
    "The address of the list. It must start with https://, so that nobody on the way can change the list. For example, https://example.com/lists/ads.txt.",
  ],
  [
    "blocklists.dialog.help.format",
    'How the server reads the lines of the list. "Find the format of each line" reads plain names, hosts lines such as 0.0.0.0 ads.example.com, and Adblock Plus rules such as ||ads.example.com^. "Adblock Plus" reads only Adblock Plus rules and counts the other lines, so a list that changed its format shows in the counts of "Details". Most lists work with the first choice.',
  ],
  [
    "blocklists.dialog.help.exceptions",
    'An allow rule of a list is a line such as @@||good.example.com^. With "Blocks of this list only", it cancels only the blocks of this list. With "Blocks of every list", it cancels the blocks of all lists, so pick it only for a list that you trust. For example, an ads list can then allow a name that a malware list blocks.',
  ],
  [
    "blocklists.dialog.help.refresh_hours",
    'Hours between two reads of this list, from 1 to 8760. A number here wins over the time that the list names itself. Empty takes "Read the lists every" of the Blocking settings, 24 hours by default, and then a list that names a shorter time of its own is read more often. For example, 6 reads the list four times a day.',
  ],
  [
    "blocklists.dialog.help.max_source_bytes",
    'The most bytes that one copy of this list can hold. The server refuses a larger copy, and the list keeps its old copy. Empty takes "Largest copy" of the Blocking settings, 64 MiB by default. For example, 134217728 is 128 MiB, the highest value.',
  ],
  [
    "blocklists.dialog.help.max_invalid_percent",
    'How much of a copy can be lines that are not names. Empty takes "Most unreadable lines" of the Blocking settings, 20 percent by default, and 100 turns the check off. For example, an error page of a proxy in place of the list is many such lines, so the server refuses it.',
  ],
  [
    "blocklists.dialog.help.min_share_percent",
    'How much of the rules of the old copy a new copy must still hold. Empty takes "Least share of the old copy" of the Blocking settings, 50 percent by default, and 0 turns the check off. For example, with 50, a copy that lost more than half of its names overnight is refused.',
  ],
  [
    "blocklists.dialog.help.max_compiled_bytes",
    'The most memory that the rules of this list can take, after the server builds them from the copy. Empty takes "Largest compiled set" of the Blocking settings, 256 MiB by default, which is also the highest value. For example, a list of 2.4 million names takes about 50 MiB.',
  ],
  [
    "blocklists.dialog.help.max_count_drift_percent",
    'How far a copy can fall short of the count of rules that its own header gives. Empty takes "Most rules short of the count" of the Blocking settings, 5 percent by default, and 100 turns the check off. For example, a download that stopped half way falls short, so the server refuses it.',
  ],
]

test("each key of the table has the text of the table", () => {
  const rows = WORDS
  assert.ok(rows.length >= 55, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = WORDS.map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, such as "1 list", in the key that
// ends in "_one". The form for one says the same with no plural.
test("each text with a count has a form for one", () => {
  for (const [key, text] of WORDS) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

test("the empty page of the blocklists is gone", () => {
  assert.equal(english("emptyPage.blocklists"), undefined)
})

const PASS_FAILED = { type: "/problems/pass-failed", title: "The pass failed", status: 500 }

// The buttons of the three actions, which features/blocklists/actions.tsx
// names with these keys.
test("each action of the page has its text", () => {
  const texts: Record<string, string> = {
    "blocklists.refresh": "Refresh",
    "blocklists.refreshAll": "Refresh all",
    "blocklists.refreshing": "Refreshing {{current, number}} of {{total, number}}",
    "blocklists.refreshingAll": "Refreshing all lists",
    "blocklists.runGoesOn": "The run goes on. The page reads the lists again until it ends.",
    "blocklists.accept": "Accept this copy",
    "blocklists.askAcceptButton": "Serve this copy",
    "blocklists.noChecksum": "The server did not read all of this copy, so it cannot be accepted.",
  }
  for (const [key, text] of Object.entries(texts)) {
    assert.equal(english(key), text, key)
  }
})

// An error says what to do.
test("each failed toast of Refresh all says what to do", () => {
  const texts: Record<string, string> = {
    "blocklists.refreshFault":
      "{{done, number}} of {{count, number}} lists refreshed. A fault ended the run. Read the log of the server.",
    "blocklists.refreshFaultUnread":
      "A fault ended the run. The lists before it keep what they read. Read the log of the server.",
    "blocklists.refreshBusy": "No list was refreshed. Try again in a moment.",
  }
  for (const [key, text] of Object.entries(texts)) {
    assert.equal(english(key), text, key)
  }
})

test("each key that the helpers give has a text", () => {
  const counts = {
    lines: 1,
    candidates: 1,
    duplicates: 1,
    ignored: 1,
    unsupported: 1,
    invalid: 1,
    cancelled: 1,
    cancels_unmatched: 1,
    unread: { modifier: 1, regex: 1, wildcard: 1, leading_dot: 1, cosmetic: 1, url: 1, other: 1 },
  }
  const source: SourceReport = {
    id: "tiny",
    action: "block",
    uploaded: false,
    origin: "lists/tiny.txt",
    state: "refused",
    serving: { rules: 3, bytes: 40, fetched_at: 1, counts },
    last_attempt: { state: "refused", at: 1, refused: "a".repeat(64), same_body_as: "other", stored: false },
    interval_minutes: 90,
  }
  const lines = troubleLines(source, false).flatMap((line) => (line.kind === "phrase" ? [line] : []))
  const question = acceptQuestion(source)
  // The line under the toast of a run that kept nothing for a source is a
  // text of common.json.
  const partly = refreshAllSummary({
    kind: "done",
    sources: [
      { id: "a", outcome: "ran" },
      { id: "b", outcome: "removed" },
    ],
  })
  const kept = partly && "detail" in partly ? partly.detail : null
  assert.ok(
    kept !== null && typeof kept === "object" && "key" in kept,
    "the line of a source that kept nothing is a text of common.json",
  )
  const notKept: Phrase = kept

  const problemQuestion = acceptQuestion({ ...source, last_attempt: { state: "refused", at: 1, problem: "Too few" } })
  const phrases: (Phrase | null)[] = [
    ...["ok", "refused", "empty", "something-new"].map((state) => stateOf({ ...source, state: state as never })),
    ...["read", "unchanged", "recompiled", "refused", "unreachable", "failed", "something-new"].map((state) =>
      attemptOf({ state: state as never, at: 1 }),
    ),
    attemptOf(undefined),
    ...(["block", "allow"] as const).flatMap((action) =>
      [stateOf(source), stateOf({ ...source, state: "ok" })].map((word) => ({
        key: stateInfoKey(word, action) ?? "",
        values: {},
      })),
    ),
    ...rowLabels({ id: "tiny", action: "allow" }),
    ...rowLabels({ id: "tiny", action: "redirect" }),
    ...ruleParts({ lists: 2, rules: 3, bytes: 40, byAction: null }),
    ...ruleParts({ lists: 2, rules: 3, bytes: 40, byAction: { block: 3, allow: 0 } }),
    ...(["block", "allow"] as const).flatMap((action) =>
      Object.values(actionWords(action)).map((key) => ({ key, values: {} })),
    ),
    ...lines,
    intervalPhrase(480),
    fetchedPhrase(source.serving),
    ...countParts(counts),
    ...unreadParts(counts.unread),
    question.question,
    question.detail,
    problemQuestion.detail,
    passPhrase("tiny", { kind: "done", source: { ...source, state: "ok" } }, false),
    passPhrase("tiny", { kind: "done", source }, false),
    passPhrase(
      "tiny",
      { kind: "done", source: { ...source, state: "ok", last_attempt: { state: "read", at: 1 } } },
      false,
    ),
    passPhrase("tiny", { kind: "running" }, false),
    ...summaries(),
    notKept,
  ]
  assert.ok(lines.length >= 1, `troubleLines gave only ${lines.length} lines`)
  for (const phrase of phrases) {
    assert.ok(phrase, "a helper gave no phrase")
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

// The phrase of each toast of "Refresh all" that has words of the console.
function summaries(): (Phrase | null)[] {
  const outcomes: RunOutcome[] = [
    { kind: "done", sources: [{ id: "a", outcome: "ran" }] },
    { kind: "done", sources: [{ id: "a", outcome: "superseded" }] },
    { kind: "ended", refreshed: 3 },
    { kind: "late" },
    { kind: "failed", refreshed: 1, count: 3, problem: PASS_FAILED },
    { kind: "failed", refreshed: null, count: 3, problem: PASS_FAILED },
    { kind: "refused", problem: { ...PASS_FAILED, status: 409 } },
    { kind: "refused", problem: { ...PASS_FAILED, status: 503 } },
  ]
  return [
    ...outcomes.map((outcome) => {
      const summary = refreshAllSummary(outcome)
      return summary && "key" in summary ? summary : null
    }),
    { key: "blocklists.runGoesOn", values: {} },
    { key: "blocklists.refreshingAll", values: {} },
    { key: "blocklists.saveWaits", values: {} },
  ]
}
