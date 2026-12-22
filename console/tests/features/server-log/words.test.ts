// Holds the words of the server log to WORDS, its table of words. Each key of the table has its
// text in common.json, and each key that the helpers of features/server-log/ give has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import { levelWord } from "../../../features/server-log/lines.ts"
import { SERVER_LOG_LEVELS, SERVER_LOG_RANGES } from "../../../lib/polling/server-log-filters.ts"
import { english } from "../../helpers.ts"

// The words of the Server log page. Each row is a key of common.json and its English text. A change
// of a word changes this table and common.json together.
const WORDS: readonly (readonly [string, string])[] = [
  ["nav.serverLog", "Server log"],
  ["serverLog.title", "Server log"],
  ["serverLog.intro", "The recent lines of the log of this server, newest first, from its last start."],
  ["serverLog.closed", "Only an operator or an administrator can read the server log."],
  ["serverLog.range.label", "Time range"],
  ["serverLog.range.15m", "Last 15 minutes"],
  ["serverLog.range.1h", "Last hour"],
  ["serverLog.range.24h", "Last 24 hours"],
  ["serverLog.range.all", "Everything"],
  ["serverLog.level.label", "Level"],
  ["serverLog.level.error", "Error"],
  ["serverLog.level.warn", "Warning"],
  ["serverLog.level.info", "Info"],
  ["serverLog.level.debug", "Debug"],
  ["serverLog.level.trace", "Trace"],
  ["serverLog.gives.error", "Errors only"],
  ["serverLog.gives.warn", "Warning and worse"],
  ["serverLog.gives.info", "Info and worse"],
  ["serverLog.gives.debug", "Debug and worse"],
  ["serverLog.gives.trace", "Every level"],
  ["serverLog.levelInfo.error", "A part of the server failed, and needs a look."],
  ["serverLog.levelInfo.warn", "Something is wrong, and the server goes on."],
  ["serverLog.levelInfo.info", "A normal event, such as a start, a change or a failed login."],
  ["serverLog.levelInfo.debug", "Detail that helps to find a fault."],
  ["serverLog.levelInfo.trace", "Each step of the server, with each query."],
  ["serverLog.levelTip", "What each level means"],
  [
    "serverLog.timeInfo",
    "The time in the time zone of this browser. An open line also shows the time as the log wrote it, which can be UTC.",
  ],
  [
    "serverLog.kept",
    "The server keeps only the lines that its log writes. The setting Log level of This node sets them, unless the environment variable TADORU_LOG sets them.",
  ],
  ["serverLog.keptLink", "Log level on This node"],
  ["serverLog.find.label", "Find lines"],
  ["serverLog.find.hint", "Text in a line"],
  ["serverLog.find.clear", "Clear the text"],
  ["serverLog.about", "About the server log"],
  [
    "serverLog.findHelp",
    "The search finds the lines that hold your text, also in their time, level and source. The letters A to Z match in either case.",
  ],
  ["serverLog.source", "Source"],
  ["serverLog.on.label", "Filters that are on"],
  ["serverLog.on.filter", "{{name}}: {{value}}"],
  ["serverLog.on.remove", "Take this filter off"],
  ["serverLog.on.clear", "Clear filters"],
  ["serverLog.column.time", "Time"],
  ["serverLog.column.level", "Level"],
  ["serverLog.column.message", "Message"],
  ["serverLog.rows", "Lines of the server log"],
  ["serverLog.open", "Open the line of {{time}}"],
  ["serverLog.panel.title", "Line of the server log"],
  ["serverLog.panel.about", "The level, the time, the source and the whole text of one line."],
  ["serverLog.panel.whole", "The line as the log wrote it"],
  ["serverLog.panel.actions", "Actions"],
  ["serverLog.panel.bySource", "Show only this source"],
  ["serverLog.panel.copy", "Copy this line"],
  ["serverLog.panel.copied", "Line copied"],
  ["serverLog.panel.copyFailed", "The browser did not copy the line. Select its text in the panel, and copy it."],
  ["serverLog.newLines", "{{count}} new lines. Show the newest"],
  ["serverLog.newLines_one", "{{count}} new line. Show the newest"],
  ["serverLog.newMore", "More than {{size}} new lines. Show the newest"],
  [
    "serverLog.lost",
    "{{count}} lines of the log never reached the recent lines since the server started. Standard output or the log file can still hold some of them.",
  ],
  [
    "serverLog.lost_one",
    "{{count}} line of the log never reached the recent lines since the server started. Standard output or the log file can still hold it.",
  ],
  ["serverLog.stopped", "The log of the server stopped after a fault, so no new line comes until the server restarts."],
  ["serverLog.restarted", "The server started again, so the lines from before its start are gone."],
  ["serverLog.end", "No older lines. The oldest line that the server keeps is from {{time}}."],
  ["serverLog.endRange", "No older lines in this time range."],
  ["serverLog.empty", "No lines of this level in this time range."],
  ["serverLog.emptyQuieter", "A quieter level can show more lines, where the log writes them."],
  ["serverLog.emptyByText", "No lines of this level match the text in this time range."],
  ["serverLog.emptyBySource", "No lines of this level match the source in this time range."],
  ["serverLog.emptyByBoth", "No lines of this level match the text and the source in this time range."],
  ["serverLog.emptyOther", "Another text or source can show more lines."],
  ["serverLog.emptyOtherQuieter", "Another text or source, or a quieter level, can show more lines."],
  ["serverLog.none", "The server has no recent lines yet."],
  ["serverLog.gone", "The server no longer keeps these lines."],
  ["serverLog.busy", "The server already runs two reads of its log. Try again in a moment."],
  [
    "serverLog.unavailable",
    "The server cannot give its recent lines now. Read its log on the machine, such as with journalctl.",
  ],
  ["serverLog.pages.label", "Pages of the server log"],
  ["serverLog.pages.size", "Lines per page"],
]

test("each key of the table has the text of the table", () => {
  const rows = WORDS
  assert.ok(rows.length >= 50, `the table gave only ${rows.length} rows`)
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

test("each level and each range has its words", () => {
  for (const level of SERVER_LOG_LEVELS) {
    assert.equal(typeof english(levelWord(level).key), "string", level)
    assert.equal(typeof english(`serverLog.gives.${level}`), "string", level)
    assert.equal(typeof english(`serverLog.levelInfo.${level}`), "string", level)
  }
  for (const range of SERVER_LOG_RANGES) assert.equal(typeof english(`serverLog.range.${range}`), "string", range)
})

// Each value of a text is one that the page gives, so no text shows a bare {{value}}. "size" is the
// size of a page, which a full count of new lines reached.
test("each value of a text of the table is a count, a size, a time or a filter", () => {
  for (const [key, text] of WORDS) {
    for (const [, name] of text.matchAll(/\{\{(\w+)/g))
      assert.ok(["count", "size", "time", "name", "value"].includes(name ?? ""), `${key}: ${name}`)
  }
})

// The words of the server log are all in the group serverLog, and the page name in nav.
test("the table holds the group of the page alone", () => {
  for (const [key] of WORDS) {
    assert.ok(key === "nav.serverLog" || key.startsWith("serverLog."), key)
  }
})
