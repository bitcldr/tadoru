// Holds the words of the server log to WORDS, the table "Words on the screen" of its design. Each
// key of the table has its text in common.json, and each key that the helpers of
// features/server-log/ give has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import { levelWord } from "../../../features/server-log/lines.ts"
import { SERVER_LOG_LEVELS, SERVER_LOG_RANGES } from "../../../lib/polling/server-log-filters.ts"
import { english } from "../../helpers.ts"

// A copy of the table "Words on the screen" of the design page "Server Log" of the console. The
// design leaves this repository (decision 918), so the test reads no page of it. A change of the
// table changes the design page, this copy and common.json together.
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
  ["serverLog.gives.error", "Errors only."],
  ["serverLog.gives.warn", "Warning and the more serious levels."],
  ["serverLog.gives.info", "Info and the more serious levels."],
  ["serverLog.gives.debug", "Debug and the more serious levels."],
  ["serverLog.gives.trace", "Every level."],
  ["serverLog.levelInfo.error", "A part of the server failed, and needs a look."],
  ["serverLog.levelInfo.warn", "Something is wrong, and the server goes on."],
  ["serverLog.levelInfo.info", "A normal event, such as a start, a change or a failed login."],
  ["serverLog.levelInfo.debug", "Detail that helps to find a fault."],
  ["serverLog.levelInfo.trace", "Each step of the server, with each query."],
  ["serverLog.levelTip", "What each level means"],
  [
    "serverLog.timeInfo",
    "The time in the time zone of this browser. The line shows the time as the log wrote it, which can be UTC.",
  ],
  [
    "serverLog.kept",
    "The server keeps only the lines that its log writes. The setting Log level of This node sets them, unless the environment variable TADORU_LOG sets them.",
  ],
  ["serverLog.keptLink", "Log level on This node"],
  ["serverLog.column.time", "Time"],
  ["serverLog.column.level", "Level"],
  ["serverLog.column.line", "Line"],
  ["serverLog.rows", "Lines of the server log"],
  ["serverLog.whole", "Show the whole line"],
  ["serverLog.less", "Show less"],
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
test("each value of a text of the table is a count, a size or a time", () => {
  for (const [key, text] of WORDS) {
    for (const [, name] of text.matchAll(/\{\{(\w+)/g))
      assert.ok(name === "count" || name === "size" || name === "time", `${key}: ${name}`)
  }
})

// The words of the server log are all in the group serverLog, and the page name in nav.
test("the table holds the group of the page alone", () => {
  for (const [key] of WORDS) {
    assert.ok(key === "nav.serverLog" || key.startsWith("serverLog."), key)
  }
})
