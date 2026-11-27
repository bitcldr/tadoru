// The words of the tries and "Refresh now" of a learned stub, on the page of one zone. tests/features/zones/words.test.ts reads this table. Each row is a key of
// common.json and its English text. A change of a word changes this table and common.json together.
export const ZONE_KINDS_WORDS: readonly (readonly [string, string])[] = [
  ["zones.stub.lastTry", "Last try"],
  ["zones.stub.lastTryNotYet", "Not yet in this run of the server"],
  ["zones.stub.tryOf.succeeded", "Worked"],
  ["zones.stub.tryOf.failed", "Failed"],
  ["zones.stub.tryOf.other", "{{state}}"],
  ["zones.stub.running", "Refresh runs"],
  ["zones.stub.runningNow", "A refresh runs now. Read the zone again for its result."],
  ["zones.stub.refreshFrom", "Refresh now works from"],
  [
    "zones.stub.refreshFromHelp",
    "An ask before this time starts nothing. The timers of the stub keep their own times.",
  ],
  ["zones.stub.refreshNow.action", "Refresh now"],
  ["zones.stub.refreshNow.started", "The refresh started. Read the zone again for its result."],
  ["zones.stub.refreshNow.queued", "The refresh waits for a free place, and starts at the next one."],
  ["zones.stub.refreshNow.running", "A refresh runs already. Read the zone again for its result."],
  ["zones.stub.refreshNow.floor", "A try started less than a minute ago, so nothing started. Ask again from {{time}}."],
  [
    "zones.stub.refreshNow.floorSoon",
    "A try started less than a minute ago, so nothing started. Ask again in a minute.",
  ],
  [
    "zones.stub.refreshNow.pending",
    "The server does not follow this stub yet, as for a moment after a change. Ask again.",
  ],
  ["zones.stub.refreshNow.busy", "The server is busy, and nothing started. Ask again."],
  [
    "zones.stub.refreshNow.notRunning",
    "No task refreshes the stubs, so nothing started. The server log says why. A restart of the server starts it again.",
  ],
]
