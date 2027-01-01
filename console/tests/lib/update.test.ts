// What the update check found, as the part of the popup of the status icon: lib/update.ts, and
// its words. The rendered part is in tests/features/overview/health-status-icon.test.tsx. A test that
// reads a time sets the zone to UTC itself, so the time reads the same on every machine.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Info, Update } from "../../lib/api/info.ts"
import { isPrerelease, newerRelease, releaseUrl, updatePart } from "../../lib/update.ts"
import { english, laterWord, withZone } from "../helpers.ts"

// The words of the part. Each row is a key of common.json and its English text. A change of a word
// changes this table and common.json together.
const UPDATE_WORDS: readonly (readonly [string, string])[] = [
  ["update.waiting", "The first update check is still to come."],
  ["update.waitingNote", "It comes 1 to 10 minutes after the check turns on or after the server starts."],
  ["update.newer", "Tadoru {{latest}} is out. This server runs {{version}}."],
  ["update.newerPre", "Tadoru {{latest}} is out, as a pre-release. This server runs {{version}}."],
  ["update.preNote", "A pre-release is a test build before a release."],
  ["update.notes", "Release notes of {{latest}}"],
  ["update.none", "No release of Tadoru is newer than {{version}}."],
  ["update.noneThen", "No release of Tadoru was newer than {{version}} at {{time}}."],
  ["update.checked", "The last check ended at {{time}}."],
  ["update.failed", "The update check failed at {{time}}."],
  ["update.failedPlain", "The update check failed."],
  ["update.failedLast", "The last check failed at {{time}}."],
  ["update.foundThen", "The check of {{good}} found it. The last check failed at {{time}}."],
  ["update.toast", "Tadoru {{latest}} is out"],
  ["update.toastPre", "Tadoru {{latest}} is out, as a pre-release"],
  [
    "update.reason.connect",
    "The server cannot reach GitHub. Check the resolver of this machine and its route to the internet, or send the update check through a proxy on This node.",
  ],
  ["update.reason.proxy", "The proxy refused the check or did not answer. Check the proxy settings on This node."],
  [
    "update.reason.tls",
    "The secure connection (TLS) to GitHub failed. A proxy or a firewall that reads inside TLS needs its own certificate authority on the machine, or the clock of this machine is wrong.",
  ],
  [
    "update.reason.timeout",
    "GitHub did not answer in time. Check the speed of the route to the internet, or of the proxy.",
  ],
  [
    "update.reason.unavailable",
    "GitHub does not give the list of releases of Tadoru to a request with no login. No setting of this server changes that.",
  ],
  [
    "update.reason.limit",
    "GitHub limits the requests from this address for now. The check waits as long as GitHub asks.",
  ],
  [
    "update.reason.status",
    "GitHub gave an answer that the server does not expect. If it stays, a proxy or a firewall can answer in place of GitHub.",
  ],
  [
    "update.reason.body",
    "The answer of GitHub did not read as a list of releases. If it stays, a proxy or a firewall can answer in place of GitHub.",
  ],
  [
    "update.reason.version",
    "The version of this server does not read as a version, so the check cannot compare a release with it. Use a build of a release or of main.",
  ],
  ["update.reason.other", "The reason of the server: {{reason}}."],
]

const URL_120 = "https://github.com/bitcldr/tadoru/releases/tag/v1.2.0"
const URL_RC = "https://github.com/bitcldr/tadoru/releases/tag/v1.3.0-rc.1"
// 2026-11-25 10:14 and 2026-11-24 10:14, in UTC.
const CHECKED = Date.UTC(2026, 10, 25, 10, 14) / 1000
const GOOD = Date.UTC(2026, 10, 24, 10, 14) / 1000

const info = (update?: Update): Info => ({
  version: "0.1.0",
  contract: "3",
  started_at: 0,
  uptime_seconds: 60,
  ...(update ? { update } : {}),
})
const p = (key: string, values: Record<string, string | number> = {}) => ({ key, values })

const NEWER: Update = { state: "ok", checked_at: CHECKED, latest: "1.2.0", newer: true, url: URL_120 }
const KEPT: Update = {
  state: "failed",
  checked_at: CHECKED,
  good_at: GOOD,
  latest: "1.2.0",
  newer: true,
  reason: "timeout",
  url: URL_120,
}

test("each key of the part has the text of the table", () => {
  for (const [key, text] of UPDATE_WORDS) assert.equal(english(key), text, key)
})

test("each key that updatePart gives is in the table", () => {
  const reasons = ["connect", "proxy", "tls", "timeout", "unavailable", "limit", "status", "body", "version"] as const
  const updates: Update[] = [
    { state: "waiting" },
    NEWER,
    { ...NEWER, latest: "1.3.0-rc.1", url: URL_RC },
    { state: "ok", checked_at: CHECKED, newer: false },
    ...reasons.map((reason) => ({ ...KEPT, reason })),
    { state: "failed", checked_at: CHECKED, good_at: GOOD, newer: false, reason: laterWord("dns") },
    { state: "failed", checked_at: CHECKED, reason: "connect" },
    { state: "failed", reason: "connect" },
  ]
  const table = new Set(UPDATE_WORDS.map(([key]) => key))
  for (const update of updates) {
    const part = updatePart(info(update))
    assert.ok(part, update.state)
    for (const phrase of [part.main, ...(part.link ? [part.link.phrase] : []), ...part.notes]) {
      assert.ok(table.has(phrase.key), phrase.key)
    }
  }
  // Each reason gives its own line, so a swapped entry of the map fails here.
  for (const reason of reasons) {
    assert.deepEqual(updatePart(info({ ...KEPT, reason }))?.notes.at(-1), p(`update.reason.${reason}`), reason)
  }
})

test("the check off gives no part", () => {
  assert.equal(updatePart(info()), null)
  assert.equal(updatePart({ ...info(), update: null }), null)
})

test("waiting says that the first check is still to come", () => {
  assert.deepEqual(updatePart(info({ state: "waiting" })), {
    main: p("update.waiting"),
    link: null,
    notes: [p("update.waitingNote")],
  })
})

test("a good check with a newer release names it, with its link and the time of the check", () => {
  withZone("UTC", () => {
    assert.deepEqual(updatePart(info(NEWER)), {
      main: p("update.newer", { latest: "1.2.0", version: "0.1.0" }),
      link: { href: URL_120, phrase: p("update.notes", { latest: "1.2.0" }) },
      notes: [p("update.checked", { time: "2026-11-25 10:14" })],
    })
  })
})

test("a newer pre-release says so, and its note defines the word", () => {
  withZone("UTC", () => {
    assert.deepEqual(updatePart(info({ ...NEWER, latest: "1.3.0-rc.1", url: URL_RC })), {
      main: p("update.newerPre", { latest: "1.3.0-rc.1", version: "0.1.0" }),
      link: { href: URL_RC, phrase: p("update.notes", { latest: "1.3.0-rc.1" }) },
      notes: [p("update.preNote"), p("update.checked", { time: "2026-11-25 10:14" })],
    })
  })
})

test("a good check with no newer release says that none is newer", () => {
  withZone("UTC", () => {
    assert.deepEqual(updatePart(info({ state: "ok", checked_at: CHECKED, newer: false })), {
      main: p("update.none", { version: "0.1.0" }),
      link: null,
      notes: [p("update.checked", { time: "2026-11-25 10:14" })],
    })
  })
})

test("a failed check that keeps a newer release names it, when the check found it, and the reason", () => {
  withZone("UTC", () => {
    assert.deepEqual(updatePart(info(KEPT)), {
      main: p("update.newer", { latest: "1.2.0", version: "0.1.0" }),
      link: { href: URL_120, phrase: p("update.notes", { latest: "1.2.0" }) },
      notes: [
        p("update.foundThen", { good: "2026-11-24 10:14", time: "2026-11-25 10:14" }),
        p("update.reason.timeout"),
      ],
    })
  })
})

test("a kept pre-release gets the words of a pre-release too", () => {
  const part = updatePart(info({ ...KEPT, latest: "1.3.0-rc.1", url: URL_RC }))
  assert.equal(part?.main.key, "update.newerPre")
  assert.deepEqual(part?.notes[0], p("update.preNote"))
})

test("a failed check that keeps no newer release names the time of the good check", () => {
  withZone("UTC", () => {
    const update: Update = { state: "failed", checked_at: CHECKED, good_at: GOOD, newer: false, reason: "limit" }
    assert.deepEqual(updatePart(info(update)), {
      main: p("update.noneThen", { version: "0.1.0", time: "2026-11-24 10:14" }),
      link: null,
      notes: [p("update.failedLast", { time: "2026-11-25 10:14" }), p("update.reason.limit")],
    })
  })
})

test("a failed check with no good check gives the time and the reason", () => {
  withZone("UTC", () => {
    assert.deepEqual(updatePart(info({ state: "failed", checked_at: CHECKED, reason: "unavailable" })), {
      main: p("update.failed", { time: "2026-11-25 10:14" }),
      link: null,
      notes: [p("update.reason.unavailable")],
    })
  })
})

test("a reason of a newer server shows its word", () => {
  const part = updatePart(info({ state: "failed", checked_at: CHECKED, reason: laterWord("dns") }))
  assert.deepEqual(part?.notes, [p("update.reason.other", { reason: "dns" })])
})

test("a time that the answer does not give drops its note, and the console guesses none", () => {
  withZone("UTC", () => {
    assert.deepEqual(updatePart(info({ ...NEWER, checked_at: undefined }))?.notes, [])
    assert.deepEqual(updatePart(info({ state: "ok", newer: false }))?.notes, [])
    assert.deepEqual(updatePart(info({ state: "failed", reason: "connect" })), {
      main: p("update.failedPlain"),
      link: null,
      notes: [p("update.reason.connect")],
    })
    const kept = updatePart(info({ ...KEPT, good_at: undefined }))
    assert.deepEqual(kept?.notes, [p("update.failedLast", { time: "2026-11-25 10:14" }), p("update.reason.timeout")])
    const none = updatePart(info({ state: "failed", checked_at: CHECKED, newer: false, reason: "limit" }))
    assert.deepEqual(none?.main, p("update.none", { version: "0.1.0" }))
  })
})

test("a newer release with no latest gives no part, because the part cannot name it", () => {
  assert.equal(updatePart(info({ ...NEWER, latest: undefined, url: undefined })), null)
  assert.equal(updatePart(info({ ...KEPT, latest: null })), null)
})

test("a link that releaseUrl refuses drops the link, and the main line stays", () => {
  const part = updatePart(info({ ...NEWER, url: "http://github.com/bitcldr/tadoru/releases/tag/v1.2.0" }))
  assert.equal(part?.link, null)
  assert.equal(part?.main.key, "update.newer")
})

test("a state of a newer server gives no part", () => {
  assert.equal(updatePart(info({ state: laterWord("later") })), null)
})

test("the field of the server decides: a plain tag that the server flags gives the pre-release words", () => {
  const flagged = { ...NEWER, prerelease: true }
  assert.equal(updatePart(info(flagged))?.main.key, "update.newerPre")
  assert.deepEqual(updatePart(info(flagged))?.notes[0], p("update.preNote"))
  assert.equal(newerRelease(info(flagged))?.prerelease, true)
})

test("the field of the server decides: a tag with a - that the server does not flag gives no pre-release words", () => {
  withZone("UTC", () => {
    const plain = { ...NEWER, latest: "1.3.0-rc.1", url: URL_RC, prerelease: false }
    assert.equal(updatePart(info(plain))?.main.key, "update.newer")
    assert.deepEqual(updatePart(info(plain))?.notes, [p("update.checked", { time: "2026-11-25 10:14" })])
    assert.equal(newerRelease(info(plain))?.prerelease, false)
  })
})

test("a kept release of a failed check takes the field too", () => {
  assert.equal(updatePart(info({ ...KEPT, prerelease: true }))?.main.key, "update.newerPre")
  assert.equal(
    updatePart(info({ ...KEPT, latest: "1.3.0-rc.1", url: URL_RC, prerelease: false }))?.main.key,
    "update.newer",
  )
})

test("an absent field falls back to the - rule of an older server", () => {
  assert.equal(updatePart(info({ ...NEWER, latest: "1.3.0-rc.1", url: URL_RC }))?.main.key, "update.newerPre")
  assert.equal(updatePart(info(NEWER))?.main.key, "update.newer")
  assert.equal(newerRelease(info({ ...NEWER, latest: "1.3.0-rc.1", url: URL_RC }))?.prerelease, true)
})

test("isPrerelease reads the - of the version", () => {
  assert.equal(isPrerelease("1.3.0-rc.1"), true)
  assert.equal(isPrerelease("0.1.0-alpha.1"), true)
  assert.equal(isPrerelease("1.3.0"), false)
})

test("releaseUrl gives a URL of https: alone", () => {
  assert.equal(releaseUrl(NEWER), URL_120)
  for (const url of ["http://github.com/x", "javascript:alert(1)", "/releases/tag/v1.2.0", "not a url", ""]) {
    assert.equal(releaseUrl({ ...NEWER, url }), null, url)
  }
  assert.equal(releaseUrl({ state: "ok", newer: false }), null)
})

test("newerRelease gives the newer release of a good check and of a failed one that keeps it", () => {
  assert.deepEqual(newerRelease(info(NEWER)), { latest: "1.2.0", url: URL_120, prerelease: false })
  assert.deepEqual(newerRelease(info(KEPT)), { latest: "1.2.0", url: URL_120, prerelease: false })
  assert.deepEqual(newerRelease(info({ ...NEWER, latest: "1.3.0-rc.1", url: URL_RC })), {
    latest: "1.3.0-rc.1",
    url: URL_RC,
    prerelease: true,
  })
})

test("newerRelease gives null where no newer release is known, or where its link fails", () => {
  const none: Update[] = [
    { state: "waiting" },
    { state: "ok", checked_at: CHECKED, newer: false },
    { state: "failed", checked_at: CHECKED, good_at: GOOD, newer: false, reason: "limit" },
    { state: "failed", checked_at: CHECKED, reason: "connect" },
    { ...NEWER, latest: undefined },
    { ...NEWER, url: "http://github.com/x" },
  ]
  assert.equal(newerRelease(info()), null)
  for (const update of none) assert.equal(newerRelease(info(update)), null, JSON.stringify(update))
})
