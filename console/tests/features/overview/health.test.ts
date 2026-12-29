import assert from "node:assert/strict"
import { test } from "node:test"

import type { Health } from "../../../lib/api/health.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import type { Info } from "../../../lib/api/info.ts"
import type { InnerSwitch, Switch } from "../../../lib/blocking/switch.ts"
import {
  type HealthProblem,
  healthLevel,
  healthProblems,
  lineProblems,
  listedProblems,
  needsClock,
  problemHelp,
  problemLink,
} from "../../../features/overview/health.ts"
import { faultGroup } from "../../../features/shared-keys/view.ts"
import { english, laterWord, readFixture, sessionOf, withZone } from "../../helpers.ts"

// 2026-10-18 21:00:00 UTC. The tests run with TZ=UTC.
const NOW = Date.UTC(2026, 9, 18, 21, 0, 0)
const DAY_SECONDS = 86_400

const BASE: Health = { live: true, revision: 7, listen: ["0.0.0.0:53"], upstreams: 2, query_log: "ready" }

type ClockState = NonNullable<Health["clock"]>["state"]
type CertificateState = NonNullable<Health["certificates"]>[number]["state"]

function clock(state: ClockState): NonNullable<Health["clock"]> {
  return { state, floor: 0, grace: false, graced: 0, now: NOW / 1000, refused: 0, witnessed: true }
}

function certificate(state: CertificateState, expiresAt?: number): NonNullable<Health["certificates"]>[number] {
  return { file: "certs/dot.pem", ok: state === "ok", state, expires_at: expiresAt }
}

test("a health answer with no optional part gives no problem", () => {
  assert.deepEqual(healthProblems(BASE, NOW, null), [])
})

test("optional parts that say ok give no problem", () => {
  const health: Health = {
    ...BASE,
    blocking: { ok: true, serving: 3, sources: 3 },
    blocking_disabled: null,
    certificates: [certificate("ok", NOW / 1000 + 90 * DAY_SECONDS)],
    clock: clock("synchronized"),
    discovery: { ok: true, local_answer: [], name: "dns.example", sets: [] },
    dnssec: { ok: true },
    last_failure: null,
    zones: [],
  }
  assert.deepEqual(healthProblems(health, NOW, null), [])
})

test("blocklists that serve no rules are failing and link to the blocklists", () => {
  const problems = healthProblems({ ...BASE, blocking: { ok: false, serving: 1, sources: 3 } }, NOW, null)
  assert.deepEqual(problems, [
    { key: "overview.health.blocklists", level: "failing", values: { failing: 2, total: 3 }, href: "/blocklists/" },
  ])
})

test("the problem of the blocklists carries each list that serves nothing, in the order of the server", () => {
  const empty: NonNullable<NonNullable<Health["blocking"]>["empty"]> = [
    { id: "nas", state: "unreachable", problem: "the list is at an address inside this network", unreached: "inside" },
    { id: "tiny", state: "refused", problem: "3 rules" },
    { id: "new" },
  ]
  const problems = healthProblems({ ...BASE, blocking: { ok: false, serving: 1, sources: 4, empty } }, NOW, null)
  assert.deepEqual(problems, [
    {
      key: "overview.health.blocklists",
      level: "failing",
      values: { failing: 3, total: 4 },
      href: "/blocklists/",
      lists: empty,
    },
  ])
  // An empty list of an older server, or of a start that names none, gives the count alone.
  const none = healthProblems({ ...BASE, blocking: { ok: false, serving: 1, sources: 3, empty: [] } }, NOW, null)
  assert.equal(none[0]?.lists, undefined)
  // Right after a start, every list waits for its first pass, so the count and the help say it all.
  const start = healthProblems(
    { ...BASE, blocking: { ok: false, serving: 0, sources: 2, empty: [{ id: "nas" }, { id: "tiny" }] } },
    NOW,
    null,
  )
  assert.equal(start[0]?.lists, undefined)
})

test("blocking off with a time gives the end time and no link", () => {
  withZone("UTC", () => {
    const problems = lineProblems(
      {
        health: {
          ...BASE,
          blocking_disabled: { state: "off", enabled: true, in_force: "off", remaining_seconds: 2400 },
        },
        readAt: NOW,
      },
      NOW,
      null,
    )
    assert.deepEqual(problems, [{ key: "overview.health.blockingTill", level: "degraded", values: { time: "21:40" } }])
  })
})

test("blocking off with remaining_seconds null gives no time", () => {
  const problems = lineProblems(
    {
      health: {
        ...BASE,
        blocking_disabled: { state: "off" as const, enabled: true, in_force: "off" as const, remaining_seconds: null },
      },
      readAt: NOW,
    },
    NOW,
    null,
  )
  assert.deepEqual(problems, [{ key: "overview.health.blockingOff", level: "degraded", values: {} }])
})

test("blocking off with no remaining_seconds gives no time", () => {
  const problems = lineProblems(
    { health: { ...BASE, blocking_disabled: { state: "off", enabled: true, in_force: "off" } }, readAt: NOW },
    NOW,
    null,
  )
  assert.deepEqual(problems, [{ key: "overview.health.blockingOff", level: "degraded", values: {} }])
})

test("a blocking state that is on gives no problem", () => {
  assert.deepEqual(
    lineProblems(
      { health: { ...BASE, blocking_disabled: { state: "on", enabled: true, in_force: "on" } }, readAt: NOW },
      NOW,
      null,
    ),
    [],
  )
})

test("a blocking disable that ends on another day gives the date with the time", () => {
  withZone("UTC", () => {
    const problems = lineProblems(
      {
        health: {
          ...BASE,
          blocking_disabled: { state: "off", enabled: true, in_force: "off", remaining_seconds: 20 * 3600 },
        },
        readAt: NOW,
      },
      NOW,
      null,
    )
    assert.deepEqual(problems, [
      { key: "overview.health.blockingTill", level: "degraded", values: { time: "2026-10-19 17:00" } },
    ])
  })
})

// A newer server can send a state that the console does not know. It is not
// "on", so blocking may not work, and the line names the state.
test("a blocking state the console does not know is degraded and names the state", () => {
  const problems = lineProblems(
    {
      health: { ...BASE, blocking_disabled: { state: laterWord("paused"), enabled: true, in_force: "off" } },
      readAt: NOW,
    },
    NOW,
    null,
  )
  assert.deepEqual(problems, [{ key: "overview.health.blockingState", level: "degraded", values: { state: "paused" } }])
})

// With a Switch from the top bar, the problem of blocking comes from it, and
// the console does not use blocking_disabled of the health answer.
test("a Switch of on gives no problem of blocking, even with blocking_disabled", () => {
  const on: Switch = { kind: "on" }
  const health: Health = {
    ...BASE,
    blocking_disabled: { state: "off", enabled: true, in_force: "off", remaining_seconds: 2400 },
  }
  assert.deepEqual(healthProblems(health, NOW, on), [])
})

test("an off Switch with an end gives the end time with no blocking_disabled", () => {
  withZone("America/New_York", () => {
    // 21:40 in New York, on the same day as NOW (17:00 in New York).
    const off: Switch = { kind: "off", until: Date.UTC(2026, 9, 19, 1, 40, 0) }
    assert.deepEqual(healthProblems(BASE, NOW, off), [
      { key: "overview.health.blockingTill", level: "degraded", values: { time: "21:40" } },
    ])
  })
})

test("an off Switch with no end gives no time", () => {
  const off: Switch = { kind: "off", until: null }
  assert.deepEqual(healthProblems(BASE, NOW, off), [
    { key: "overview.health.blockingOff", level: "degraded", values: {} },
  ])
})

test("an off Switch past its end gives no problem of blocking", () => {
  const off: Switch = { kind: "off", until: NOW - 1000 }
  assert.deepEqual(healthProblems(BASE, NOW, off), [])
})

test("a Switch in a state the console does not know is degraded and names the state", () => {
  const other: Switch = { kind: "other", state: "paused" }
  assert.deepEqual(healthProblems(BASE, NOW, other), [
    { key: "overview.health.blockingState", level: "degraded", values: { state: "paused" } },
  ])
})

// The setting enabled = false of blocking.toml is one problem, whatever the
// switch says. It links to the setting, because the switch of the top bar
// cannot turn blocking on then.
const SETTING_PROBLEM = {
  key: "overview.health.blockingSetting",
  level: "degraded",
  values: {},
  href: "/settings/blocking/",
  setting: "enabled",
} as const

test("a Switch of the setting off gives the problem of the setting and its link, with the switch on or off", () => {
  const inners: InnerSwitch[] = [
    { kind: "on" },
    { kind: "off", until: NOW + 60_000 },
    { kind: "off", until: null },
    { kind: "other", state: "paused" },
  ]
  for (const inner of inners) {
    assert.deepEqual(healthProblems(BASE, NOW, { kind: "setting-off", inner }), [SETTING_PROBLEM], inner.kind)
  }
})

test("blocking_disabled with enabled false gives the problem of the setting while the provider has no Switch", () => {
  // The server gives remaining_seconds only for a timed off of the switch.
  const disabled: NonNullable<Health["blocking_disabled"]>[] = [
    { state: "on", enabled: false, in_force: "off" },
    { state: "off", enabled: false, in_force: "off", remaining_seconds: 60 },
    { state: "off", enabled: false, in_force: "off" },
  ]
  for (const state of disabled) {
    const read = { health: { ...BASE, blocking_disabled: state }, readAt: NOW }
    assert.deepEqual(lineProblems(read, NOW, null), [SETTING_PROBLEM], JSON.stringify(state))
  }
})

test("the Switch of the provider wins over blocking_disabled with enabled false", () => {
  const read = {
    health: { ...BASE, blocking_disabled: { state: "on" as const, enabled: false, in_force: "off" as const } },
    readAt: NOW,
  }
  assert.deepEqual(lineProblems(read, NOW, { kind: "on" }), [])
})

test("the problem of the setting has its own line of help, and the clock does not tick for it", () => {
  assert.deepEqual(problemHelp(SETTING_PROBLEM, null), { key: "overview.health.help.blockingSetting", values: {} })
  const timed: Switch = { kind: "setting-off", inner: { kind: "off", until: NOW + 5000 } }
  assert.equal(needsClock({ health: BASE, readAt: NOW }, timed), false)
  // The end of the switch under the setting does not change the problem.
  assert.deepEqual(lineProblems({ health: BASE, readAt: NOW }, NOW + 5000, timed), [SETTING_PROBLEM])
})

// The overview keeps the health answer with the time of its read, and builds
// the problems at each render with the Switch of the provider.
test("lineProblems takes the Switch of the provider in place of blocking_disabled", () => {
  const read = {
    health: {
      ...BASE,
      blocking_disabled: { state: "off" as const, enabled: true, in_force: "off" as const, remaining_seconds: null },
    },
    readAt: NOW,
  }
  assert.deepEqual(lineProblems(read, NOW, { kind: "on" }), [])
})

test("lineProblems shows an off Switch at once, with no new read of the health", () => {
  withZone("America/New_York", () => {
    const off: Switch = { kind: "off", until: Date.UTC(2026, 9, 19, 1, 40, 0) }
    assert.deepEqual(lineProblems({ health: BASE, readAt: NOW }, NOW + 1000, off), [
      { key: "overview.health.blockingTill", level: "degraded", values: { time: "21:40" } },
    ])
  })
})

test("lineProblems uses blocking_disabled while the provider has no Switch", () => {
  const read = {
    health: {
      ...BASE,
      blocking_disabled: { state: "off" as const, enabled: true, in_force: "off" as const, remaining_seconds: null },
    },
    readAt: NOW,
  }
  assert.deepEqual(lineProblems(read, NOW, null), [
    { key: "overview.health.blockingOff", level: "degraded", values: {} },
  ])
})

test("lineProblems drops a timed off once the clock passes its end", () => {
  withZone("America/New_York", () => {
    // 21:00:05 UTC is 17:00:05 in New York.
    const off: Switch = { kind: "off", until: NOW + 5000 }
    assert.deepEqual(lineProblems({ health: BASE, readAt: NOW }, NOW + 4000, off), [
      { key: "overview.health.blockingTill", level: "degraded", values: { time: "17:00" } },
    ])
    assert.deepEqual(lineProblems({ health: BASE, readAt: NOW }, NOW + 5000, off), [])
  })
})

// The end of a timed off in blocking_disabled counts from the time of the
// read, not from the clock at the render. So the problem goes at its end
// while the provider has no Switch.
test("lineProblems drops the timed off of blocking_disabled at its end", () => {
  withZone("America/New_York", () => {
    const read = {
      health: {
        ...BASE,
        blocking_disabled: { state: "off" as const, enabled: true, in_force: "off" as const, remaining_seconds: 5 },
      },
      readAt: NOW,
    }
    assert.deepEqual(lineProblems(read, NOW + 4000, null), [
      { key: "overview.health.blockingTill", level: "degraded", values: { time: "17:00" } },
    ])
    assert.deepEqual(lineProblems(read, NOW + 5000, null), [])
  })
})

test("needsClock is true while the line shows a timed off", () => {
  const read = (state: Record<string, unknown> | undefined) => ({
    health: { ...BASE, blocking_disabled: state as Health["blocking_disabled"] },
    readAt: NOW,
  })
  assert.equal(needsClock(read(undefined), { kind: "off", until: NOW + 5000 }), true)
  assert.equal(needsClock(null, { kind: "off", until: NOW + 5000 }), true)
  assert.equal(needsClock(read(undefined), { kind: "off", until: null }), false)
  assert.equal(needsClock(read(undefined), { kind: "on" }), false)
  // The Switch of the provider comes first.
  assert.equal(needsClock(read({ state: "off", remaining_seconds: 60 }), { kind: "on" }), false)
  // With no Switch, blocking_disabled stands in.
  assert.equal(needsClock(read({ state: "off", remaining_seconds: 60 }), null), true)
  assert.equal(needsClock(read({ state: "off", remaining_seconds: null }), null), false)
  assert.equal(needsClock(read(undefined), null), false)
  assert.equal(needsClock(null, null), false)
})

test("a timed off with 0 seconds left gives no problem", () => {
  assert.deepEqual(
    lineProblems(
      {
        health: { ...BASE, blocking_disabled: { state: "off", enabled: true, in_force: "off", remaining_seconds: 0 } },
        readAt: NOW,
      },
      NOW,
      null,
    ),
    [],
  )
})

test("lineProblems takes the later of the clock and the time of the read", () => {
  // A clock that has not ticked since the page opened is older than the
  // read. The days left of a certificate then come from the read.
  const health: Health = { ...BASE, certificates: [certificate("expires_soon", NOW / 1000 + 6 * DAY_SECONDS)] }
  const problems = lineProblems({ health, readAt: NOW }, NOW - 3 * DAY_SECONDS * 1000, null)
  assert.equal(problems[0]?.values.count, 6)
})

test("an expired certificate is failing and links to the node settings", () => {
  const problems = healthProblems(
    { ...BASE, certificates: [certificate("expired", NOW / 1000 - DAY_SECONDS)] },
    NOW,
    null,
  )
  assert.deepEqual(problems, [
    {
      key: "overview.health.certificate.expired",
      level: "failing",
      values: { file: "certs/dot.pem", count: 0 },
      href: "/settings/node/",
    },
  ])
})

for (const state of ["expires_soon", "reload_failed", "renewal_failing"] as const) {
  test(`a certificate in state ${state} is degraded and gives the days left`, () => {
    const expiresAt = NOW / 1000 + 5 * DAY_SECONDS + 3600
    const problems = healthProblems({ ...BASE, certificates: [certificate(state, expiresAt)] }, NOW, null)
    assert.deepEqual(problems, [
      {
        key: `overview.health.certificate.${state}`,
        level: "degraded",
        values: { file: "certs/dot.pem", count: 5 },
        href: "/settings/node/",
      },
    ])
  })
}

test("a certificate that waits for ACME is degraded and has no days left", () => {
  const problems = healthProblems({ ...BASE, certificates: [certificate("waiting_for_acme")] }, NOW, null)
  assert.deepEqual(problems, [
    {
      key: "overview.health.certificate.waiting_for_acme",
      level: "degraded",
      values: { file: "certs/dot.pem" },
      href: "/settings/node/",
    },
  ])
})

// A PKCS #12 file before its first read: no certificate serves, no read was
// refused yet, so the server gives no expires_at and no problem.
test("a PKCS #12 file that waits for its first read is degraded and has no days left", () => {
  const waiting = { ...certificate("waiting_for_files"), file: "/etc/tadoru/tls/server.p12" }
  const problems = healthProblems({ ...BASE, certificates: [waiting] }, NOW, null)
  assert.deepEqual(problems, [
    {
      key: "overview.health.certificate.waiting_for_files",
      level: "degraded",
      values: { file: "/etc/tadoru/tls/server.p12" },
      href: "/settings/node/",
    },
  ])
})

// A refused read before the first certificate: reload_failed with the
// refusal and no expires_at, so the problem gives no days left. With an older
// certificate that still serves, the same state gives its days left.
test("a refused read gives its words, and the days left only where a certificate serves", () => {
  const refusal = "the password does not open the file"
  const first = { ...certificate("reload_failed"), problem: refusal }
  const later = { ...certificate("reload_failed", NOW / 1000 + 40 * DAY_SECONDS), problem: refusal }
  const problems = healthProblems({ ...BASE, certificates: [first, later] }, NOW, null)
  assert.deepEqual(problems, [
    {
      key: "overview.health.certificate.reload_failed",
      level: "degraded",
      values: { file: "certs/dot.pem" },
      detail: refusal,
      href: "/settings/node/",
    },
    {
      key: "overview.health.certificate.reload_failed",
      level: "degraded",
      values: { file: "certs/dot.pem", count: 40 },
      detail: refusal,
      href: "/settings/node/",
    },
  ])
})

test("a certificate in a state the console does not know is degraded and names the state", () => {
  const problems = healthProblems({ ...BASE, certificates: [certificate(laterWord("revoked"))] }, NOW, null)
  assert.deepEqual(problems, [
    {
      key: "overview.health.certificate.other",
      level: "degraded",
      values: { file: "certs/dot.pem", state: "revoked" },
      href: "/settings/node/",
    },
  ])
})

test("a certificate gives the words of the server on why it failed", () => {
  const failed = { ...certificate("renewal_failing"), problem: "the authority refused the order" }
  const problems = healthProblems({ ...BASE, certificates: [failed] }, NOW, null)
  assert.deepEqual(problems, [
    {
      key: "overview.health.certificate.renewal_failing",
      level: "degraded",
      values: { file: "certs/dot.pem" },
      detail: "the authority refused the order",
      href: "/settings/node/",
    },
  ])
})

// The server makes a certificate of its own with tls_self_signed, and names it by the file
// pki/self-signed/current. Its expiry, its end near and a failed renewal have other causes than
// ACME and the files: a busy store, a write that failed, or a clock that the server does not trust
// yet. So those three states get a help of their own. The other states, and every state of another
// file, keep the help of their key.
const SELF_SIGNED = "pki/self-signed/current"

for (const state of ["expired", "expires_soon", "renewal_failing"] as const) {
  test(`a self-signed certificate in state ${state} gives the help of the source that the server makes`, () => {
    const made = { ...certificate(state, NOW / 1000 + 5 * DAY_SECONDS + 3600), file: SELF_SIGNED }
    const [problem] = healthProblems({ ...BASE, certificates: [made] }, NOW, null)
    assert.equal(problem?.key, `overview.health.certificate.${state}`)
    assert.deepEqual(problem.values, { file: SELF_SIGNED, count: 5 })
    assert.deepEqual(problemHelp(problem, null), {
      key: `overview.health.help.certificate.selfSigned.${state}`,
      values: {},
    })
  })
}

test("a certificate of ACME or of a file keeps the help of its state", () => {
  for (const file of ["pki/acme/current", "/etc/tadoru/tls/dot.pem"]) {
    const failing = { ...certificate("renewal_failing"), file }
    const [problem] = healthProblems({ ...BASE, certificates: [failing] }, NOW, null)
    assert.ok(problem, file)
    assert.equal(problem.help, undefined, file)
    assert.equal(problemHelp(problem, null).key, "overview.health.help.certificate.renewal_failing", file)
  }
})

test("a self-signed certificate in another state keeps the help of its state", () => {
  for (const state of ["reload_failed", "waiting_for_files", laterWord<CertificateState>("revoked")] as const) {
    const made = { ...certificate(state), file: SELF_SIGNED }
    const [problem] = healthProblems({ ...BASE, certificates: [made] }, NOW, null)
    assert.equal(problem?.help, undefined, state)
  }
})

test("only the certificates that are not ok give a problem", () => {
  const problems = healthProblems(
    { ...BASE, certificates: [certificate("ok"), certificate("expired"), certificate("ok")] },
    NOW,
    null,
  )
  assert.equal(problems.length, 1)
  assert.equal(problems[0]?.key, "overview.health.certificate.expired")
})

test("DNSSEC validation that fails is failing and links to the DNS settings", () => {
  const problems = healthProblems({ ...BASE, dnssec: { ok: false } }, NOW, null)
  assert.deepEqual(problems, [{ key: "overview.health.dnssec", level: "failing", values: {}, href: "/settings/dns/" }])
})

test("a wrong clock is failing and has no link", () => {
  const problems = healthProblems({ ...BASE, clock: clock("wrong") }, NOW, null)
  assert.deepEqual(problems, [{ key: "overview.health.clock", level: "failing", values: {} }])
})

test("a clock in state unconfirmed gives no problem", () => {
  assert.deepEqual(healthProblems({ ...BASE, clock: clock("unconfirmed") }, NOW, null), [])
})

test("discovery that is not ok is degraded and links to the node settings", () => {
  const problems = healthProblems(
    { ...BASE, discovery: { ok: false, local_answer: [], name: "dns.example", sets: [] } },
    NOW,
    null,
  )
  assert.deepEqual(problems, [
    { key: "overview.health.discovery", level: "degraded", values: {}, href: "/settings/node/" },
  ])
})

test("a zone gives its name and reason as a degraded problem that links to it, and a zone turned off gives none", () => {
  const zones: Health["zones"] = [
    { zone: "home.arpa", reason: "The journal is stopped.", state: "stopped" },
    { zone: "lab.example", reason: "zone.toml turns it off.", state: "off" },
  ]
  assert.deepEqual(healthProblems({ ...BASE, zones }, NOW, null), [
    {
      key: "overview.health.zone",
      level: "degraded",
      values: { zone: "home.arpa", reason: "The journal is stopped." },
      zone: "home.arpa",
      help: { key: "overview.health.help.zone.stopped", values: {} },
    },
  ])
})

test("a last failure above the running revision is degraded and links to the revisions of the audit", () => {
  const problems = healthProblems({ ...BASE, last_failure: { at: 0, problem: "Bad rule.", revision: 8 } }, NOW, null)
  assert.deepEqual(problems, [
    { key: "overview.health.refused", level: "degraded", values: {}, href: "/settings/audit/", tab: "revisions" },
  ])
})

test("a last failure at or below the running revision gives no problem", () => {
  for (const revision of [6, 7]) {
    assert.deepEqual(
      healthProblems({ ...BASE, last_failure: { at: 0, problem: "Bad rule.", revision } }, NOW, null),
      [],
    )
  }
})

test("healthLevel gives the worst level, and normal for no problem", () => {
  assert.equal(healthLevel([]), "normal")
  assert.equal(healthLevel(healthProblems({ ...BASE, dnssec: { ok: false } }, NOW, null)), "failing")
  assert.equal(
    healthLevel(
      lineProblems(
        { health: { ...BASE, blocking_disabled: { state: "off", enabled: true, in_force: "off" } }, readAt: NOW },
        NOW,
        null,
      ),
    ),
    "degraded",
  )
  assert.equal(
    healthLevel(
      lineProblems(
        {
          health: {
            ...BASE,
            blocking_disabled: { state: "off", enabled: true, in_force: "off" },
            dnssec: { ok: false },
          },
          readAt: NOW,
        },
        NOW,
        null,
      ),
    ),
    "failing",
  )
})

// The line of help of a problem has the key of the problem under
// overview.health.help, with the same values.
test("the line of help of a problem keeps its name and its values", () => {
  const problem = { key: "overview.health.certificate.expired", level: "failing", values: { file: "a.pem" } } as const
  assert.deepEqual(problemHelp(problem, null), {
    key: "overview.health.help.certificate.expired",
    values: { file: "a.pem" },
  })
})

// A zone that takes no update gets the line of help of its state, because a stopped zone answers
// SERVFAIL, and the others still answer.
test("the line of help of a zone follows its state", () => {
  type ZoneState = NonNullable<Health["zones"]>[number]["state"]
  const cases: [ZoneState, string][] = [
    ["stopped", "stopped"],
    ["at_files", "at_files"],
    ["unsettled", "unsettled"],
    ["frozen", "frozen"],
  ]
  for (const [state, name] of cases) {
    const health: Health = { ...BASE, zones: [{ zone: "home.arpa", state, reason: "a reason" }] }
    const [problem] = healthProblems(health, NOW, null)
    assert.ok(problem, state)
    assert.deepEqual(problemHelp(problem, null), { key: `overview.health.help.zone.${name}`, values: {} }, state)
  }
})

// Each cause of a stop of the serial witness has its own way out on the host, as a line of help and
// its steps in order. A cause of a newer server keeps the help of a stopped zone, with no steps.
type WitnessStop = NonNullable<NonNullable<Health["zones"]>[number]["witness_stop"]>

const WITNESS_STEPS: [WitnessStop, string[]][] = [
  ["bound", ["primary", "reset", "thawStopped", "startReset"]],
  ["fenced", ["serials", "raise", "accept", "start"]],
  ["history_lost", ["serials", "raise", "accept", "start"]],
  ["waits", ["thaw", "words"]],
  ["freeze_uncertain", ["journal", "edit", "settle", "start"]],
  ["behind", ["moveSerial", "resetCopy"]],
]

function witnessProblem(witness_stop: WitnessStop) {
  const zones: Health["zones"] = [{ zone: "home.arpa", state: "stopped", reason: "a reason", witness_stop }]
  return healthProblems({ ...BASE, zones }, NOW, null)
}

test("a zone that the witness stops gives the help and the steps of its cause", () => {
  const problem = {
    key: "overview.health.zone",
    level: "degraded",
    values: { zone: "home.arpa", reason: "a reason" },
    zone: "home.arpa",
  }
  for (const [stop, steps] of WITNESS_STEPS) {
    assert.deepEqual(
      witnessProblem(stop),
      [
        {
          ...problem,
          help: { key: `overview.health.help.witness.${stop}`, values: {} },
          steps: steps.map((step) => ({ key: `overview.health.help.witnessSteps.${step}`, values: {} })),
        },
      ],
      stop,
    )
  }
  assert.deepEqual(witnessProblem(laterWord<WitnessStop>("moved")), [
    { ...problem, help: { key: "overview.health.help.zone.stopped", values: {} } },
  ])
})

// A wrong step can serve an old zone or delete the last copy, so the words that prevent it stand in
// this order for each cause.
test("the steps of each cause of a witness stop hold what keeps the user from a loss, in order", () => {
  const ahead = [
    "after a restore or after a lost record",
    "dig soa",
    "witness raise with the DNS name",
    "highest serial",
    "witness accept",
    "after a restore or after a lost record",
    "Start the server",
  ]
  const wanted: Record<WitnessStop, string[]> = {
    bound: [
      "primary answers",
      "deletes the copy",
      "witness reset with the DNS name",
      "name a thaw",
      "Start the server",
      "fresh transfer",
    ],
    fenced: ahead,
    history_lost: ahead,
    waits: [
      "say that the zone is frozen",
      "finish the edit",
      "zone thaw with the id",
      "--serial-bump",
      "do what the words",
      "wait",
    ],
    freeze_uncertain: [
      "journal cut with the id",
      "drops the updates",
      "journal remake",
      "Finish each edit",
      "settle-freeze with the id",
      "journal is gone, add --not-frozen",
      "did not thaw it, add --frozen-at",
      "every other case, add --not-frozen",
      "Start the server",
    ],
    behind: ["past the one", "primary answers", "deletes the copy", "witness reset with the DNS name"],
  }
  for (const [stop, words] of Object.entries(wanted)) {
    const text = (witnessProblem(stop as WitnessStop)[0]?.steps ?? [])
      .map((step) => String(english(step.key)))
      .join(" ")
    let from = 0
    for (const word of words) {
      const at = text.indexOf(word, from)
      assert.ok(at >= 0, `${stop}: "${word}" is not after the words before it`)
      from = at + word.length
    }
    // The page of a stopped zone offers no "Thaw", so no step sends the user there.
    assert.equal(text.includes('"Thaw"'), false, stop)
  }
})

// Each unreadable secret of the node gives one degraded problem with its name and a key for its
// reason, with a link to its row on the This node page. The line of help follows the group of
// the reason, as the table of the troubleshooting page of the server does. A reason of a newer
// server gets the key and the help of other, with the word.
type SecretReason = NonNullable<Health["secrets"]>[number]["reason"]

const SECRET_HELP: [SecretReason, string][] = [
  ["link", "kind"],
  ["hard_link", "hard_link"],
  ["not_a_file", "kind"],
  ["wrong_owner", "owner"],
  ["wrong_mode", "mode"],
  ["empty", "value"],
  ["too_large", "value"],
  ["not_utf8", "value"],
  ["bad_character", "value"],
  ["unread", "unread"],
  ["directory_link", "directory_kind"],
  ["directory_not_a_directory", "directory_kind"],
  ["directory_wrong_owner", "owner"],
  ["directory_wrong_mode", "mode"],
  ["directory_unread", "unread"],
  ["unsettled", "unsettled"],
]

test("each unreadable secret gives its name and reason as a degraded problem that opens its row", () => {
  for (const [reason, group] of SECRET_HELP) {
    const health: Health = { ...BASE, secrets: [{ name: "tls_pkcs12_password", reason }] }
    assert.deepEqual(
      healthProblems(health, NOW, null),
      [
        {
          key: `overview.health.secret.${reason}`,
          level: "degraded",
          values: { name: "tls_pkcs12_password", directory: "secrets/node/" },
          help: { key: `overview.health.help.secret.${group}`, values: { directory: "secrets/node/" } },
          href: "/settings/node/",
          setting: "tls_pkcs12_password",
        },
      ],
      reason,
    )
  }
})

// No page of the console writes the client secret of a provider, so its text opens the list of the
// secrets, which says how to change it. Its file is in secrets/shared/, so its texts name that directory, and
// it takes only printable ASCII.
test("an unreadable oidc_client_secret names its own directory and form, and opens the list of the secrets", () => {
  const directory = "secrets/shared/"
  const cases: [SecretReason, string, string][] = [
    ["wrong_mode", "wrong_mode", "mode"],
    ["directory_wrong_mode", "directory_wrong_mode", "mode"],
    ["bad_character", "bad_character_shared", "value_shared"],
    ["empty", "empty", "value_shared"],
  ]
  for (const [reason, word, group] of cases) {
    const secrets: Health["secrets"] = [{ name: "oidc_client_secret", reason }]
    const problems = healthProblems({ ...BASE, secrets }, NOW, null)
    assert.deepEqual(
      problems,
      [
        {
          key: `overview.health.secret.${word}`,
          level: "degraded",
          values: { name: "oidc_client_secret", directory },
          help: { key: `overview.health.help.secret.${group}`, values: { directory } },
          href: "/settings/secrets/",
        },
      ],
      reason,
    )
    assert.equal(problems[0] && problemLink(problems[0], sessionOf("admin")), "/settings/secrets/")
    assert.equal(problems[0] && problemLink(problems[0], sessionOf("operator")), undefined)
  }
})

// A text with a fixed directory is wrong for one of the two kinds of secret.
test("no text of an unreadable secret names a fixed directory", () => {
  const secret = english("overview.health.secret") as unknown as Record<string, string>
  const help = english("overview.health.help.secret") as unknown as Record<string, string>
  for (const text of [...Object.values(secret), ...Object.values(help)]) {
    assert.doesNotMatch(text, /secrets\/(node|shared)\//)
  }
  assert.ok(secret.directory_wrong_mode?.includes("{{directory}}"))
  for (const group of ["mode", "owner", "kind", "directory_kind", "value", "value_shared", "unread"]) {
    assert.ok(help[group]?.includes("{{directory}}"), group)
  }
  assert.ok(help.value_shared?.includes("printable ASCII"))
  assert.ok(!help.value_shared?.includes("UTF-8"))
})

test("a secret with a reason the console does not know names the reason", () => {
  const secrets = [{ name: "tls_pkcs12_password" as const, reason: laterWord<SecretReason>("expired") }]
  assert.deepEqual(healthProblems({ ...BASE, secrets }, NOW, null), [
    {
      key: "overview.health.secret.other",
      level: "degraded",
      values: { name: "tls_pkcs12_password", directory: "secrets/node/", reason: "expired" },
      help: { key: "overview.health.help.secret.other", values: { directory: "secrets/node/" } },
      href: "/settings/node/",
      setting: "tls_pkcs12_password",
    },
  ])
})

test("each secret gives its own problem, and an empty list gives none", () => {
  assert.deepEqual(healthProblems({ ...BASE, secrets: [] }, NOW, null), [])
  const secrets: Health["secrets"] = [
    { name: "tls_pkcs12_password", reason: "wrong_mode" },
    { name: laterWord<NonNullable<Health["secrets"]>[number]["name"]>("other_password"), reason: "empty" },
  ]
  const problems = healthProblems({ ...BASE, secrets }, NOW, null)
  assert.deepEqual(
    problems.map((problem) => [problem.key, problem.values.name]),
    [
      ["overview.health.secret.wrong_mode", "tls_pkcs12_password"],
      ["overview.health.secret.empty", "other_password"],
    ],
  )
})

// The problems keep the order of the table of the status icon: a zone, then a secret, then a
// refusal above the running revision.
test("a secret comes after the zones and before a refusal", () => {
  const health: Health = {
    ...BASE,
    zones: [{ zone: "home.arpa", reason: "The journal is stopped.", state: "stopped" }],
    secrets: [{ name: "tls_pkcs12_password", reason: "wrong_mode" }],
    last_failure: { at: 0, problem: "Bad rule.", revision: 8 },
  }
  assert.deepEqual(
    healthProblems(health, NOW, null).map((problem) => problem.key),
    ["overview.health.zone", "overview.health.secret.wrong_mode", "overview.health.refused"],
  )
})

// A list of This node that lets in the whole internet gives one degraded problem for its setting,
// with every range and every address of its entries, and its link opens the field.
type Exposure = NonNullable<Health["exposure"]>[number]

test("each list that lets in every public address gives one problem that opens its setting", () => {
  const exposure: Exposure[] = [
    { setting: "allow_recursion", address: "192.0.2.1:53", range: "0.0.0.0/0", reason: "every_public_address" },
    { setting: "allow_recursion", address: "192.0.2.2:53", range: "0.0.0.0/0", reason: "every_public_address" },
    { setting: "allow_recursion", address: "[2001:db8::1]:53", range: "::/0", reason: "every_public_address" },
    { setting: "rate_bypass", range: "::/0", reason: "every_public_address" },
  ]
  assert.deepEqual(healthProblems({ ...BASE, exposure }, NOW, null), [
    {
      key: "overview.health.exposure.allow_recursion",
      level: "degraded",
      values: { ranges: "0.0.0.0/0, ::/0", addresses: "192.0.2.1:53, 192.0.2.2:53, [2001:db8::1]:53" },
      href: "/settings/node/",
      setting: "allow_recursion",
    },
    {
      key: "overview.health.exposure.rate_bypass",
      level: "degraded",
      values: { ranges: "::/0" },
      href: "/settings/node/",
      setting: "rate_bypass",
    },
  ])
})

// One family can be open alone, so the title names the ranges: an open IPv6 says nothing of IPv4.
test("the title of an open list names the ranges that are open, and no other", () => {
  const settings: Exposure["setting"][] = ["allow_recursion", "rate_bypass", laterWord("allow_everything")]
  for (const setting of settings) {
    for (const ranges of [["::/0"], ["0.0.0.0/0", "::/0"]]) {
      const exposure = ranges.map((range): Exposure => ({ setting, range, reason: "every_public_address" }))
      const [problem] = healthProblems({ ...BASE, exposure }, NOW, null)
      assert.ok(problem, setting)
      const title = String(english(problem.key)).replace("{{ranges}}", String(problem.values.ranges))
      assert.ok(
        title.endsWith(`every public address in ${ranges.join(", ")}`) ||
          title.endsWith(`any public address in ${ranges.join(", ")}`),
        title,
      )
    }
  }
})

// The default list holds the private ranges, so a server with a public address always gives them.
test("a private range at a public address gives no problem, and no list gives none", () => {
  const exposure: Exposure[] = [
    { setting: "allow_recursion", address: "192.0.2.1:53", range: "10.0.0.0/8", reason: "private_range" },
  ]
  assert.deepEqual(healthProblems({ ...BASE, exposure }, NOW, null), [])
  assert.deepEqual(healthProblems({ ...BASE, exposure: [] }, NOW, null), [])
})

test("an open list of a setting the console does not know names the setting and opens no field", () => {
  const setting = laterWord<Exposure["setting"]>("allow_everything")
  const exposure: Exposure[] = [{ setting, range: "0.0.0.0/0", reason: "every_public_address" }]
  assert.deepEqual(healthProblems({ ...BASE, exposure }, NOW, null), [
    {
      key: "overview.health.exposure.other",
      level: "degraded",
      values: { ranges: "0.0.0.0/0", setting: "allow_everything" },
      href: "/settings/node/",
    },
  ])
})

// The query log. Each state of the server gives one degraded problem, with the words of the server
// as they come in `detail`, a line of help of its own, and a link to the section "Query log store"
// of This node. A word of a newer server gets the key and the help of other, with the word.
type Telemetry = NonNullable<Health["telemetry"]>
type OffReason = NonNullable<Telemetry["off"]>["reason"]

const ON_DISK: Telemetry = {
  requested: { storage: "disk", memory_mib: 64 },
  effective: { storage: "disk", directory: "/var/lib/tadoru" },
}
const TELEMETRY_LINK = { href: "/settings/node/", setting: "telemetry_storage" }

const OFF_HELP: [OffReason, string][] = [
  ["not_linux", "linux"],
  ["no_store_id", "place"],
  ["place_unread", "place"],
  ["place_unwritten", "place"],
  ["place_unrecorded", "place"],
  ["unfit", "unfit"],
  ["unreachable", "roots"],
  ["not_memory", "memory"],
  ["ramfs", "memory"],
  ["unbounded", "memory"],
  ["one_directory", "roots"],
  ["open_path", "roots"],
  ["directory", "roots"],
  ["store_file", "store"],
  ["no_room", "memory"],
  ["moved", "roots"],
  ["unopenable", "store"],
  ["unmeasured", "store"],
  ["no_thread", "store"],
  ["panicked", "store"],
  ["below_least", "least"],
  ["busy", "store"],
]

function telemetryOf(part: Partial<Telemetry>): Health {
  return { ...BASE, telemetry: { requested: { storage: "memory", memory_mib: 64 }, ...part } }
}

test("each reason of a query log that is off gives its line, the help of its group and the words of the server", () => {
  for (const [reason, group] of OFF_HELP) {
    assert.deepEqual(
      healthProblems(telemetryOf({ off: { reason, problem: "the words of the server" } }), NOW, null),
      [
        {
          key: `overview.health.telemetry.off.${reason}`,
          level: "degraded",
          values: {},
          detail: "the words of the server",
          help: { key: `overview.health.help.telemetry.off.${group}`, values: {} },
          ...TELEMETRY_LINK,
        },
      ],
      reason,
    )
  }
})

test("hourly counts that do not fit give the days, the days that fit and the room in the help", () => {
  const off = {
    reason: "unfit" as const,
    problem: "p",
    unfit: { days: 1826, days_that_fit: 204, room_needed_mib: 571 },
  }
  const [problem] = healthProblems(telemetryOf({ off }), NOW, null)
  assert.ok(problem)
  assert.equal(problem.key, "overview.health.telemetry.off.unfit")
  assert.deepEqual(problemHelp(problem, null), {
    key: "overview.health.help.telemetry.off.unfitDays",
    values: { days: 1826, fit: 204, mib: 571 },
  })
})

test("a reason of a query log that is off that the console does not know names the reason", () => {
  const off = { reason: laterWord<OffReason>("no_power"), problem: "p" }
  const [problem] = healthProblems(telemetryOf({ off }), NOW, null)
  assert.deepEqual(problem, {
    key: "overview.health.telemetry.off.other",
    level: "degraded",
    values: { reason: "no_power" },
    detail: "p",
    help: { key: "overview.health.help.telemetry.off.other", values: {} },
    ...TELEMETRY_LINK,
  })
})

test("each reason of a full query log, and one that the console does not know, gives its line and help", () => {
  for (const reason of ["allowance", "mount", "sqlite", "checkpoint", "spill"]) {
    const full = { reason: laterWord<NonNullable<Telemetry["full"]>["reason"]>(reason), problem: "1 of 64 MiB free" }
    const state = reason === "spill" ? "other" : reason
    assert.deepEqual(
      healthProblems(telemetryOf({ full }), NOW, null),
      [
        {
          key: `overview.health.telemetry.full.${state}`,
          level: "degraded",
          values: state === "other" ? { reason } : {},
          detail: "1 of 64 MiB free",
          help: { key: `overview.health.help.telemetry.full.${state}`, values: {} },
          ...TELEMETRY_LINK,
        },
      ],
      reason,
    )
  }
})

// A log with no room links to the setting that gives it more room: "Room for the query log" on the
// DNS page for a log on the disk, "Memory for the query log" on This node for a log in memory.
test("a log on the disk with no room gives its line and help, and links to the room of the query log", () => {
  const full = { reason: "log_room" as const, problem: "the query log has no room" }
  assert.deepEqual(healthProblems(telemetryOf({ ...ON_DISK, full }), NOW, null), [
    {
      key: "overview.health.telemetry.full.log_room",
      level: "degraded",
      values: {},
      detail: "the query log has no room",
      help: { key: "overview.health.help.telemetry.full.log_room", values: {} },
      href: "/settings/dns/",
      setting: "retention_mib",
    },
  ])
})

test("a log in memory with no room links to the memory of the query log", () => {
  const full = { reason: "log_room" as const, problem: "p" }
  const memory = { storage: "memory" as const, memory_mib: 256, directory: "/run/tadoru/telemetry-1" }
  const requested = { storage: "memory" as const, memory_mib: 256 }
  const [problem] = healthProblems(telemetryOf({ requested, effective: memory, full }), NOW, null)
  assert.equal(problem?.href, "/settings/node/")
  assert.equal(problem?.setting, "telemetry_memory_mib")
})

test("the place that runs gives the link of a log with no room, and the place asked for stands in before it", () => {
  const full = { reason: "log_room" as const, problem: "p" }
  // node.toml asks for memory, and the log still runs on the disk until a restart.
  const [running] = healthProblems(telemetryOf({ effective: ON_DISK.effective, full }), NOW, null)
  assert.deepEqual([running?.href, running?.setting], ["/settings/dns/", "retention_mib"])
  // Before the log is ready, no place runs, and the place that node.toml asks for gives the link.
  const [asked] = healthProblems(telemetryOf({ full }), NOW, null)
  assert.deepEqual([asked?.href, asked?.setting], ["/settings/node/", "telemetry_memory_mib"])
  const [onDisk] = healthProblems(telemetryOf({ requested: ON_DISK.requested, full }), NOW, null)
  assert.deepEqual([onDisk?.href, onDisk?.setting], ["/settings/dns/", "retention_mib"])
})

test("a room that could not be measured names the call, and its help takes the call", () => {
  const [problem] = healthProblems(telemetryOf({ unmeasured: { call: "statvfs", problem: "EIO" } }), NOW, null)
  assert.deepEqual(problem, {
    key: "overview.health.telemetry.unmeasured",
    level: "degraded",
    values: { call: "statvfs" },
    detail: "EIO",
    ...TELEMETRY_LINK,
  })
  assert.deepEqual(problemHelp(problem, null), {
    key: "overview.health.help.telemetry.unmeasured",
    values: { call: "statvfs" },
  })
})

test("each reason of a store in memory that started empty, and one that the console does not know", () => {
  for (const reason of ["room", "marker_unread", "wiped"]) {
    const emptied = { reason: laterWord<NonNullable<Telemetry["emptied"]>["reason"]>(reason), problem: "needs 9 MiB" }
    const state = reason === "wiped" ? "other" : reason
    const [problem] = healthProblems(telemetryOf({ emptied }), NOW, null)
    assert.deepEqual(
      problem,
      {
        key: `overview.health.telemetry.emptied.${state}`,
        level: "degraded",
        values: state === "other" ? { reason } : {},
        detail: "needs 9 MiB",
        help: { key: `overview.health.help.telemetry.emptied.${state}`, values: {} },
        ...TELEMETRY_LINK,
      },
      reason,
    )
  }
})

test("an old copy gives its directory where a change left it, and the words of the server where it does not read", () => {
  const left = { state: "left" as const, storage: "disk" as const, directory: "/var/lib/tadoru", files: 3, bytes: 9 }
  const unread = { state: "unread" as const, directory: "/run/tadoru/telemetry-1", problem: "missing" }
  const unknown = { state: "unknown" as const, problem: "telemetry.place is damaged" }
  const later = { state: laterWord<NonNullable<Telemetry["old_copy"]>["state"]>("moving") }
  const cases: [NonNullable<Telemetry["old_copy"]>, string, string | undefined][] = [
    [left, "left", "/var/lib/tadoru"],
    [unread, "unread", "missing"],
    [unknown, "unknown", "telemetry.place is damaged"],
    [later, "other", undefined],
  ]
  for (const [oldCopy, state, detail] of cases) {
    const [problem] = healthProblems({ ...BASE, telemetry: { ...ON_DISK, old_copy: oldCopy } }, NOW, null)
    assert.deepEqual(
      problem,
      {
        key: `overview.health.telemetry.oldCopy.${state}`,
        level: "degraded",
        values: state === "other" ? { state: "moving" } : {},
        ...(detail ? { detail } : {}),
        help: { key: `overview.health.help.telemetry.oldCopy.${state}`, values: {} },
        ...TELEMETRY_LINK,
      },
      state,
    )
  }
})

test("a place of node.toml that is not the place that runs waits for a restart", () => {
  const restart = { key: "overview.health.help.telemetry.restart", values: {} }
  const toMemory = telemetryOf({ effective: { storage: "disk", directory: "/var/lib/tadoru" } })
  assert.deepEqual(healthProblems(toMemory, NOW, null), [
    {
      key: "overview.health.telemetry.restart.memory",
      level: "degraded",
      values: {},
      help: restart,
      ...TELEMETRY_LINK,
    },
  ])
  const toDisk: Health = {
    ...BASE,
    telemetry: { ...ON_DISK, effective: { storage: "memory", memory_mib: 64, directory: "/run/tadoru/telemetry-1" } },
  }
  assert.deepEqual(healthProblems(toDisk, NOW, null)[0]?.key, "overview.health.telemetry.restart.disk")
  const later: Health = {
    ...BASE,
    telemetry: {
      ...ON_DISK,
      requested: { storage: laterWord<Telemetry["requested"]["storage"]>("nvram"), memory_mib: 64 },
    },
  }
  assert.deepEqual(healthProblems(later, NOW, null)[0]?.values, { storage: "nvram" })
  assert.equal(healthProblems(later, NOW, null)[0]?.key, "overview.health.telemetry.restart.other")
  // Another room of a store in memory waits too, and opens its own setting.
  const room = telemetryOf({
    requested: { storage: "memory", memory_mib: 128 },
    effective: { storage: "memory", memory_mib: 64, directory: "/run/tadoru/telemetry-1" },
  })
  assert.deepEqual(healthProblems(room, NOW, null), [
    {
      key: "overview.health.telemetry.restart.room",
      level: "degraded",
      values: { mib: 128, now: 64 },
      help: restart,
      href: "/settings/node/",
      setting: "telemetry_memory_mib",
    },
  ])
})

// The flow of the log. Each wait or stop gives one degraded problem, with the words of the server
// in `detail` and a line of help of its own, in the order of the line of `tadoru health`. A restart
// or the disk fixes them, so they get no link.
function flow(part: string, detail: string, values: Record<string, string | number> = {}): HealthProblem {
  return {
    key: `overview.health.telemetry.${part}`,
    level: "degraded",
    values,
    detail,
    help: { key: `overview.health.help.telemetry.${part}`, values },
  }
}

test("each wait and stop of the flow of the log gives its line, its help and the words of the server", () => {
  const health = telemetryOf({
    ...ON_DISK,
    redaction_stopped: { problem: "step 1 failed" },
    redaction_waits: { problem: "no room" },
    rollups_stopped: { problem: "a month file of a later version" },
    rollups_waits: { problem: "the seal failed" },
    writes_stopped: { problem: "a sync failed, and so did its repair" },
  })
  assert.deepEqual(healthProblems(health, NOW, null), [
    flow("writesStopped", "a sync failed, and so did its repair"),
    flow("countsWait", "the seal failed"),
    flow("countsStopped", "a month file of a later version"),
    flow("clearWaits", "no room"),
    flow("clearStopped", "step 1 failed"),
  ])
})

test("each part of the flow gives its own problem alone", () => {
  const parts: [Partial<Telemetry>, string][] = [
    [{ writes_stopped: { problem: "p" } }, "writesStopped"],
    [{ rollups_waits: { problem: "p" } }, "countsWait"],
    [{ rollups_stopped: { problem: "p" } }, "countsStopped"],
    [{ redaction_waits: { problem: "p" } }, "clearWaits"],
    [{ redaction_stopped: { problem: "p" } }, "clearStopped"],
  ]
  for (const [part, key] of parts) {
    assert.deepEqual(healthProblems(telemetryOf({ ...ON_DISK, ...part }), NOW, null), [flow(key, "p")], key)
  }
})

test("damage names each damaged file once, and counts the files", () => {
  const damaged: NonNullable<Telemetry["damaged"]> = [
    { kind: "frame", path: "log/2026-12-02-001.seg", place: 4096, rows: 12 },
    { kind: "bytes", path: "log/2026-12-02-001.seg", range: { from: 8192, to: 8200 } },
    { kind: "month_frame", path: "rollups/2026-11.month", range: { from: 0, to: 512 } },
  ]
  const [problem, ...rest] = healthProblems(telemetryOf({ ...ON_DISK, damaged }), NOW, null)
  assert.deepEqual(rest, [])
  assert.deepEqual(problem, flow("damaged", "log/2026-12-02-001.seg, rollups/2026-11.month", { count: 2 }))
})

test("damage past the list of the server gives the help that says so", () => {
  const damaged: NonNullable<Telemetry["damaged"]> = [{ kind: "trailer", path: "log/2026-12-02-001.seg" }]
  const [problem] = healthProblems(
    telemetryOf({ ...ON_DISK, damaged, damaged_more: { count: 9, may_repeat: true } }),
    NOW,
    null,
  )
  assert.ok(problem)
  assert.equal(problem.key, "overview.health.telemetry.damaged")
  assert.deepEqual(problem.values, { count: 1 })
  assert.deepEqual(problemHelp(problem, null), { key: "overview.health.help.telemetry.damagedMore", values: {} })
})

test("an empty list of damage gives no problem", () => {
  assert.deepEqual(healthProblems(telemetryOf({ ...ON_DISK, damaged: [] }), NOW, null), [])
})

test("counts in memory that lost their oldest months name the month and link to the memory of the log", () => {
  const memory = { storage: "memory" as const, memory_mib: 64, directory: "/run/tadoru/telemetry-1" }
  const [problem, ...rest] = healthProblems(telemetryOf({ effective: memory, rollups_from: "2026-09" }), NOW, null)
  assert.deepEqual(rest, [])
  assert.deepEqual(problem, {
    key: "overview.health.telemetry.countsFrom",
    level: "degraded",
    values: { month: "2026-09" },
    help: { key: "overview.health.help.telemetry.countsFrom", values: { month: "2026-09" } },
    href: "/settings/node/",
    setting: "telemetry_memory_mib",
  })
  // Another text, from a newer server, is not a month, and never reaches the line.
  assert.deepEqual(healthProblems(telemetryOf({ effective: memory, rollups_from: "2026-W40" }), NOW, null), [])
})

test("a clear that starts again and again counts the starts", () => {
  const [problem, ...rest] = healthProblems(telemetryOf({ ...ON_DISK, redaction_restarts: 5 }), NOW, null)
  assert.deepEqual(rest, [])
  assert.deepEqual(problem, {
    key: "overview.health.telemetry.clearRestarts",
    level: "degraded",
    values: { count: 5 },
    help: { key: "overview.health.help.telemetry.clearRestarts", values: { count: 5 } },
  })
})

test("the lag of the queue and the writes that are behind give no problem", () => {
  assert.deepEqual(healthProblems(telemetryOf({ ...ON_DISK, lag: 3, writes_behind: 4 }), NOW, null), [])
})

test("the problems of the flow come after full and before an old copy", () => {
  const health = telemetryOf({
    ...ON_DISK,
    full: { reason: "log_room", problem: "the query log has no room" },
    old_copy: { state: "left", directory: "/run/tadoru/telemetry-1" },
    writes_stopped: { problem: "p" },
  })
  assert.deepEqual(
    healthProblems(health, NOW, null).map((problem) => problem.key),
    [
      "overview.health.telemetry.full.log_room",
      "overview.health.telemetry.writesStopped",
      "overview.health.telemetry.oldCopy.left",
    ],
  )
})

test("a query log that runs where node.toml asks, or that has no place that runs yet, gives no problem", () => {
  assert.deepEqual(healthProblems({ ...BASE, telemetry: ON_DISK }, NOW, null), [])
  // A room on the disk does nothing, so another room there waits for nothing.
  const disk: Health = { ...BASE, telemetry: { ...ON_DISK, requested: { storage: "disk", memory_mib: 128 } } }
  assert.deepEqual(healthProblems(disk, NOW, null), [])
  assert.deepEqual(healthProblems(telemetryOf({}), NOW, null), [])
  const memory = telemetryOf({ effective: { storage: "memory", memory_mib: 64, directory: "/run/tadoru/telemetry-1" } })
  assert.deepEqual(healthProblems(memory, NOW, null), [])
})

// The listeners with a device. Each gives one problem, with its entry, its list, the sockets of
// its worst state and all its sockets, and a link that opens its list on This node.
type Device = NonNullable<Health["listener_devices"]>[number]
type DeviceState = Device["states"][number]

function device(states: DeviceState[], extra: Partial<Device> = {}): Health {
  return {
    ...BASE,
    listener_devices: [
      { listener: "192.0.2.1:53@wg0", setting: "listen", sockets: { udp: 4, tcp: 1 }, states, ...extra },
    ],
  }
}

test("a device that is gone or was made again fails, and a renamed device is degraded with its new name", () => {
  const cases: [DeviceState, string, HealthProblem["level"], Record<string, string | number>][] = [
    [{ state: "gone", index: 7, sockets: { udp: 2, tcp: 1 } }, "gone", "failing", {}],
    [{ state: "made_again", index: 7, named: 9, sockets: { udp: 4, tcp: 1 } }, "made_again", "failing", {}],
    [{ state: "renamed", index: 7, name: "wg9", sockets: { udp: 4, tcp: 0 } }, "renamed", "degraded", { name: "wg9" }],
  ]
  for (const [stateOf, state, level, extra] of cases) {
    const sockets = stateOf.sockets.udp + stateOf.sockets.tcp
    assert.deepEqual(
      healthProblems(device([stateOf]), NOW, null),
      [
        {
          key: `overview.health.device.${state}`,
          level,
          values: { listener: "192.0.2.1:53@wg0", setting: "listen", sockets, total: 5, ...extra },
          help: { key: `overview.health.help.device.${state}`, values: {} },
          href: "/settings/node/",
          setting: "listen",
        },
      ],
      state,
    )
  }
})

test("a listener in a state that the console does not know names the state and is degraded", () => {
  const states = [{ state: laterWord<DeviceState["state"]>("moved"), index: 7, sockets: { udp: 1, tcp: 0 } }]
  assert.deepEqual(healthProblems(device(states, { setting: "quic_listen", sockets: { udp: 1, tcp: 0 } }), NOW, null), [
    {
      key: "overview.health.device.other",
      level: "degraded",
      values: { listener: "192.0.2.1:53@wg0", setting: "quic_listen", sockets: 1, total: 1, state: "moved" },
      help: { key: "overview.health.help.device.other", values: {} },
      href: "/settings/node/",
      setting: "quic_listen",
    },
  ])
  // A renamed device with no new name names its state the same way.
  const unnamed = healthProblems(device([{ state: "renamed", index: 7, sockets: { udp: 4, tcp: 1 } }]), NOW, null)
  assert.equal(unnamed[0]?.key, "overview.health.device.other")
  assert.equal(unnamed[0]?.values.state, "renamed")
  // A list of a newer server keeps the problem, and the link opens This node with no setting.
  const list = laterWord<Device["setting"]>("h4_listen")
  const later = healthProblems(
    device([{ state: "gone", index: 7, sockets: { udp: 1, tcp: 0 } }], { setting: list }),
    NOW,
    null,
  )
  assert.equal(later[0]?.href, "/settings/node/")
  assert.equal(later[0]?.setting, undefined)
  assert.equal(later[0]?.values.setting, "h4_listen")
})

test("a listener with sockets in two states names the worst, with the sockets of that state", () => {
  const states: DeviceState[] = [
    { state: "renamed", index: 8, name: "wg9", sockets: { udp: 2, tcp: 0 } },
    { state: "gone", index: 7, sockets: { udp: 2, tcp: 1 } },
  ]
  const [problem] = healthProblems(device(states), NOW, null)
  assert.equal(problem?.key, "overview.health.device.gone")
  assert.equal(problem?.level, "failing")
  assert.equal(problem?.values.sockets, 3)
})

test("a listener that a restart binds to another entry has a help that names that entry", () => {
  const states: DeviceState[] = [{ state: "gone", index: 7, sockets: { udp: 4, tcp: 1 } }]
  const [problem] = healthProblems(device(states, { restart: "192.0.2.1:53@eth1" }), NOW, null)
  assert.ok(problem)
  assert.deepEqual(problemHelp(problem, null), {
    key: "overview.health.help.device.restart",
    values: { entry: "192.0.2.1:53@eth1" },
  })
})

test("each listener gives its own problem, and an empty list gives none", () => {
  assert.deepEqual(healthProblems({ ...BASE, listener_devices: [] }, NOW, null), [])
  const gone: DeviceState = { state: "gone", index: 7, sockets: { udp: 1, tcp: 0 } }
  const health: Health = {
    ...BASE,
    listener_devices: [
      { listener: "192.0.2.1:53@wg0", setting: "listen", sockets: { udp: 1, tcp: 1 }, states: [gone] },
      {
        listener: "192.0.2.1:853@wg0",
        setting: "tls_listen",
        sockets: { udp: 0, tcp: 1 },
        states: [{ ...gone, sockets: { udp: 0, tcp: 1 } }],
      },
    ],
  }
  assert.deepEqual(
    healthProblems(health, NOW, null).map((problem) => [problem.values.listener, problem.setting]),
    [
      ["192.0.2.1:53@wg0", "listen"],
      ["192.0.2.1:853@wg0", "tls_listen"],
    ],
  )
})

test("a listener and the query log come after the secrets and before a refusal", () => {
  const health: Health = {
    ...device([{ state: "gone", index: 7, sockets: { udp: 1, tcp: 0 } }]),
    secrets: [{ name: "tls_pkcs12_password", reason: "wrong_mode" }],
    telemetry: { ...ON_DISK, old_copy: { state: "unknown" } },
    last_failure: { at: 0, problem: "Bad rule.", revision: 8 },
  }
  assert.deepEqual(
    healthProblems(health, NOW, null).map((problem) => problem.key),
    [
      "overview.health.secret.wrong_mode",
      "overview.health.device.gone",
      "overview.health.telemetry.oldCopy.unknown",
      "overview.health.refused",
    ],
  )
})

// One change of the place of the query log is one problem: the problem of the query log names the
// restart, so the count of the saved settings that wait leaves the settings of the place out.
test("a place of the query log that waits for a restart is not counted again among the saved settings", () => {
  const health = telemetryOf({ effective: { storage: "disk", directory: "/var/lib/tadoru" } })
  const info = (waits: string[]) => ({ waits_for_restart: waits }) as unknown as Info
  const alone = lineProblems({ health, readAt: NOW, info: info(["telemetry_storage"]) }, NOW, null)
  assert.deepEqual(
    alone.map((problem) => problem.key),
    ["overview.health.telemetry.restart.memory"],
  )
  const more = lineProblems(
    { health, readAt: NOW, info: info(["listen", "telemetry_storage", "telemetry_memory_mib"]) },
    NOW,
    null,
  )
  assert.deepEqual(
    more.map((problem) => [problem.key, problem.values.count]),
    [
      ["overview.health.telemetry.restart.memory", undefined],
      ["overview.health.restart", 1],
    ],
  )
  // With no problem of the place, the settings of the query log still count.
  const plain = lineProblems({ health: BASE, readAt: NOW, info: info(["telemetry_storage"]) }, NOW, null)
  assert.deepEqual(
    plain.map((problem) => [problem.key, problem.values.count]),
    [["overview.health.restart", 1]],
  )
})

// The key file of the shared keys does not read: one degraded problem with the word, and the fix of
// its group, the same group as on the Shared keys page.
type TsigKeysReason = NonNullable<Health["tsig_keys"]>["reason"]
const TSIG_KEYS_REASONS: TsigKeysReason[] = [
  "link",
  "not_a_file",
  "wrong_owner",
  "wrong_mode",
  "too_large",
  "unread",
  "not_toml",
  "version",
  "bad_entry",
  "duplicate",
  "too_many",
  "directory_link",
  "directory_not_a_directory",
  "directory_wrong_owner",
  "directory_wrong_mode",
  "directory_unread",
  "unsettled",
]

test("each word of a key file that does not read gives a degraded problem with the fix of its group", () => {
  for (const reason of TSIG_KEYS_REASONS) {
    assert.deepEqual(
      healthProblems({ ...BASE, tsig_keys: { reason } }, NOW, null),
      [
        {
          key: `overview.health.tsigKeys.${reason}`,
          level: "degraded",
          values: {},
          help: { key: `overview.health.help.tsigKeys.${faultGroup(reason)}`, values: {} },
          href: "/settings/keys/",
        },
      ],
      reason,
    )
  }
})

test("a word of a key file that the console does not know names the word, with the fix other", () => {
  const reason = laterWord<TsigKeysReason>("melted")
  assert.deepEqual(healthProblems({ ...BASE, tsig_keys: { reason } }, NOW, null), [
    {
      key: "overview.health.tsigKeys.other",
      level: "degraded",
      values: { reason: "melted" },
      help: { key: "overview.health.help.tsigKeys.other", values: {} },
      href: "/settings/keys/",
    },
  ])
})

test("the problem of the key file comes after the secrets and before a listener", () => {
  const health: Health = {
    ...device([{ state: "gone", index: 7, sockets: { udp: 1, tcp: 0 } }]),
    secrets: [{ name: "tls_pkcs12_password", reason: "wrong_mode" }],
    tsig_keys: { reason: "wrong_mode" },
  }
  assert.deepEqual(
    healthProblems(health, NOW, null).map((problem) => problem.key),
    ["overview.health.secret.wrong_mode", "overview.health.tsigKeys.wrong_mode", "overview.health.device.gone"],
  )
})

test("a viewer gets no link to Shared keys, and keeps the links of the pages that a viewer opens", () => {
  const [keys] = healthProblems({ ...BASE, tsig_keys: { reason: "unread" } }, NOW, null)
  const [secret] = healthProblems({ ...BASE, secrets: [{ name: "tls_pkcs12_password", reason: "unread" }] }, NOW, null)
  assert.ok(keys && secret)
  assert.equal(problemLink(keys, sessionOf("viewer")), undefined)
  assert.equal(problemLink(keys, sessionOf("operator")), "/settings/keys/")
  assert.equal(problemLink(keys, sessionOf("admin")), "/settings/keys/")
  assert.equal(problemLink(secret, sessionOf("viewer")), "/settings/node/")
  assert.equal(
    problemLink({ key: "overview.health.clock", level: "failing", values: {} }, sessionOf("admin")),
    undefined,
  )
})

// The local root is a copy of the root zone that the walk of the resolver reads in place of the
// root servers. The server warns only of a copy out of use for more than 15 minutes for a fault, so
// the problem follows `not_in_use` alone, with the words of the server in gray.
test("a local root out of use for a fault gives one degraded problem with the words of the server", () => {
  const words = "the trust anchors of the root hold no key, so the walk reads no copy of the root"
  const health: Health = {
    ...BASE,
    local_root: { zone: "root", not_in_use: { reason: "no-anchor", since: NOW / 1000 - 3600, words } },
  }
  const problems = healthProblems(health, NOW, null)
  assert.deepEqual(problems, [{ key: "overview.health.localRoot", level: "degraded", values: {}, detail: words }])
  const [problem] = problems
  assert.ok(problem)
  assert.deepEqual(problemHelp(problem, null), { key: "overview.health.help.localRoot", values: {} })
  assert.equal(healthLevel(problems), "degraded")
})

test("a local root in use, or out of use for a choice or a moment, gives no problem", () => {
  assert.deepEqual(healthProblems({ ...BASE, local_root: { zone: "root" } }, NOW, null), [])
})

test("a secondary zone with no copy fails, because it answers no name", () => {
  for (const state of ["unloaded", "expired"] as const) {
    const health: Health = { ...BASE, zones: [{ zone: "partner", state, reason: "a reason" }] }
    const [problem] = healthProblems(health, NOW, null)
    assert.ok(problem, state)
    assert.equal(problem.key, `overview.health.zoneCopy.${state}`)
    assert.equal(problem.level, "failing")
    assert.equal(problem.zone, "partner")
    assert.equal(problemHelp(problem, null).key, "overview.health.help.zoneCopy")
  }
})

test("a secondary zone whose copy nothing checked needs a look and does not fail, because it answers", () => {
  const health: Health = { ...BASE, zones: [{ zone: "partner", state: "zonemd_off", reason: "a reason" }] }
  const problems = healthProblems(health, NOW, null)
  assert.deepEqual(problems, [
    {
      key: "overview.health.zoneUnchecked",
      level: "degraded",
      values: { zone: "partner" },
      zone: "partner",
      help: { key: "overview.health.help.zoneUnchecked", values: {} },
    },
  ])
  assert.equal(healthLevel(problems), "degraded")
})

test("a signature of a copy that ends soon needs a look, and one that ended fails", () => {
  for (const [state, level] of [
    ["signatures_end_soon", "degraded"],
    ["signatures_ended", "failing"],
  ] as const) {
    const health: Health = { ...BASE, zones: [{ zone: "partner", state, reason: "a reason" }] }
    assert.deepEqual(healthProblems(health, NOW, null), [
      {
        key: `overview.health.zoneSignatures.${state}`,
        level,
        values: { zone: "partner" },
        zone: "partner",
        help: { key: `overview.health.help.zoneSignatures.${state}`, values: {} },
      },
    ])
  }
})

test("a zone with two states of its copy gives a line for each", () => {
  const zones = (["zonemd_off", "signatures_end_soon"] as const).map((state) => ({
    zone: "partner",
    state,
    reason: "a reason",
  }))
  assert.deepEqual(
    healthProblems({ ...BASE, zones }, NOW, null).map(({ key }) => key),
    ["overview.health.zoneUnchecked", "overview.health.zoneSignatures.signatures_end_soon"],
  )
})

test("the box lists what fails first, and no more than four problems", () => {
  const problem = (key: string, level: "failing" | "degraded") => ({ key, level, values: {} })
  const all = [problem("a", "degraded"), problem("b", "failing"), problem("c", "degraded")]
  assert.deepEqual(
    listedProblems(all).shown.map(({ key }) => key),
    ["b", "a", "c"],
  )
  assert.equal(listedProblems(all).more, 0)
  const many = [...all, problem("d", "degraded"), problem("e", "failing"), problem("f", "degraded")]
  assert.deepEqual(
    listedProblems(many).shown.map(({ key }) => key),
    ["b", "e", "a", "c"],
  )
  assert.equal(listedProblems(many).more, 2)
})

// The client identity of zone transfers does not read, or its store did not open: one degraded
// problem with its state, the reason of the server in gray where an admin reads it, and the link
// to the row of the identity on This node.
type IdentityState = NonNullable<Health["transfer_identity"]>["state"]

test("each state of the transfer identity gives a degraded problem with the reason and its row", () => {
  const reason = "the key of pki/transfer-client/3 does not match its certificate"
  for (const state of ["unreadable", "unopened"] as const) {
    assert.deepEqual(
      healthProblems({ ...BASE, transfer_identity: { state, reason } }, NOW, null),
      [
        {
          key: `overview.health.transferIdentity.${state}`,
          level: "degraded",
          values: {},
          detail: reason,
          href: "/settings/node/",
          setting: "transfer_identity",
        },
      ],
      state,
    )
  }
})

test("a viewer and an operator read the state of the transfer identity alone, with no gray words", () => {
  const [problem] = healthProblems({ ...BASE, transfer_identity: { state: "unopened" } }, NOW, null)
  assert.ok(problem)
  assert.equal(problem.detail, undefined)
  assert.deepEqual(problemHelp(problem, null), { key: "overview.health.help.transferIdentity.unopened", values: {} })
  assert.equal(problemLink(problem, sessionOf("viewer")), "/settings/node/")
})

test("a state of the transfer identity that the console does not know names the state", () => {
  const state = laterWord<IdentityState>("expired")
  const [problem] = healthProblems({ ...BASE, transfer_identity: { state } }, NOW, null)
  assert.ok(problem)
  assert.equal(problem.key, "overview.health.transferIdentity.other")
  assert.deepEqual(problem.values, { state: "expired" })
  assert.equal(problemHelp(problem, null).key, "overview.health.help.transferIdentity.other")
})

test("the problem of the transfer identity comes after the key file and before a listener", () => {
  const health: Health = {
    ...device([{ state: "gone", index: 7, sockets: { udp: 1, tcp: 0 } }]),
    tsig_keys: { reason: "wrong_mode" },
    transfer_identity: { state: "unreadable" },
  }
  assert.deepEqual(
    healthProblems(health, NOW, null).map((problem) => problem.key),
    [
      "overview.health.tsigKeys.wrong_mode",
      "overview.health.transferIdentity.unreadable",
      "overview.health.device.gone",
    ],
  )
})

test("a health with no transfer identity gives no problem of it", () => {
  assert.deepEqual(healthProblems(BASE, NOW, null), [])
})

test("API tokens that end soon are one degraded problem, whose link and help follow what the account can open", () => {
  assert.deepEqual(healthProblems({ ...BASE, tokens_ending_soon: 0 }, NOW, null), [])
  const [problem, ...others] = healthProblems({ ...BASE, tokens_ending_soon: 2 }, NOW, null)
  assert.ok(problem)
  assert.equal(others.length, 0)
  assert.deepEqual([problem.key, problem.level, problem.values], ["overview.health.tokens", "degraded", { count: 2 }])
  assert.equal(problem.tab, "tokens")
  const help = (name: string) => ({ key: `overview.health.help.${name}`, values: problem.values })
  assert.equal(problemLink(problem, sessionOf("admin")), "/settings/accounts/")
  assert.deepEqual(problemHelp(problem, sessionOf("admin")), help("tokens"))
  // A group can make an administrator of an account with another role.
  const byGroup = sessionOf("viewer", { admin: true })
  assert.equal(problemLink(problem, byGroup), "/settings/accounts/")
  assert.deepEqual(problemHelp(problem, byGroup), help("tokens"))
  for (const session of [sessionOf("operator"), sessionOf("viewer"), sessionOf("limited")]) {
    assert.equal(problemLink(problem, session), "/account/", session.identity.role)
    assert.deepEqual(problemHelp(problem, session), { ...help("tokensOwn"), values: {} }, session.identity.role)
  }
})

test("each account at which somebody guesses codes is one degraded problem, with a link to the accounts", () => {
  const guessed = [
    { account: "bob", wrong_codes: 10 },
    { account: "eve", wrong_codes: 1234 },
  ]
  const problems = healthProblems({ ...BASE, guessed_codes: guessed }, NOW, null)
  assert.deepEqual(
    problems.map(({ key, level, values }) => [key, level, values]),
    [
      ["overview.health.guessedCodes", "degraded", { account: "bob", count: 10 }],
      ["overview.health.guessedCodes", "degraded", { account: "eve", count: 1234 }],
    ],
  )
  for (const problem of problems) {
    assert.equal(problemLink(problem, sessionOf("admin")), "/settings/accounts/")
    assert.deepEqual(problemHelp(problem, sessionOf("admin")), {
      key: "overview.health.help.guessedCodes",
      values: problem.values,
    })
  }
  assert.deepEqual(healthProblems({ ...BASE, guessed_codes: [] }, NOW, null), [])
})

// None of these states says that the zone takes no update, so no line says it.
test("each state of the signing of a zone has its own line, with the words of the server under it", () => {
  for (const [state, level] of [
    ["zone_signatures_ended", "failing"],
    ["signatures_from_the_future", "failing"],
    ["renewal_failing", "degraded"],
    ["not_renewed", "degraded"],
    ["expire_too_long", "degraded"],
    ["no_room_for_rollover", "degraded"],
    ["rollover_waits", "degraded"],
  ] as const) {
    const health: Health = { ...BASE, zones: [{ zone: "home", state, reason: "a reason" }] }
    assert.deepEqual(healthProblems(health, NOW, null), [
      {
        key: `overview.health.zoneSigning.${state}`,
        level,
        values: { zone: "home" },
        zone: "home",
        detail: "a reason",
        help: { key: `overview.health.help.zoneSigning.${state}`, values: {} },
      },
    ])
    const text = String(english(`overview.health.zoneSigning.${state}`))
    assert.doesNotMatch(text, /takes no update/)
  }
})

test("the change of a key that waits has the help of its cause, and the words of the server under it", () => {
  type Cause = NonNullable<NonNullable<Health["zones"]>[number]["key_change"]>
  const problemOf = (key_change?: Cause) => {
    const zones: Health["zones"] = [{ zone: "home", state: "key_change_waits", reason: "a reason", key_change }]
    const [problem, ...others] = healthProblems({ ...BASE, zones }, NOW, null)
    assert.equal(others.length, 0)
    return problem
  }
  const { enum: causes } = readFixture().components?.schemas?.KeyChangeCode as { enum: Cause[] }
  assert.deepEqual(
    new Set(causes),
    new Set(["failing", "goal", "parent_edit", "zone_server", "parent_server", "waits"]),
  )
  for (const cause of causes) {
    assert.deepEqual(problemOf(cause), {
      key: "overview.health.zoneSigning.key_change_waits",
      level: "degraded",
      values: { zone: "home" },
      zone: "home",
      detail: "a reason",
      help: { key: `overview.health.help.keyChange.${cause}`, values: {} },
    })
    assert.equal(typeof english(`overview.health.help.keyChange.${cause}`), "string", cause)
  }
  for (const cause of [undefined, laterWord<Cause>("holiday")]) {
    assert.equal(problemOf(cause)?.help?.key, "overview.health.help.keyChange.other", cause)
  }
})

test("a state of a zone that the console does not know says only that the zone needs a look", () => {
  type ZoneState = NonNullable<Health["zones"]>[number]["state"]
  const state = laterWord<ZoneState>("rollover_paused")
  const [problem, ...others] = healthProblems(
    { ...BASE, zones: [{ zone: "home", state, reason: "a reason" }] },
    NOW,
    null,
  )
  assert.deepEqual(problem, {
    key: "overview.health.zoneOther",
    level: "degraded",
    values: { zone: "home", reason: "a reason" },
    zone: "home",
  })
  assert.equal(others.length, 0)
  assert.equal(english("overview.health.zoneOther"), "The zone {{zone}} needs your attention: {{reason}}")
})

// Each state of the API document has a line that the console knows, so a new state in the document fails
// here until it has its words.
test("no state of the API document gets the line of an unknown state", () => {
  const document = readFixture() as unknown as { components: { schemas: { ZoneHealthState: { enum: string[] } } } }
  const states = document.components.schemas.ZoneHealthState.enum
  assert.ok(states.length >= 16)
  for (const state of states) {
    const zones = [{ zone: "home", state, reason: "a reason" }] as Health["zones"]
    const keys = healthProblems({ ...BASE, zones }, NOW, null).map(({ key }) => key)
    assert.equal(keys.includes("overview.health.zoneOther"), false, state)
  }
})

const HELD: Health = { ...BASE, withheld_names: [{ name: "example.org.", reason: "signed_before" }] }
const zoneOf = (enabled: boolean) => ({ id: "ex", name: "example.org.", kind: "primary", enabled }) as ZoneRow

test("a report with no held name and no clock of the signing gives no problem", () => {
  assert.deepEqual(healthProblems({ ...BASE, withheld_names: [] }, NOW, null, []), [])
})

test("a held name with no zone fails, and opens the Zones page", () => {
  assert.deepEqual(healthProblems(HELD, NOW, null, []), [
    {
      key: "overview.health.held",
      level: "failing",
      values: { name: "example.org" },
      why: { key: "zones.held.why.signed_before", values: {} },
      help: { key: "overview.health.help.held.decide", values: {} },
      href: "/zones/",
    },
  ])
})

test("a held name of a zone that is turned off opens the zone, and says nothing of an administrator", () => {
  const [problem, ...others] = healthProblems(HELD, NOW, null, [zoneOf(false)])
  assert.equal(others.length, 0)
  assert.deepEqual(
    [problem?.zone, problem?.href, problem?.help?.key],
    ["ex", undefined, "overview.health.help.held.off"],
  )
  assert.doesNotMatch(String(english("overview.health.help.held.off")), /administrator/)
})

test("a held name before the list of the zones reads sends nobody to a decision", () => {
  const [problem] = healthProblems(HELD, NOW, null)
  assert.deepEqual([problem?.href, problem?.help?.key], ["/zones/", "overview.health.help.held.unread"])
  assert.doesNotMatch(String(english("overview.health.help.held.unread")), /administrator/)
})

test("each held name has its own problem", () => {
  const withheld_names = [
    { name: "a.example.", reason: "signing_held" as const },
    { name: "b.example.", reason: "signing_owed" as const },
  ]
  const problems = healthProblems({ ...BASE, withheld_names }, NOW, null, [])
  assert.deepEqual(
    problems.map((problem) => [problem.values.name, problem.help?.key]),
    [
      ["a.example", "overview.health.help.held.decide"],
      ["b.example", "overview.health.help.held.retries"],
    ],
  )
})

test("the clock of the signing needs a look, with the words of the server", () => {
  const states = ["no-time-witness", laterWord<"no-time-witness">("no-hour")] as const
  for (const state of states) {
    const word = state === "no-time-witness" ? state : "other"
    assert.deepEqual(healthProblems({ ...BASE, signing_clock: { state, way_out: "run a command" } }, NOW, null), [
      {
        key: `overview.health.signingClock.${word}`,
        level: "degraded",
        values: {},
        detail: "run a command",
        help: { key: `overview.health.help.signingClock.${word}`, values: {} },
      },
    ])
  }
})
