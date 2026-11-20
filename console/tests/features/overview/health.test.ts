import assert from "node:assert/strict"
import { test } from "node:test"

import type { Health } from "../../../lib/api/health.ts"
import type { InnerSwitch, Switch } from "../../../lib/blocking/switch.ts"
import {
  healthLevel,
  healthProblems,
  lineProblems,
  needsClock,
  problemHelp,
} from "../../../features/overview/health.ts"
import { laterWord, withZone } from "../../helpers.ts"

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
  assert.deepEqual(problemHelp(SETTING_PROBLEM), { key: "overview.health.help.blockingSetting", values: {} })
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
// refused yet, so the server gives no expires_at and no problem (11.07 task 15f).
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

// 07.01 task 13c: the server makes a certificate of its own with tls_self_signed, and names it by
// the file pki/self-signed/current (server 11.07 task 18). Its expiry, its end near and a failed
// renewal have other causes than ACME and the files: a busy store, a write that failed, or a clock
// that the server does not trust yet. So those three states get a help of their own. The other
// states, and every state of another file, keep the help of their key.
const SELF_SIGNED = "pki/self-signed/current"

for (const state of ["expired", "expires_soon", "renewal_failing"] as const) {
  test(`a self-signed certificate in state ${state} gives the help of the source that the server makes`, () => {
    const made = { ...certificate(state, NOW / 1000 + 5 * DAY_SECONDS + 3600), file: SELF_SIGNED }
    const [problem] = healthProblems({ ...BASE, certificates: [made] }, NOW, null)
    assert.equal(problem?.key, `overview.health.certificate.${state}`)
    assert.deepEqual(problem.values, { file: SELF_SIGNED, count: 5 })
    assert.deepEqual(problemHelp(problem), { key: `overview.health.help.certificate.selfSigned.${state}`, values: {} })
  })
}

test("a certificate of ACME or of a file keeps the help of its state", () => {
  for (const file of ["pki/acme/current", "/etc/tadoru/tls/dot.pem"]) {
    const failing = { ...certificate("renewal_failing"), file }
    const [problem] = healthProblems({ ...BASE, certificates: [failing] }, NOW, null)
    assert.ok(problem, file)
    assert.equal(problem.help, undefined, file)
    assert.equal(problemHelp(problem).key, "overview.health.help.certificate.renewal_failing", file)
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

test("each zone gives its name and reason as a degraded problem with no link", () => {
  const zones: Health["zones"] = [
    { zone: "home.arpa", reason: "The journal is stopped.", state: "stopped" },
    { zone: "lab.example", reason: "zone.toml turns it off.", state: "off" },
  ]
  assert.deepEqual(healthProblems({ ...BASE, zones }, NOW, null), [
    {
      key: "overview.health.zone",
      level: "degraded",
      values: { zone: "home.arpa", reason: "The journal is stopped." },
      help: { key: "overview.health.help.zone.stopped", values: {} },
    },
    {
      key: "overview.health.zone",
      level: "degraded",
      values: { zone: "lab.example", reason: "zone.toml turns it off." },
      help: { key: "overview.health.help.zone.off", values: {} },
    },
  ])
})

test("a last failure above the running revision is degraded and links to the history", () => {
  const problems = healthProblems({ ...BASE, last_failure: { at: 0, problem: "Bad rule.", revision: 8 } }, NOW, null)
  assert.deepEqual(problems, [
    { key: "overview.health.refused", level: "degraded", values: {}, href: "/settings/history/" },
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

// Decision 241: the line of help of a problem has the key of the problem under
// overview.health.help, with the same values.
test("the line of help of a problem keeps its name and its values", () => {
  const problem = { key: "overview.health.certificate.expired", level: "failing", values: { file: "a.pem" } } as const
  assert.deepEqual(problemHelp(problem), { key: "overview.health.help.certificate.expired", values: { file: "a.pem" } })
})

// Decision 241: a zone that takes no update gets the line of help of its state, because a stopped
// zone answers SERVFAIL, a zone turned off answers no name, and the others still answer. A state
// that a newer server gives gets the line of other.
test("the line of help of a zone follows its state", () => {
  type ZoneState = NonNullable<Health["zones"]>[number]["state"]
  const cases: [ZoneState, string][] = [
    ["off", "off"],
    ["stopped", "stopped"],
    ["at_files", "at_files"],
    ["unsettled", "unsettled"],
    ["frozen", "frozen"],
    [laterWord<ZoneState>("paused"), "other"],
  ]
  for (const [state, name] of cases) {
    const health: Health = { ...BASE, zones: [{ zone: "home.arpa", state, reason: "a reason" }] }
    const [problem] = healthProblems(health, NOW, null)
    assert.ok(problem, state)
    assert.deepEqual(problemHelp(problem), { key: `overview.health.help.zone.${name}`, values: {} }, state)
  }
})

// Server 11.07 task 7: each unreadable secret of the node gives one degraded problem with its name
// and a key for its reason, with a link to its row on the This node page (07.01 task 12). The
// line of help follows the group of the reason, as the table of the troubleshooting page of the
// server does. A reason of a newer server gets the key and the help of other, with the word.
type SecretReason = NonNullable<Health["secrets"]>[number]["reason"]

const SECRET_HELP: [SecretReason, string][] = [
  ["link", "kind"],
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
          values: { name: "tls_pkcs12_password" },
          help: { key: `overview.health.help.secret.${group}`, values: {} },
          href: "/settings/node/",
          setting: "tls_pkcs12_password",
        },
      ],
      reason,
    )
  }
})

test("a secret with a reason the console does not know names the reason", () => {
  const secrets = [{ name: "tls_pkcs12_password" as const, reason: laterWord<SecretReason>("expired") }]
  assert.deepEqual(healthProblems({ ...BASE, secrets }, NOW, null), [
    {
      key: "overview.health.secret.other",
      level: "degraded",
      values: { name: "tls_pkcs12_password", reason: "expired" },
      help: { key: "overview.health.help.secret.other", values: {} },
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
