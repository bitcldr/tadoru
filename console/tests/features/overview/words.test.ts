import { readFileSync } from "node:fs"
// Holds the words of the overview to the table "Words on the screen" of
// docs/02-monitor/02-overview.md. The parts of the page that are built have
// their keys in common.json, with the text of the table.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Health } from "../../../lib/api/health.ts"
import type { Info } from "../../../lib/api/info.ts"
import { healthProblems, lineProblems, problemHelp } from "../../../features/overview/health.ts"
import { SERIES } from "../../../features/overview/series.ts"
import { english, laterWord, wordsTable } from "../../helpers.ts"

type CertificateState = NonNullable<Health["certificates"]>[number]["state"]
type BlockingState = NonNullable<Health["blocking_disabled"]>["state"]
type SecretReason = NonNullable<Health["secrets"]>[number]["reason"]

// The 15 reasons of an unreadable secret of the node (server 11.07 task 7).
const SECRET_REASONS: SecretReason[] = [
  "link",
  "not_a_file",
  "wrong_owner",
  "wrong_mode",
  "empty",
  "too_large",
  "not_utf8",
  "bad_character",
  "unread",
  "directory_link",
  "directory_not_a_directory",
  "directory_wrong_owner",
  "directory_wrong_mode",
  "directory_unread",
  "unsettled",
]

const FEATURE = "docs/02-monitor/02-overview.md"

// The setting enabled of blocking.toml: on, and off, which gives the problem
// of the setting (03-blocklists.md task 8).
const SETTINGS = [true, false]

// The parts of the page that are built: the range control, the status icon,
// the cards, the chart, the top lists, the donuts, the waiting panels and the
// line of a panel with no queries.
const BUILT = [
  "overview.range.",
  "overview.health.",
  "overview.running",
  "overview.cards.",
  "overview.chart.",
  "overview.series.",
  "overview.meaning.",
  "overview.top.",
  "overview.donut.",
  "overview.typeParts.",
  "overview.codeParts.",
  "overview.transportParts.",
  "overview.parts.",
  "overview.devices",
  "overview.qtypes",
  "overview.rcodes",
  "overview.transports",
  "overview.waiting",
  "overview.noQueries",
]

test("each key of the built parts has the text of the table", () => {
  const rows = wordsTable(FEATURE).filter(([key]) => BUILT.some((prefix) => key.startsWith(prefix)))
  assert.ok(rows.length >= 40, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key that the helpers give has a text", () => {
  const states: CertificateState[] = [
    "expired",
    "expires_soon",
    "reload_failed",
    "renewal_failing",
    "waiting_for_acme",
    "waiting_for_files",
    laterWord("revoked"),
  ]
  const certificates = states.map((state) => ({ file: "certs/dot.pem", ok: false, state, expires_at: 2_000_000_000 }))
  const sick: Health = {
    live: true,
    revision: 1,
    listen: [],
    upstreams: 1,
    query_log: "ready",
    blocking: { ok: false, serving: 0, sources: 1 },
    certificates,
    clock: { state: "wrong", floor: 0, grace: false, graced: 0, now: 0, refused: 0, witnessed: true },
    discovery: { ok: false, local_answer: [], name: "dns.example", sets: [] },
    dnssec: { ok: false },
    last_failure: { revision: 2 } as Health["last_failure"],
    zones: [{ zone: "example.com.", reason: "no key" }] as Health["zones"],
    secrets: [...SECRET_REASONS, laterWord<SecretReason>("expired")].map((reason) => ({
      name: "tls_pkcs12_password" as const,
      reason,
    })),
  }
  const keys = [
    ...healthProblems(sick, 0, null).map((problem) => problem.key),
    ...(["off", laterWord<BlockingState>("paused")] as const).flatMap((state) =>
      SETTINGS.flatMap((enabled) =>
        [3600, null].flatMap((remaining_seconds) =>
          lineProblems(
            {
              health: {
                ...sick,
                blocking_disabled: { state, remaining_seconds, enabled, in_force: "off" as const },
              },
              readAt: 0,
            },
            0,
            null,
          ).map((problem) => problem.key),
        ),
      ),
    ),
    ...SERIES.flatMap((series) => [series.label, series.meaning]),
  ]
  assert.ok(keys.length > 15, `only ${keys.length} keys`)
  for (const key of new Set(keys)) {
    assert.equal(typeof english(key), "string", key)
  }
  const table = new Set(wordsTable(FEATURE).map(([key]) => key))
  const secrets = keys.filter((key) => key.startsWith("overview.health.secret."))
  assert.equal(new Set(secrets).size, SECRET_REASONS.length + 1)
  for (const key of secrets) assert.ok(table.has(key), `the words table has no ${key}`)
})

// Decision 241: each problem of the status icon has a second line that says what it means and
// what to do, so each key that the helpers give has its line of help, also the restart.
test("each problem that the helpers give has its line of help", () => {
  const sick: Health = {
    live: true,
    revision: 1,
    listen: [],
    upstreams: 1,
    query_log: "ready",
    blocking: { ok: false, serving: 0, sources: 1 },
    certificates: [
      ...(
        [
          "expired",
          "expires_soon",
          "reload_failed",
          "renewal_failing",
          "waiting_for_acme",
          "waiting_for_files",
        ] as const
      ).map((state) => ({ file: "certs/dot.pem", ok: false, state, expires_at: 2_000_000_000 })),
      // A refused read before the first certificate has no expires_at.
      { file: "certs/dot.p12", ok: false, state: "reload_failed", problem: "the password does not open the file" },
      // The certificate that the server makes itself (07.01 task 13c).
      ...(["expired", "expires_soon", "renewal_failing"] as const).map((state) => ({
        file: "pki/self-signed/current",
        ok: false,
        state,
        expires_at: 2_000_000_000,
      })),
    ],
    clock: { state: "wrong", floor: 0, grace: false, graced: 0, now: 0, refused: 0, witnessed: true },
    discovery: { ok: false, local_answer: [], name: "dns.example", sets: [] },
    dnssec: { ok: false },
    last_failure: { revision: 2 } as Health["last_failure"],
    zones: (["off", "stopped", "at_files", "unsettled", "frozen", laterWord("paused")] as const).map((state) => ({
      zone: "example.com.",
      state,
      reason: "no key",
    })) as Health["zones"],
    secrets: [...SECRET_REASONS, laterWord<SecretReason>("expired")].map((reason) => ({
      name: "tls_pkcs12_password" as const,
      reason,
    })),
  }
  const info = { waits_for_restart: ["listen"] } as unknown as Info
  const problems = [
    ...lineProblems({ health: sick, readAt: 0, info }, 0, null),
    ...(["off", laterWord<BlockingState>("paused")] as const).flatMap((state) =>
      SETTINGS.flatMap((enabled) =>
        [3600, null].flatMap((remaining_seconds) =>
          lineProblems(
            {
              health: {
                ...sick,
                blocking_disabled: { state, remaining_seconds, enabled, in_force: "off" as const },
              },
              readAt: 0,
            },
            0,
            null,
          ),
        ),
      ),
    ),
    ...healthProblems(
      { ...sick, certificates: [{ file: "certs/dot.pem", ok: false, state: laterWord("revoked") }] },
      0,
      null,
    ),
  ]
  const helps = new Set(problems.map((problem) => problemHelp(problem).key))
  for (const name of [
    "restart",
    "blockingOff",
    "blockingTill",
    "blockingSetting",
    "blockingState",
    "certificate.other",
    "certificate.reload_failed",
    "certificate.waiting_for_files",
    "certificate.selfSigned.expired",
    "certificate.selfSigned.expires_soon",
    "certificate.selfSigned.renewal_failing",
    "zone.stopped",
    "zone.other",
    "secret.mode",
    "secret.owner",
    "secret.kind",
    "secret.directory_kind",
    "secret.value",
    "secret.unread",
    "secret.unsettled",
    "secret.other",
  ]) {
    assert.ok(helps.has(`overview.health.help.${name}`), name)
  }
  for (const key of helps) assert.equal(typeof english(key), "string", key)
  const table = new Set(wordsTable(FEATURE).map(([key]) => key))
  for (const key of helps) assert.ok(table.has(key), `the words table has no ${key}`)
})

// 07.01 task 13c: the help of a certificate that the server makes names the causes of that source,
// not ACME, and sends the user to the entry of the troubleshooting page of the server. The clock
// that the server does not trust yet is the cause of each state, and a busy store, such as a
// backup, is a cause of a failed renewal, which the server tries again every minute.
test("the help of a self-signed certificate names its own causes and the troubleshooting entry", () => {
  const help = (state: string) => String(english(`overview.health.help.certificate.selfSigned.${state}`))
  const clock = `"${english("settingsFields.node.clock_grace_minutes.label")}"`
  for (const state of ["expired", "expires_soon", "renewal_failing"]) {
    assert.ok(help(state).includes('"A self-signed certificate that does not serve"'), state)
    assert.ok(!help(state).includes("ACME"), state)
  }
  // OC-A-001: the server reports a renewal that the clock blocks as renewal_failing, then expired.
  // So expires_soon means that no renewal ran, and its help points to the store, the log and a
  // restart, and names the line of a failed renewal for the clock.
  for (const state of ["expired", "renewal_failing"]) {
    assert.ok(help(state).includes("does not trust the clock"), state)
    assert.ok(help(state).includes(clock), state)
    // OC-A-003: an untrusted clock stops only a certificate that ends later.
    assert.ok(help(state).includes("cannot make a certificate that ends later"), state)
  }
  assert.ok(help("expires_soon").includes("no renewal ran"))
  assert.ok(help("expires_soon").includes("pki/self-signed/"))
  assert.ok(help("expires_soon").includes("tadoru health"))
  assert.ok(help("expires_soon").includes("restart"))
  const failed = String(english("overview.health.certificate.renewal_failing")).split("}} ")[1]
  assert.ok(help("expires_soon").includes(`"${failed}"`))
  assert.ok(!help("expires_soon").includes(clock))
  // OC-A-002: a certificate that waits is tried every minute, and the rest at the hourly check.
  assert.ok(help("renewal_failing").includes("backup"))
  assert.ok(help("renewal_failing").includes("every minute"))
  assert.ok(help("renewal_failing").includes("every hour"))
  assert.ok(help("expired").includes("tadoru health"))
})

// FS-A-002: a refused read of the files is reload_failed both where an older
// certificate still serves (with expires_at) and where none served yet (with
// none). Its one line of help says what each case means, and so does the
// line of a file that waits for its first read.
test("the help of a refused read holds with and without a certificate that serves", () => {
  const refusal = "the password does not open the file"
  const health = (expires_at?: number): Health => ({
    live: true,
    revision: 1,
    listen: [],
    upstreams: 1,
    query_log: "ready",
    certificates: [{ file: "server.p12", ok: false, state: "reload_failed", problem: refusal, expires_at }],
  })
  const [serving] = healthProblems(health(2_000_000_000), 0, null)
  const [none] = healthProblems(health(), 0, null)
  assert.ok(serving && none)
  assert.notEqual(serving.values.count, undefined)
  assert.equal(none.values.count, undefined)
  const key = problemHelp(serving).key
  assert.equal(problemHelp(none).key, key)
  const help = english(key)
  assert.equal(typeof help, "string")
  assert.match(help as string, /Where a certificate served before, it still serves\./)
  assert.match(help as string, /Where none served yet, devices cannot use encrypted DNS .* until a read works\./)
  assert.doesNotMatch(english("overview.health.certificate.reload_failed") as string, /again/)
  const waiting = english("overview.health.help.certificate.waiting_for_files")
  assert.match(waiting as string, /no certificate serves/)
})

// C78-A-001: a certificate serves, and the password of its PKCS #12 file
// changes while a revision lands. The server sends reload_failed with
// expires_at and the problem PASSWORD_MOVED of tadoru/src/listeners.rs.
// Nothing was refused, so the help names this case too, and asks for a fix
// only where the words name a refusal.
test("the help of reload_failed holds for a password that waits for the next read", () => {
  const moved = "the password of tls_pkcs12_file changed while a revision landed. The next read takes it"
  const [problem] = healthProblems(
    {
      live: true,
      revision: 1,
      listen: [],
      upstreams: 1,
      query_log: "ready",
      certificates: [
        { file: "/etc/tadoru/dns.p12", ok: false, state: "reload_failed", problem: moved, expires_at: 2_000_000_000 },
      ],
    },
    0,
    null,
  )
  assert.ok(problem)
  assert.equal(problem.key, "overview.health.certificate.reload_failed")
  assert.equal(problem.detail, moved)
  assert.notEqual(problem.values.count, undefined)
  const help = english(problemHelp(problem).key)
  assert.equal(typeof help, "string")
  assert.match(help as string, /a change of the password of a PKCS #12 file waits for the next read\./)
  assert.match(help as string, /If they name a refusal, fix what they name/)
})

// The labels of the cards (01-shell.md, the labels of the values): each key is in
// the source and in the words table.
test("the labels of the values use keys of the table", () => {
  const source = ["features/overview/cards.tsx"]
    .map((path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"))
    .join("\n")
  const table = new Set(wordsTable(FEATURE).map(([key]) => key))
  for (const key of [
    "overview.cards.share",
    "overview.cards.latencySince",
    "overview.cards.latencyNone",
    "overview.cards.latencySome",
    "overview.cards.latencyBehind",
    "overview.cards.p50Info",
    "overview.cards.p95Info",
    "overview.cards.p99Info",
  ]) {
    assert.ok(source.includes(`"${key}"`), `the page does not use ${key}`)
    assert.ok(table.has(key), `the words table has no ${key}`)
  }
})

// The three percentiles are of the whole range, as the other cards are, so
// the card names the range and no single hour (decision 179 of the
// maintainer). The line of the slowest hour is gone: the chart shows each hour.
test("the response time card names the range beside its title, and no hour", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  const title = source.indexOf('t("overview.cards.responseTime")')
  const aside = source.indexOf("aside={", title)
  const range = source.indexOf("t(`overview.cards.last.${range}`)", title)
  const p50 = source.indexOf("band={card.p50}")
  assert.ok(p50 > 0, "the card draws no p50")
  assert.ok(aside > 0 && aside < range, "the range is not in the row of the title")
  assert.ok(range < p50, "the range does not come before the figures")
  assert.doesNotMatch(source, /slowest|latestHour|latencyCounting/i)
  for (const each of ["24h", "7d", "30d"]) {
    assert.equal(typeof english(`overview.cards.last.${each}`), "string", each)
  }
})

// The note of the first hour with times wraps on a narrow card. Its time
// stays whole, so a date such as 2026-11-04 and its hour never break at the
// hyphen or the space: the time is a span that does not wrap.
test("the time of the first hour with times stays whole where its note wraps", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  assert.match(source, /i18nKey="overview\.cards\.latencySince"/)
  assert.match(source, /components=\{\{ time: <span className="whitespace-nowrap" \/> \}\}/)
  assert.match(String(english("overview.cards.latencySince")), /<time>\{\{time\}\}<\/time>/)
})

// The range sits in the row of the title, away from the figures, so a screen
// reader that reads the list of figures hears their range as its description.
test("the list of response times has the range as its description", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  assert.match(source, /const rangeId = useId\(\)/)
  assert.match(source, /<p id=\{rangeId\}\s/)
  assert.match(source, /<dl\s+aria-describedby=\{rangeId\}\s/)
})

// Query activity covers the range too, so it names the range beside its
// title, as Response time does. Blocklists shows a current count, which no
// range changes, so it names none (decisions 184 and 185 of the maintainer).
test("the query activity card names the range beside its title, and Blocklists names none", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  assert.match(
    source,
    /title=\{t\("overview\.cards\.activity"\)\}\s*aside=\{(?:\s*\/\/[^\n]*)*\s*<p id=\{activityId\} className="text-muted-foreground text-sm">\s*\{t\(`overview\.cards\.last\.\$\{range\}`\)\}/,
  )
  assert.match(source, /const activityId = useId\(\)/)
  assert.match(source, /<dl\s+aria-describedby=\{activityId\}\s/)
  assert.match(source, /title=\{t\("overview\.cards\.blocklists"\)\}\s*panel=/)
})

// Side by side, the cards share the rows of the title, the labels, the
// figures, the notes and the link, so the figures of all three share a line.
test("the three cards share the five rows of the grid", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  assert.match(source, /xl:grid-rows-\[auto_auto_auto_1fr_auto\]/)
  assert.match(source, /xl:row-span-5 xl:grid xl:grid-rows-subgrid/)
  assert.equal(source.match(/<Card\n/g)?.length, 3)
})

// The note of an hour that is behind shows only where the card says so, in the notes under the
// figures, with the other notes (decision 212 of the maintainer).
test("the response time card shows the note of an hour that is behind with its other notes", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  assert.match(source, /\{card\.note \|\| card\.behind \? \(\s*<div className="flex flex-col gap-1">/)
  assert.match(
    source,
    /return <p className="text-muted-foreground text-sm">\{t\("overview\.cards\.latencyBehind"\)\}<\/p>/,
  )
  // The empty card and the card with no times show the note under their line (Athena BH-A-001).
  assert.match(
    source,
    /\{t\(card\.kind === "empty" \? "overview\.noQueries" : "overview\.cards\.latencyNone"\)\}\s*<\/p>\s*\{card\.behind \? <BehindNote \/> : null\}/,
  )
  // The figures show it after the note of `since` or of `some`.
  const some = source.indexOf('t("overview.cards.latencySome")')
  const after = source.indexOf("{card.behind ? <BehindNote /> : null}", some)
  assert.ok(some > 0 && after > some, "the note does not follow the other notes")
})
