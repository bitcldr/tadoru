// Holds the words of the overview to OVERVIEW_WORDS, its table of words. The
// parts of the page that are built have their keys in common.json, with the
// text of the table.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import i18next from "i18next"

import type { Health } from "../../../lib/api/health.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import type { Info } from "../../../lib/api/info.ts"
import { healthProblems, lineProblems, problemHelp } from "../../../features/overview/health.ts"
import { SERIES } from "../../../features/overview/series.ts"
import { OVERVIEW_WORDS } from "../../fixtures/words/overview.ts"
import { english, laterWord } from "../../helpers.ts"

type CertificateState = NonNullable<Health["certificates"]>[number]["state"]
type BlockingState = NonNullable<Health["blocking_disabled"]>["state"]
type SecretReason = NonNullable<Health["secrets"]>[number]["reason"]
type ExposureSetting = NonNullable<Health["exposure"]>[number]["setting"]
type IdentityState = NonNullable<Health["transfer_identity"]>["state"]

// The 16 reasons of an unreadable secret.
const SECRET_REASONS: SecretReason[] = [
  "link",
  "hard_link",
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

// A reason of each step for a name that gives no answer.
const WITHHELD_REASONS = ["signed_before", "signing_owed", "signing_lost", "signing_files"] as const
const zoneOf = (enabled: boolean, kind: ZoneRow["kind"] = "primary") =>
  ({ id: "ex", name: "signed_before.example.", kind, enabled }) as ZoneRow

// Each reason, and one of a newer server, of a secret of the node and of a
// shared one: the two kinds have their own texts for a bad value.
const SECRETS_OF_BOTH_KINDS = (["tls_pkcs12_password", "oidc_client_secret"] as const).flatMap((name) =>
  [...SECRET_REASONS, laterWord<SecretReason>("expired")].map((reason) => ({ name, reason })),
)

// The setting enabled of blocking.toml: on, and off, which gives the problem
// of the setting.
const SETTINGS = [true, false]

// The parts of the page that are built: the range control, the status icon,
// the cards, the chart, the top lists, the donuts and the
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
  "overview.upstreams.",
  "overview.sample.",
  "overview.donut.",
  "overview.typeParts.",
  "overview.codeParts.",
  "overview.transportParts.",
  "overview.parts.",
  "overview.devices",
  "overview.qtypes",
  "overview.rcodes",
  "overview.transports",
  "overview.noQueries",
]

test("each key of the built parts has the text of the table", () => {
  const rows = OVERVIEW_WORDS.filter(([key]) => BUILT.some((prefix) => key.startsWith(prefix)))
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
    local_root: { zone: "root", not_in_use: { reason: "withdrawn", since: 0, words: "a set failed" } },
    secrets: SECRETS_OF_BOTH_KINDS,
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
  const table = new Set(OVERVIEW_WORDS.map(([key]) => key))
  const secrets = keys.filter((key) => key.startsWith("overview.health.secret."))
  // One text for each reason, one for a later reason, and one more for a
  // character that only a shared secret refuses.
  assert.equal(new Set(secrets).size, SECRET_REASONS.length + 2)
  for (const key of secrets) assert.ok(table.has(key), `the words table has no ${key}`)
})

// Each problem of the status icon has a second line that says what it means and what to
// do, so each key that the helpers give has its line of help, also the restart.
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
      // The certificate that the server makes itself.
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
    withheld_names: WITHHELD_REASONS.map((reason) => ({ name: `${reason}.example.`, reason })),
    signing_clock: { state: "no-time-witness", way_out: "run a command" },
    exposure: (["allow_recursion", "rate_bypass", laterWord<ExposureSetting>("allow_everything")] as const).map(
      (setting) => ({
        setting,
        range: "0.0.0.0/0",
        reason: "every_public_address" as const,
      }),
    ),
    zones: [
      ...(
        [
          "off",
          "stopped",
          "at_files",
          "unsettled",
          "frozen",
          "zone_signatures_ended",
          "signatures_from_the_future",
          "renewal_failing",
          "not_renewed",
          "expire_too_long",
          "no_room_for_rollover",
          "rollover_waits",
          "key_change_waits",
          laterWord("paused"),
        ] as const
      ).map((state) => ({
        zone: "example.com.",
        state,
        reason: "no key",
      })),
      ...(["failing", "goal", "parent_edit", "zone_server", "parent_server", "waits"] as const).map((key_change) => ({
        zone: "example.com.",
        state: "key_change_waits",
        reason: "no key",
        key_change,
      })),
      ...(["bound", "fenced", "history_lost", "waits", "freeze_uncertain", "behind"] as const).map((witness_stop) => ({
        zone: "example.com.",
        state: "stopped",
        reason: "no key",
        witness_stop,
      })),
    ] as Health["zones"],
    local_root: { zone: "root", not_in_use: { reason: "withdrawn", since: 0, words: "a set failed" } },
    secrets: SECRETS_OF_BOTH_KINDS,
  }
  const info = { waits_for_restart: ["listen"] } as unknown as Info
  const problems = [
    ...lineProblems({ health: sick, readAt: 0, info }, 0, null),
    ...[[], [zoneOf(false)], [zoneOf(true)], [zoneOf(true, "stub")], [zoneOf(true, "local_root")]].flatMap((zones) =>
      lineProblems({ health: sick, readAt: 0, zones }, 0, null),
    ),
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
      {
        ...sick,
        certificates: [{ file: "certs/dot.pem", ok: false, state: laterWord("revoked") }],
        signing_clock: { state: laterWord("no-hour"), way_out: "run a command" },
      },
      0,
      null,
    ),
  ]
  const helps = new Set(
    problems.flatMap((problem) => [problemHelp(problem, null).key, ...(problem.steps ?? []).map((step) => step.key)]),
  )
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
    "zoneOther",
    "zoneSigning.zone_signatures_ended",
    "zoneSigning.signatures_from_the_future",
    "zoneSigning.renewal_failing",
    "zoneSigning.not_renewed",
    "zoneSigning.expire_too_long",
    "zoneSigning.no_room_for_rollover",
    "zoneSigning.rollover_waits",
    ...["failing", "goal", "parent_edit", "zone_server", "parent_server", "waits", "other"].map(
      (why) => `keyChange.${why}`,
    ),
    ...["off", "on", "stub", "localRoot", "decide", "retries", "log", "unread"].map((step) => `held.${step}`),
    "signingClock.no-time-witness",
    "signingClock.other",
    "witness.bound",
    "witness.fenced",
    "witness.history_lost",
    "witness.waits",
    "witness.freeze_uncertain",
    "witness.behind",
    "exposure.allow_recursion",
    "exposure.rate_bypass",
    "exposure.other",
    "secret.mode",
    "secret.owner",
    "secret.kind",
    "secret.directory_kind",
    "secret.value",
    "secret.value_shared",
    "secret.unread",
    "secret.unsettled",
    "secret.other",
  ]) {
    assert.ok(helps.has(`overview.health.help.${name}`), name)
  }
  for (const key of helps) assert.equal(typeof english(key), "string", key)
  const table = new Set(OVERVIEW_WORDS.map(([key]) => key))
  for (const { key } of problems) {
    if (key.startsWith("overview.health.exposure.")) assert.ok(table.has(key), `the words table has no ${key}`)
  }
  for (const key of helps) assert.ok(table.has(key), `the words table has no ${key}`)
})

// The help of a certificate that the server makes names the causes of that source, not ACME, and
// sends the user to the entry of the troubleshooting page of the server. The clock that the
// server does not trust yet is the cause of each state, and a busy store, such as a backup, is a
// cause of a failed renewal, which the server tries again every minute.
test("the help of a self-signed certificate names its own causes and the troubleshooting entry", () => {
  const help = (state: string) => String(english(`overview.health.help.certificate.selfSigned.${state}`))
  const clock = `"${english("settingsFields.node.clock_grace_minutes.label")}"`
  for (const state of ["expired", "expires_soon", "renewal_failing"]) {
    assert.ok(help(state).includes('"A self-signed certificate that does not serve"'), state)
    assert.ok(!help(state).includes("ACME"), state)
  }
  // The server reports a renewal that the clock blocks as renewal_failing, then expired.
  // So expires_soon means that no renewal ran, and its help points to the store, the log and a
  // restart, and names the line of a failed renewal for the clock.
  for (const state of ["expired", "renewal_failing"]) {
    assert.ok(help(state).includes("does not trust the clock"), state)
    assert.ok(help(state).includes(clock), state)
    // An untrusted clock stops only a certificate that ends later.
    assert.ok(help(state).includes("cannot make a certificate that ends later"), state)
  }
  assert.ok(help("expires_soon").includes("no renewal ran"))
  assert.ok(help("expires_soon").includes("pki/self-signed/"))
  assert.ok(help("expires_soon").includes("tadoru health"))
  assert.ok(help("expires_soon").includes("restart"))
  const failed = String(english("overview.health.certificate.renewal_failing")).split("}} ")[1]
  assert.ok(help("expires_soon").includes(`"${failed}"`))
  assert.ok(!help("expires_soon").includes(clock))
  // A certificate that waits is tried every minute, and the rest at the hourly check.
  assert.ok(help("renewal_failing").includes("backup"))
  assert.ok(help("renewal_failing").includes("every minute"))
  assert.ok(help("renewal_failing").includes("every hour"))
  assert.ok(help("expired").includes("tadoru health"))
})

// A refused read of the files is reload_failed both where an older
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
  const key = problemHelp(serving, null).key
  assert.equal(problemHelp(none, null).key, key)
  const help = english(key)
  assert.equal(typeof help, "string")
  assert.match(help as string, /Where a certificate served before, it still serves\./)
  assert.match(help as string, /Where none served yet, devices cannot use encrypted DNS .* until a read works\./)
  assert.doesNotMatch(english("overview.health.certificate.reload_failed") as string, /again/)
  const waiting = english("overview.health.help.certificate.waiting_for_files")
  assert.match(waiting as string, /no certificate serves/)
})

// A certificate serves, and the password of its PKCS #12 file changes
// while a revision lands. The server sends reload_failed with expires_at
// and the problem PASSWORD_MOVED of crates/front/src/listeners.rs.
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
  const help = english(problemHelp(problem, null).key)
  assert.equal(typeof help, "string")
  assert.match(help as string, /a change of the password of a PKCS #12 file waits for the next read\./)
  assert.match(help as string, /If they name a refusal, fix what they name/)
})

// The query log and the listeners with a device: each state that the helpers give has its line,
// its line of help, and both rows in the words table, also for a word of a newer server.
type Telemetry = NonNullable<Health["telemetry"]>
type Device = NonNullable<Health["listener_devices"]>[number]

const OFF_REASONS: NonNullable<Telemetry["off"]>["reason"][] = [
  "not_linux",
  "no_store_id",
  "place_unread",
  "place_unwritten",
  "place_unrecorded",
  "unfit",
  "unreachable",
  "not_memory",
  "ramfs",
  "unbounded",
  "one_directory",
  "open_path",
  "directory",
  "store_file",
  "no_room",
  "moved",
  "unopenable",
  "unmeasured",
  "no_thread",
  "panicked",
  "below_least",
  "busy",
]

const LISTEN_SETTINGS: Device["setting"][] = [
  "listen",
  "tls_listen",
  "https_listen",
  "http_listen",
  "quic_listen",
  "http3_listen",
]

function partsOf(telemetry: Partial<Telemetry>, devices: Device[] = []): Health {
  return {
    live: true,
    revision: 1,
    listen: [],
    upstreams: 1,
    query_log: "off",
    telemetry: { requested: { storage: "memory", memory_mib: 64 }, ...telemetry },
    listener_devices: devices,
  }
}

function deviceOf(state: string, extra: Partial<Device> = {}): Device {
  return {
    listener: "192.0.2.1:53@wg0",
    setting: "listen",
    sockets: { udp: 4, tcp: 1 },
    states: [
      {
        state: laterWord<Device["states"][number]["state"]>(state),
        index: 7,
        name: "wg9",
        sockets: { udp: 4, tcp: 1 },
      },
    ],
    ...extra,
  }
}

test("each state of the query log and of a listener device has its words and its line of help", () => {
  const memory = { storage: "memory" as const, memory_mib: 32, directory: "/run/tadoru/telemetry-1" }
  const healths: Health[] = [
    ...[...OFF_REASONS, laterWord<NonNullable<Telemetry["off"]>["reason"]>("no_power")].map((reason) =>
      partsOf({ off: { reason, problem: "p" } }),
    ),
    partsOf({
      off: { reason: "unfit", problem: "p", unfit: { days: 1826, days_that_fit: 204, room_needed_mib: 571 } },
    }),
    ...["allowance", "mount", "sqlite", "checkpoint", "log_room", "spill"].map((reason) =>
      partsOf({ full: { reason: laterWord(reason), problem: "p" } }),
    ),
    partsOf({ unmeasured: { call: "statvfs", problem: "p" } }),
    partsOf({
      writes_stopped: { problem: "p" },
      damaged: [{ kind: "frame", path: "log/1.seg" }],
      rollups_waits: { problem: "p" },
      rollups_stopped: { problem: "p" },
      rollups_from: "2026-09",
      redaction_waits: { problem: "p" },
      redaction_stopped: { problem: "p" },
      redaction_restarts: 4,
    }),
    partsOf({ damaged: [{ kind: "frame", path: "log/1.seg" }], damaged_more: { count: 1, may_repeat: false } }),
    ...["room", "marker_unread", "wiped"].map((reason) =>
      partsOf({ emptied: { reason: laterWord(reason), problem: "p" } }),
    ),
    ...["unknown", "left", "unread", "moving"].map((state) =>
      partsOf({ effective: memory, old_copy: { state: laterWord(state) } }),
    ),
    partsOf({ effective: { storage: "disk", directory: "/var/lib/tadoru" } }),
    partsOf({ effective: memory, requested: { storage: "disk", memory_mib: 64 } }),
    partsOf({ effective: memory, requested: { storage: laterWord("nvram"), memory_mib: 64 } }),
    partsOf({ effective: memory }),
    partsOf({ effective: memory }, [
      ...["gone", "made_again", "renamed", "moved"].map((state) => deviceOf(state)),
      deviceOf("gone", { restart: "192.0.2.1:53@eth1" }),
    ]),
  ]
  const problems = healths.flatMap((health) => healthProblems(health, 0, null))
  const keys = new Set(problems.map((problem) => problem.key))
  const helps = new Set(problems.map((problem) => problemHelp(problem, null).key))
  // 23 lines of off, 6 of full, 1 of unmeasured, 8 of the flow, 3 of emptied, 4 of an old copy, 4 of a restart,
  // 4 of a device.
  assert.equal(keys.size, 53)
  // 9 helps of off, 6 of full, 1 of unmeasured, 9 of the flow, 3 of emptied, 4 of an old copy, 1 of a restart,
  // 5 of a device.
  assert.equal(helps.size, 38)
  const table = new Set(OVERVIEW_WORDS.map(([key]) => key))
  for (const key of [...keys, ...helps]) {
    assert.equal(typeof english(key), "string", key)
    assert.ok(table.has(key), `the words table has no ${key}`)
  }
})

// The line of a listener names its list by the label of the setting on This node, and a list of
// a newer server by its word.
test("the line of a listener names its list by the label of its setting", async () => {
  const t = await realEnglish()
  for (const setting of LISTEN_SETTINGS) {
    const [problem] = healthProblems(partsOf({}, [deviceOf("gone", { setting })]), 0, null)
    assert.ok(problem)
    const label = String(english(`settingsFields.node.${setting}.label`))
    assert.equal(
      t(problem.key, problem.values),
      `The device of the listener 192.0.2.1:53@wg0 in "${label}" is gone. Sockets that take no query: 5 of 5`,
    )
  }
  const [later] = healthProblems(partsOf({}, [deviceOf("renamed", { setting: laterWord("h4_listen") })]), 0, null)
  assert.ok(later)
  assert.equal(
    t(later.key, later.values),
    'The device of the listener 192.0.2.1:53@wg0 in "h4_listen" is named wg9 now. Sockets on it: 5 of 5',
  )
})

// The help names the setting of the query log by its label, so the user finds it on This node.
test("the help of the query log names its settings by their labels", () => {
  const where = `"${String(english("settingsFields.node.telemetry_storage.label"))}"`
  const memory = `"${String(english("settingsFields.node.telemetry_memory_mib.label"))}"`
  const counts = `"${String(english("settingsFields.server.stats_retention_days.label"))}"`
  const room = `"${String(english("settingsFields.server.retention_mib.label"))}"`
  const help = (key: string) => String(english(`overview.health.help.telemetry.${key}`))
  for (const key of ["off.linux", "off.memory", "off.roots", "oldCopy.left", "restart"]) {
    assert.ok(help(key).includes(where), key)
  }
  for (const key of ["off.memory", "off.unfit", "off.unfitDays", "full.allowance", "emptied.room", "restart"]) {
    assert.ok(help(key).includes(memory), key)
  }
  assert.ok(help("off.unfit").includes(counts))
  assert.ok(help("off.unfitDays").includes(counts))
  for (const key of ["full.allowance", "full.mount", "full.sqlite", "emptied.room"]) {
    assert.ok(help(key).includes(room), key)
  }
  for (const key of ["off.place", "oldCopy.left", "oldCopy.unknown", "oldCopy.unread"]) {
    assert.ok(help(key).includes('"The place file of the query log"'), key)
  }
})

// The text of i18next itself, with the settings of i18n/index.ts, so the nested label of a list
// comes through the real interpolation.
async function realEnglish(): Promise<typeof i18next.t> {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  const instance = i18next.createInstance()
  await instance.init({
    lng: "en",
    resources: { en: { common: messages as Record<string, string> } },
    defaultNS: "common",
    interpolation: { escapeValue: false },
  })
  return instance.t
}

// An old copy that cannot be known comes from a telemetry.place that is damaged or does not read,
// and also from a state root whose device and inode do not read. The file is not damaged then, so
// the help asks for its deletion only in the first case, and says to keep it in the second.
test("the help of an old copy that cannot be known follows the gray words of both causes", () => {
  const help = String(english("overview.health.help.telemetry.oldCopy.unknown"))
  assert.match(
    help,
    /Where they say that telemetry\.place is damaged or does not read, stop the server, delete telemetry\.place/,
  )
  assert.match(
    help,
    /Where they name the device and the inode of the state root, the file is not damaged, so do not delete it\./,
  )
  assert.match(help, /Fix what they name/)
})

// The data of a store in memory takes three quarters of its room, and the counts a quarter of
// that, as the server measures them.
test("the help of counts that do not fit names the share of the data and the share of the counts", () => {
  const help = String(english("overview.health.help.telemetry.off.unfit"))
  assert.match(help, /takes three quarters of its room/)
  assert.match(help, /must fit a quarter of that/)
})

// The client identity of zone transfers: each state, and a state of a newer server, gives a key
// with its text and its help, and the table holds them.
test("each state of the transfer identity has the words of the table and a help", () => {
  const table = new Set(OVERVIEW_WORDS.map(([key]) => key))
  for (const state of ["unreadable", "unopened", laterWord<IdentityState>("expired")] as const) {
    const problems = healthProblems(
      { live: true, revision: 1, listen: [], upstreams: 1, query_log: "ready", transfer_identity: { state } },
      0,
      null,
    )
    assert.equal(problems.length, 1, state)
    for (const problem of problems) {
      const help = problemHelp(problem, null)
      for (const key of [problem.key, help.key]) {
        assert.ok(table.has(key), `the words table has no ${key}`)
        assert.equal(typeof english(key), "string", key)
      }
    }
  }
})
