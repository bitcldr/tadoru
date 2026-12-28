// Holds the words of the settings forms to their tables of words in tests/fixtures/words/:
// FORMS_WORDS (the frame of the form), DNS_PAGE_WORDS, THIS_NODE_WORDS and BLOCKING_SETTINGS_WORDS,
// and to the keys of the settings in ZONE_TRANSFERS_WORDS (the transfers of the DNS page). Each
// field of server.toml and node.toml in lib/drafts/fields.ts has a label, a short text and a help
// in common.json. The tables do not hold them, so the test checks them by key.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { families, keys } from "../../../lib/api/keys.ts"
import { FIELDS, fieldsOf, SECRETS, SECTIONS, type SettingsFile } from "../../../lib/drafts/fields.ts"
import { rulesOf } from "../../../lib/drafts/rules.ts"
import { TABLE_MEMBERS } from "../../../lib/drafts/tables.ts"
import { BLOCKING_SETTINGS_WORDS } from "../../fixtures/words/blocking-settings.ts"
import { DNS_PAGE_WORDS } from "../../fixtures/words/dns-page.ts"
import { FORMS_WORDS } from "../../fixtures/words/forms.ts"
import { FORWARDERS_WORDS } from "../../fixtures/words/forwarders.ts"
import { NEW_SETTINGS_WORDS } from "../../fixtures/words/new-settings.ts"
import { THIS_NODE_WORDS } from "../../fixtures/words/this-node.ts"
import { TRANSFER_IDENTITY_WORDS } from "../../fixtures/words/transfer-identity.ts"
import { ZONE_TRANSFERS_WORDS } from "../../fixtures/words/zone-transfers.ts"
import { english, readFixture } from "../../helpers.ts"

// The rows of a copy, as pairs of a key and its English text.
const rowsOf = (copy: readonly (readonly [string, string])[]): [string, string][] =>
  copy.map(([key, text]) => [key, text])
const FORMS = rowsOf(FORMS_WORDS)
const DNS = rowsOf(DNS_PAGE_WORDS)
const NODE = rowsOf(THIS_NODE_WORDS)
const BLOCKING = rowsOf(BLOCKING_SETTINGS_WORDS)
const TRANSFERS = rowsOf(ZONE_TRANSFERS_WORDS)

// The rows of the table of zone replication that the settings forms use: the
// transfers of the DNS page. The other rows are the words of the page of a
// zone and of the revisions.
function transferRows(): [string, string][] {
  return TRANSFERS.filter(([key]) => /^settings(Sections|Fields|TableMembers)?\./.test(key))
}

test("each key of the frame has the text of the table", () => {
  const rows = FORMS
  assert.ok(rows.length >= 60, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the DNS page has the text of the table", () => {
  const rows = DNS
  assert.ok(rows.length >= 12, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the This node page has the text of the table", () => {
  const rows = NODE
  assert.ok(rows.length >= 14, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the Blocking page has the text of the table", () => {
  const rows = BLOCKING
  assert.ok(rows.length >= 14, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the transfers of the DNS page has the text of the table of zone replication", () => {
  const rows = transferRows()
  assert.ok(rows.length >= 12, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each list of tables has the words of its add button, its dialog title and its about line", () => {
  for (const table of Object.keys(TABLE_MEMBERS)) {
    for (const part of ["add", "editTitle", "about"]) {
      const text = english(`settings.table.${part}.${table}`)
      assert.equal(typeof text, "string", `${part}.${table}`)
      assert.notEqual((text as string).trim(), "", `${part}.${table}`)
    }
  }
})

test("the rules of who can transfer a zone say what no rule means, and the other tables say No entries", () => {
  assert.equal(english("settings.table.emptyOf.zones.transfer.allow"), "Nobody can transfer a zone.")
  assert.equal(english("settings.table.emptyOf.forward"), undefined)
  assert.equal(english("settings.table.emptyOf.negative_trust_anchor"), undefined)
  assert.equal(english("settings.table.empty"), "No entries.")
})

test("no key of the tables is both a text and the parent of other keys", () => {
  const keys = [...FORMS, ...DNS, ...NODE, ...BLOCKING, ...transferRows()].map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

const COUNTS: Record<SettingsFile, number> = { server: 81, node: 68, blocking: 18, signIn: 10 }

for (const file of ["server", "node", "blocking", "signIn"] as const) {
  test(`each section of ${file}.toml has a name`, () => {
    for (const section of SECTIONS[file]) {
      const name = english(`settingsSections.${file}.${section}`)
      assert.equal(typeof name, "string", section)
      assert.notEqual(name, "", section)
    }
  })

  test(`each field of ${file}.toml has a label, a short text and a help that are not empty`, () => {
    const fields = fieldsOf(file)
    assert.equal(fields.length, COUNTS[file])
    for (const field of fields) {
      for (const part of ["label", "short", "help"]) {
        const text = english(`settingsFields.${file}.${field.key}.${part}`)
        assert.equal(typeof text, "string", `${field.key}.${part}`)
        assert.notEqual((text as string).trim(), "", `${field.key}.${part}`)
      }
    }
  })
}

// The short text under the label of a setting is one sentence of at most 16
// words, and the whole help opens from the button beside the label. The
// short text says no more than the help, so it is never longer.
// Where the help is that one sentence, the two are the same, and the row has
// no button (features/settings/field.tsx).
const SHORT_WORDS = 16

test("the short text of each field is one sentence of at most 16 words, no longer than its help", () => {
  for (const field of FIELDS) {
    const names = `settingsFields.${field.file}.${field.key}`
    const short = english(`${names}.short`)
    const help = english(`${names}.help`)
    assert.equal(typeof short, "string", names)
    assert.equal(typeof help, "string", names)
    const text = short as string
    assert.ok(text.split(/\s+/).length <= SHORT_WORDS, `${names}.short has more than ${SHORT_WORDS} words`)
    assert.match(text, /^[^.!?]*(\.[^\s.!?][^.!?]*)*\.$/, `${names}.short is not one sentence`)
    assert.ok(text.length <= (help as string).length, `${names}.short is longer than its help`)
  }
})

test("the empty pages of the DNS and This node settings are gone", () => {
  assert.equal(english("emptyPage.dns"), undefined)
  assert.equal(english("emptyPage.node"), undefined)
})

test("each member of an entry of a list of tables has a label and a help that are not empty", () => {
  for (const [table, members] of Object.entries(TABLE_MEMBERS)) {
    for (const member of members) {
      for (const part of ["label", "help"]) {
        const text = english(`settingsTableMembers.${table}.${member.key}.${part}`)
        assert.equal(typeof text, "string", `${table}.${member.key}.${part}`)
        assert.notEqual((text as string).trim(), "", `${table}.${member.key}.${part}`)
      }
    }
  }
})

// The header names the page and its file, with "Read again", and no line of the running revision.
// The maintainer asked for that line to go on 2026-11-06. The Audit page shows each
// revision, so no query reads the newest revisions for a form.
test("the header of a form shows no line of the running revision", () => {
  assert.equal(english("settings.header"), undefined)
  const newest = JSON.stringify(["revisions", "newest"])
  for (const family of families) assert.notEqual(JSON.stringify(family.key), newest)
  for (const [name, key] of Object.entries(keys)) {
    if (Array.isArray(key)) assert.notEqual(JSON.stringify(key), newest, name)
  }
})

// The words of the settings of NEW_SETTINGS_WORDS. LANDED_FRAME and LANDED_FIELDS list the keys of
// the table that the forms show, and common.json holds the words of the table for each of them. The
// frame gives a key and its text. A field gives its key under settingsFields, its label and its
// short text. A change that adds words to a form adds its keys here.
const NEW_SETTINGS = NEW_SETTINGS_WORDS
const LANDED_FRAME = [
  "settings.inherits",
  "settings.inheritsBare",
  "settings.access.allow",
  "settings.access.deny",
  "settings.access.action",
  "settings.access.entry",
  "settings.access.placeholder",
  "settings.access.add",
  "settings.access.remove",
  "settings.access.removeEntry",
  "settings.access.empty",
  "settings.access.nobody.allow_recursion",
  "settings.access.nobody.encrypted_allow_recursion",
  "settings.access.nobody.api_trust",
  "settings.access.nobody.http_trust",
  "settings.access.bang",
  "settings.access.line.allow",
  "settings.access.line.deny",
  "settings.set.none",
  "settings.limits.bytes.range",
  "settings.limits.bytes.least_one",
  "settings.limits.bytes.least",
  "settings.limits.bytes.most_one",
  "settings.limits.bytes.most",
  "settingsSections.server.payload",
  "settingsSections.node.sockets",
  "settingsSections.node.outboundProxy",
  "settingsSections.node.logFile",
  "settingsSections.node.store",
  "settingsSections.node.updates",
  "settings.unit.KiB",
  "settings.secret.set",
  "settings.secret.notSet",
  "settings.secret.changedAt",
  "settings.secret.unreadable",
  "settings.secret.unreadableDirectory",
  "settings.secret.unreadableUnsettled",
  "settings.secret.stateNow",
  "settings.secret.adminOnly",
  "settings.secret.viewer",
  "settings.secret.unread",
  "settings.secret.setButton",
  "settings.secret.change",
  "settings.secret.clear",
  "settings.secret.formTitle",
  "settings.secret.formTitleNew",
  "settings.secret.newPassword",
  "settings.secret.missing",
  "settings.secret.save",
  "settings.secret.formHelp.tls_pkcs12_password",
  "settings.secret.clearAsk.tls_pkcs12_password",
  "settings.secret.clearDescription.tls_pkcs12_password",
  "settings.secret.formHelp.outbound_proxy_password",
  "settings.secret.clearAsk.outbound_proxy_password",
  "settings.secret.clearDescription.outbound_proxy_password",
  "settings.secret.saved.served",
  "settings.secret.saved.failed",
  "settings.secret.saved.nextRequest",
  "settings.secret.saved.none",
  "settings.secret.saved.other",
  "settings.secret.cleared.served",
  "settings.secret.cleared.failed",
  "settings.secret.cleared.nextRequest",
  "settings.secret.cleared.none",
  "settings.secret.cleared.other",
  "settings.secret.unwritten",
  "settings.secret.uncertain",
  "settings.secret.unknown",
  "settings.secret.unwrittenClear",
  "settings.secret.uncertainClear",
  "settings.secret.unknownClear",
  "settings.secret.reason.does_not_open",
  "settings.secret.reason.refused",
  "settings.secret.reason.moved",
  "settings.secret.reason.other",
  "settings.pkcs12.button",
  "settings.pkcs12.title",
  "settings.pkcs12.description",
  "settings.pkcs12.file",
  "settings.pkcs12.fileHelp",
  "settings.pkcs12.password",
  "settings.pkcs12.passwordHelp",
  "settings.pkcs12.missingFile",
  "settings.pkcs12.fileRefused",
  "settings.pkcs12.save",
  "settings.pkcs12.saved.served",
  "settings.pkcs12.saved.failed",
  "settings.pkcs12.saved.other",
  "settings.pkcs12.inForce",
  "settings.pkcs12.sameFile",
  "settings.pkcs12.stale",
  "settings.pkcs12.unwritten",
  "settings.pkcs12.pending",
  "settings.pkcs12.superseded",
  "settings.pkcs12.unknown",
  "settings.sharedKey.none",
  "settings.sharedKey.reading",
  "settings.sharedKey.unread",
  "settings.sharedKey.fault",
  "settings.sharedKey.empty",
  "settings.sharedKey.notHeld",
  "settings.sharedKey.open",
]
const LANDED_FIELDS = [
  "server.forwarder_timeout_ms",
  "server.forwarder_retries",
  "server.forwarder_concurrency",
  "server.recursion_parallel",
  "server.edns_answer_payload",
  "server.edns_upstream_payload",
  "server.denial_without_soa_ttl",
  "server.ecs_network",
  "server.rate_udp_queries_per_minute",
  "server.rate_window_minutes",
  "server.rate_prefix",
  "node.tcp_idle_timeout_seconds",
  "node.tcp_read_timeout_seconds",
  "node.tcp_write_timeout_seconds",
  "node.tcp_backlog",
  "node.udp_receive_buffer_kib",
  "node.udp_send_buffer_kib",
  "node.outbound_proxy",
  "node.outbound_proxy_for",
  "node.outbound_proxy_bypass",
  "node.outbound_proxy_user",
  "node.outbound_proxy_password",
  "node.http_help_page",
  "node.tls_pkcs12_file",
  "node.tls_pkcs12_password",
  "node.tls_self_signed",
  "node.log_resolution_errors",
  "node.log_local_time",
  "node.log_file_days",
  "node.log_file_mib",
  "node.telemetry_storage",
  "node.telemetry_memory_mib",
  "node.console_http3",
  "node.update_check",
  "node.update_prereleases",
  "server.keep_one_row_in",
  "server.audit.keep_days",
  "node.console_url",
  "server.zones.min_refresh",
  "server.zones.max_refresh",
  "server.zones.min_retry",
  "server.zones.max_retry",
  "server.zones.zonemd",
  "server.rate_stranger_answers_per_minute",
  "server.rate_stranger_answers_per_second",
  "server.zones.notify_key",
  "server.zones.notify_from",
  "node.recursion_private_on_global",
]

// The limits and the input of a field with a unit put the words of
// settings.unit.<unit> after the number (features/settings/field.tsx and
// value.tsx). Each unit of the table of fields has its words in the
// table of the frame, or in the table of the frame of the new settings
// for a unit that landed, such as KiB. The two EDNS sizes say "bytes",
// and the three TCP waits say "seconds".
test("each unit of a field has the words of the table of the frame, and the EDNS sizes say bytes", () => {
  const landed = NEW_SETTINGS.filter(([key]) => LANDED_FRAME.includes(key))
  const rows = new Map([...FORMS, ...landed.map(([key, text]): [string, string] => [key, text])])
  for (const unit of new Set(FIELDS.map((field) => field.unit))) {
    if (unit === undefined) continue
    const key = `settings.unit.${unit}`
    assert.ok(rows.has(key), `the table of the frame has no ${key}`)
    assert.equal(english(key), rows.get(key), key)
  }
  for (const key of ["edns_answer_payload", "edns_upstream_payload"]) {
    const field = FIELDS.find((entry) => entry.file === "server" && entry.key === key)
    assert.equal(field?.unit, "bytes", key)
    assert.equal(english(`settings.unit.${field.unit}`), "bytes", key)
  }
})

test("the three TCP waits of This node say seconds", () => {
  for (const key of ["tcp_idle_timeout_seconds", "tcp_read_timeout_seconds", "tcp_write_timeout_seconds"]) {
    const field = FIELDS.find((entry) => entry.file === "node" && entry.key === key)
    assert.equal(field?.unit, "seconds", key)
    assert.equal(english(`settings.unit.${field.unit}`), "seconds", key)
  }
})

test("the two UDP buffers of This node say KiB, and the TCP backlog has no unit", () => {
  for (const key of ["udp_receive_buffer_kib", "udp_send_buffer_kib"]) {
    const field = FIELDS.find((entry) => entry.file === "node" && entry.key === key)
    assert.equal(field?.unit, "KiB", key)
    assert.equal(english(`settings.unit.${field.unit}`), "KiB", key)
  }
  assert.equal(FIELDS.find((entry) => entry.file === "node" && entry.key === "tcp_backlog")?.unit, undefined)
})

// A viewer, the review list and a field in conflict show an empty access list
// as the words of its key, such as "Nobody can use the resolver.", in place of
// "Not set" (lib/drafts/values.ts, valueShape).
test("each access field has the words of an empty list", () => {
  const access = FIELDS.filter((field) => field.kind === "access")
  assert.ok(access.length > 0)
  for (const field of access) {
    const key = `settings.access.nobody.${field.key}`
    assert.ok(LANDED_FRAME.includes(key), key)
    assert.equal(typeof english(key), "string", key)
  }
})

test("each landed key of the new settings has the text of the table", () => {
  const rows = new Map(NEW_SETTINGS.map(([key, text, last]) => [key, [text, last]]))
  for (const key of LANDED_FRAME) {
    const row = rows.get(key)
    assert.ok(row, `the table has no ${key}`)
    assert.equal(english(key), row[0], key)
  }
  for (const key of LANDED_FIELDS) {
    const row = rows.get(key)
    assert.ok(row, `the table has no ${key}`)
    assert.equal(english(`settingsFields.${key}.label`), row[0], `${key}.label`)
    assert.equal(english(`settingsFields.${key}.short`), row[1], `${key}.short`)
  }
})

// An entry of each of the six DNS listen lists can name a device after @, and
// the schema marks each list with x-restart. So each help gives the form of
// an entry with a device, with the usual port of its list (53 for listen,
// whose default is 5300), and says when it waits for a restart.
test("the help of each DNS listen list gives an entry with a device and its restart", () => {
  const ports = {
    listen: 53,
    tls_listen: 853,
    https_listen: 443,
    http_listen: 8053,
    quic_listen: 853,
    http3_listen: 443,
  }
  for (const [key, port] of Object.entries(ports)) {
    const help = String(english(`settingsFields.node.${key}.help`))
    assert.ok(help.includes(`192.168.1.2:${port}@eth0`), key)
    assert.ok(help.includes("Linux 5.7"), key)
    assert.ok(help.includes("applies after a restart"), key)
  }
  for (const key of ["acme_http_listen", "console_listen", "api_listen", "metrics_listen"]) {
    assert.ok(!String(english(`settingsFields.node.${key}.help`)).includes("@"), key)
  }
})

// The help page of DoH serves on the three HTTP listeners of DNS and on the
// Unix socket of http_socket, and its URL comes from the server name and the
// URL path, so its help names each of them by its label.
test("the help of http_help_page quotes the labels of the settings that it uses", () => {
  const help = String(english("settingsFields.node.http_help_page.help"))
  for (const key of ["https_listen", "http3_listen", "http_listen", "http_socket", "tls_server_name", "http_path"]) {
    assert.ok(help.includes(`"${english(`settingsFields.node.${key}.label`)}"`), key)
  }
})

// The doors of console_listen answer HTTP/3 on the same UDP port, and an answer over TCP names
// it in Alt-Svc for a day. No header goes to a proxy of api_trust, or where a DNS listener
// holds that UDP port, and no answer sends a clear.
test("the help of console_http3 names its doors, Alt-Svc and each case with no header", () => {
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  const help = String(english("settingsFields.node.console_http3.help"))
  for (const key of ["console_listen", "api_listen", "api_trust", "listen", "quic_listen", "http3_listen"]) {
    assert.ok(help.includes(label(key)), key)
  }
  assert.ok(help.includes("same address and port"))
  assert.ok(help.includes("Alt-Svc"))
  assert.ok(help.includes("for one day"))
  assert.ok(help.includes("no header that clears the old one"))
  assert.ok(help.includes("a browser can still try the UDP port first"))
  assert.ok(help.includes("no 0-RTT"))
})

// The update check never downloads or installs a release, goes through the outbound proxy where
// "updates" is picked, and goes direct for an entry of the bypass list that holds
// api.github.com. A pre-release counts on a node that runs one, whatever the switch says, and
// the switch does nothing while the check is off.
test("the help of the update check names the proxy settings and what the server never does", () => {
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  const check = String(english("settingsFields.node.update_check.help"))
  for (const key of ["outbound_proxy", "outbound_proxy_for", "outbound_proxy_bypass"]) {
    assert.ok(check.includes(label(key)), key)
  }
  assert.ok(check.includes(`"${english("settingsFields.node.outbound_proxy_for.choices.updates")}"`))
  assert.ok(check.includes("never downloads or installs"))
  assert.ok(check.includes("api.github.com"))
  // The releases are public, so the help promises no failure.
  assert.ok(!check.includes("unavailable"))
  // The popup of the status icon shows what the check finds, and the help names the warning of
  // the log too.
  assert.ok(check.includes("The popup of the status icon on the Overview shows what the check finds"))
  assert.ok(!check.includes("does not show what the check finds"))
  assert.ok(check.includes("After a login, a toast names a newer release once."))
  assert.ok(check.includes("a newer release shows beside the version in the sidebar"))
  assert.ok(check.includes('"the update check failed"'))
  // The set of the proxy names the update check.
  assert.ok(!String(english("settingsFields.node.outbound_proxy_for.help")).includes("later version"))
  const prereleases = String(english("settingsFields.node.update_prereleases.help"))
  assert.ok(prereleases.includes(label("update_check")))
  assert.ok(prereleases.includes("counts pre-releases anyway"))
})

// The server can make its own certificate, one source of the certificate at a time. The console
// never shows its fingerprints, so the help sends the user to tadoru health on the machine. The
// server name is also a name of that certificate, and an address of the console or the API counts
// for its check.
test("the help of tls_self_signed names the other sources and tadoru health", () => {
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  const help = String(english("settingsFields.node.tls_self_signed.help"))
  for (const key of [
    "tls_certificate_file",
    "tls_private_key_file",
    "tls_pkcs12_file",
    "acme_names",
    "tls_server_name",
  ]) {
    assert.ok(help.includes(label(key)), key)
  }
  assert.ok(help.includes("tadoru health"))
  assert.ok(help.includes("397 days"))
  // The compare comes before the warning is accepted, and a new
  // fingerprint with no cause that the server gives is the sign of an
  // attack.
  assert.ok(help.includes("Before you accept the warning"))
  assert.ok(help.includes("is the sign of an attack"))
  assert.ok(String(english("settingsFields.node.tls_pkcs12_file.help")).includes(label("tls_self_signed")))
})

// Each encrypted listener needs one of the sources of the certificate, and the ACME names
// cannot go with the others. So each help names every source that it needs or refuses.
test("the help of each encrypted listener and of acme_names names each other source of the certificate", () => {
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  const sources = ["tls_certificate_file", "tls_private_key_file", "tls_pkcs12_file", "acme_names", "tls_self_signed"]
  for (const key of ["tls_listen", "https_listen", "quic_listen", "http3_listen", "acme_names"]) {
    const help = String(english(`settingsFields.node.${key}.help`))
    for (const source of sources.filter((each) => each !== key)) {
      assert.ok(help.includes(label(source)), `${key} names ${source}`)
    }
  }
})

test("the help of tls_server_name names the certificate that the server makes and each list of its check", () => {
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  const help = String(english("settingsFields.node.tls_server_name.help"))
  for (const key of [
    "tls_self_signed",
    "http_help_page",
    "tls_listen",
    "https_listen",
    "quic_listen",
    "http3_listen",
    "console_listen",
    "api_listen",
  ]) {
    assert.ok(help.includes(label(key)), key)
  }
  assert.ok(help.includes("resolver.arpa"))
  assert.ok(help.includes("none at the end"))
})

// One address can be in http_listen and in acme_http_listen, and it then serves
// both. So the help of each list quotes the label of the other, and the help of
// the URL path names the path of the http-01 check, which the server refuses
// for it.
test("the help of http_listen and acme_http_listen each quote the label of the other", () => {
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  const help = (key: string) => String(english(`settingsFields.node.${key}.help`))
  assert.ok(help("http_listen").includes(label("acme_http_listen")))
  assert.ok(help("acme_http_listen").includes(label("http_listen")))
  assert.ok(help("acme_http_listen").includes(label("http_trust")))
  assert.ok(help("http_path").includes("/.well-known/acme-challenge/"))
})

// The help of each log setting holds these facts. TADORU_LOG wins over the lines of a failed
// answer. A machine with no time zone keeps UTC with a warning, and a new zone shows after a
// restart. The Server log page keeps the time zone of the browser, because it reads at_ms. A day
// count of 0 writes no file, and the day of a file follows "Local time in the log", so the help of
// the days quotes that label, and the help of the room quotes the label of the days.
test("the help of each log setting holds the facts of its row", () => {
  const help = (key: string) => String(english(`settingsFields.node.${key}.help`))
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  assert.ok(help("log_resolution_errors").includes("TADORU_LOG"))
  assert.ok(help("log_local_time").includes("no time zone keeps UTC"))
  assert.ok(help("log_local_time").includes("warning"))
  assert.ok(help("log_local_time").includes("after a restart"))
  assert.ok(help("log_local_time").includes("time zone of the browser"))
  assert.ok(help("log_file_days").includes("0 writes no file"))
  assert.ok(help("log_file_days").includes("logs"))
  assert.ok(help("log_file_days").includes(label("log_local_time")))
  assert.ok(help("log_file_mib").includes(label("log_file_days")))
})

// The help of the query log store holds these facts, as the section "The query
// log in memory" of docs/server/configuration.md does. Memory needs a tmpfs,
// a reboot empties it, DNS answers where it is missing, and a change of either
// setting waits for a restart. A room of 64 MiB holds 204 days of counts and
// the 1826 days by default need 571 MiB, so the help of the room and of "Keep
// the hourly counts for" each give both numbers and quote the label of the
// other. The DNS page refuses no change of the days for the memory of a node.
// A row in N keeps a sample of the log. The help says what N does, what stays
// exact, what comes from the kept rows, that updates and transfers are always
// kept, and that a change needs no restart.
test("the help of keep_one_row_in says what stays exact, what is a sample and what is always kept", () => {
  const help = String(english("settingsFields.server.keep_one_row_in.help"))
  for (const part of [
    "1, the default, keeps every query as a row",
    "The hourly counts stay exact for every query",
    "the busiest names, the busiest clients, the most blocked names, the count of devices, and the 50th, 95th and 99th percentiles, which stay inside the right band of time",
    "The query log keeps one query in this many as a row, and counts the others in the hourly counts only",
    "so the figure of a name or a client is an estimate",
    "The count of devices counts only the devices of the kept rows, so it can be lower than the truth",
    "estimate",
    "can be lower than the truth",
    "Updates and zone transfers are always kept as rows",
    "with no restart",
    "For example, with 10",
  ]) {
    assert.ok(help.includes(part), part)
  }
  assert.ok(!help.includes("restart of the server"))
})

// The five defaults of a secondary zone. Each help says what a secondary zone
// is and that a zone.toml with its own value wins. None says that this build
// serves no secondary zone, because the server serves them now. A longest time
// quotes the label of its shortest time, which it must reach. The help of
// zonemd names each closed word of the schema and says which copies the server
// checks.
test("the help of each default of a secondary zone holds the facts of its row", () => {
  const zones = (key: string, part: string) => String(english(`settingsFields.server.zones.${key}.${part}`))
  for (const key of ["min_refresh", "max_refresh", "min_retry", "max_retry", "zonemd"]) {
    const help = zones(key, "help")
    assert.ok(help.startsWith("A secondary zone is a copy of a zone that this server takes"), key)
    assert.ok(help.includes("in its zone.toml uses that"), key)
    assert.ok(!help.includes("This build"), key)
  }
  for (const [most, least] of [
    ["max_refresh", "min_refresh"],
    ["max_retry", "min_retry"],
  ] as const) {
    assert.ok(zones(most, "help").includes(`It must be at least "${zones(least, "label")}".`), most)
  }
  // A NOTIFY message does not wait for the shortest refresh.
  assert.ok(zones("min_refresh", "help").includes("A NOTIFY message starts a check at once"))
  // The retry takes its limits, and then never runs past the refresh.
  assert.ok(zones("min_retry", "help").includes("the retry is never longer than the refresh"))
  const zonemd = zones("zonemd", "help")
  const words = rulesOf(readFixture(), "server").get("zones.zonemd")?.choices
  assert.deepEqual(words, ["off", "verify", "require"])
  for (const word of words ?? []) assert.ok(zonemd.includes(`With "${word}", `), word)
  assert.ok(zonemd.includes("RFC 8976"))
  assert.ok(
    zonemd.includes("The server checks each copy that it takes from the primary, and each saved copy as it starts."),
  )
})

test("the help of the query log store and of the days of counts say how the two fit", () => {
  const node = (key: string) => String(english(`settingsFields.node.${key}.help`))
  const days = String(english("settingsFields.server.stats_retention_days.help"))
  const room = String(english("settingsFields.server.retention_mib.help"))
  const label = (file: string, key: string) => `"${english(`settingsFields.${file}.${key}.label`)}"`
  for (const key of ["telemetry_storage", "telemetry_memory_mib"]) {
    assert.ok(node(key).includes("A change waits for a restart"), key)
  }
  assert.ok(node("telemetry_storage").includes("tmpfs"))
  assert.ok(node("telemetry_storage").includes("A reboot empties them"))
  assert.ok(node("telemetry_storage").includes("swap device"))
  assert.ok(node("telemetry_storage").includes("the shared /run"))
  for (const key of ["telemetry_storage", "telemetry_memory_mib"]) {
    assert.ok(node(key).includes("with the store that it holds already"), key)
  }
  assert.ok(node("telemetry_storage").includes("DNS still answers"))
  assert.ok(node("telemetry_storage").includes(label("node", "telemetry_memory_mib")))
  // The counts take one half of the room in memory and the rows the other, or the room of the
  // query log where that is smaller, so any days of counts go with any room.
  assert.ok(node("telemetry_memory_mib").includes("The hourly counts take one half of it"))
  assert.ok(node("telemetry_memory_mib").includes(label("server", "retention_mib")))
  assert.ok(node("telemetry_memory_mib").includes("256 by default"))
  assert.ok(days.includes("Any number of days goes with any") && days.includes(label("server", "retention_mib")))
  assert.ok(room.includes("The hourly counts are apart from it"))
  // In memory, the counts keep to their half of the memory, and the oldest months go when the days
  // outgrow it.
  const oldest = "the server deletes the counts of the oldest months"
  assert.ok(days.includes(`In memory, the counts keep to half of ${label("node", "telemetry_memory_mib")}`))
  assert.ok(days.includes(`When the days outgrow that half, ${oldest}.`))
  assert.ok(node("telemetry_memory_mib").includes(`When the days of ${label("server", "stats_retention_days")}`))
  assert.ok(node("telemetry_memory_mib").includes(`outgrow that half, ${oldest}.`))
  for (const help of [node("telemetry_memory_mib"), days, room]) {
    assert.ok(!help.includes("quarter") && !help.includes("204 days") && !help.includes("64 MiB"), help)
  }
  // A change to memory, or of the room, needs 128 MiB at least, and a smaller room that runs stays.
  assert.ok(node("telemetry_storage").includes("A change to memory needs"))
  assert.ok(node("telemetry_storage").includes("128 MiB at least"))
  assert.ok(node("telemetry_memory_mib").includes("The server refuses a new room under 128 MiB"))
  for (const key of ["telemetry_storage", "telemetry_memory_mib"]) {
    assert.ok(node(key).includes("A smaller room that the node runs with already stays"), key)
  }
  assert.ok(node("telemetry_memory_mib").includes(label("node", "telemetry_storage")))
  // The retention waits for a restart, as the server says in waits_for_restart.
  for (const key of ["retention_days", "retention_mib", "stats_retention_days"]) {
    const help = String(english(`settingsFields.server.${key}.help`))
    assert.ok(help.includes("A new value takes effect at the next start of the server"), key)
  }
})

// With 2 or 3 parallel queries, the hedge of a walk that a client waits for
// does nothing, so each help names the other by its label.
test("the help of hedge and of recursion_parallel each quote the label of the other", () => {
  const hedge = english("settingsFields.server.hedge.label")
  const parallel = english("settingsFields.server.recursion_parallel.label")
  assert.ok(String(english("settingsFields.server.hedge.help")).includes(`"${parallel}"`))
  assert.ok(String(english("settingsFields.server.recursion_parallel.help")).includes(`"${hedge}"`))
})

// A bare denial is a denial with no SOA record. Its help says that the cap of
// "Longest time to keep an answer" holds it, that "Shortest time to keep an
// answer" does not raise it, that a denial whose DNSSEC proof fails is kept
// for "Time to remember a failure", and that with "Check DNSSEC signatures"
// on, a forwarded denial with no proof needs the SOA of the name.
test("the help of denial_without_soa_ttl quotes the labels of the settings that act on it", () => {
  const help = String(english("settingsFields.server.denial_without_soa_ttl.help"))
  for (const key of ["maximum_ttl", "minimum_ttl", "failure_ttl", "dnssec_validation"]) {
    assert.ok(help.includes(`"${english(`settingsFields.server.${key}.label`)}"`), key)
  }
})

// The fixed client network needs "Send client subnet" on, and the servers of
// "Zones without client subnet" never get it. The help of ecs_send says that
// a server behind one public address gains nothing from it unless "Fixed
// client network" names that address.
test("the help of ecs_network and of ecs_send quote the labels of the settings that act on them", () => {
  const help = String(english("settingsFields.server.ecs_network.help"))
  for (const key of ["ecs_send", "ecs_exclude"]) {
    assert.ok(help.includes(`"${english(`settingsFields.server.${key}.label`)}"`), key)
  }
  const network = english("settingsFields.server.ecs_network.label")
  assert.ok(String(english("settingsFields.server.ecs_send.help")).includes(`"${network}"`))
})

// The window and the network of a client change what the limits "per minute"
// mean, so the help of each such limit names the window by its label, and the
// help of the two limits of questions names the network too. The help of the
// window names the limits that it multiplies.
test("the help of the rate limits quotes the labels of the window and of the network of a client", () => {
  const label = (key: string) => `"${english(`settingsFields.server.${key}.label`)}"`
  const help = (key: string) => String(english(`settingsFields.server.${key}.help`))
  for (const key of ["rate_queries_per_minute", "rate_resolutions_per_minute", "rate_connections"]) {
    assert.ok(help(key).includes(label("rate_window_minutes")), `${key}: rate_window_minutes`)
  }
  for (const key of ["rate_queries_per_minute", "rate_resolutions_per_minute"]) {
    assert.ok(help(key).includes(label("rate_prefix")), `${key}: rate_prefix`)
    assert.ok(!help(key).includes("until the minute ends"), key)
  }
  for (const key of ["rate_queries_per_minute", "rate_connections"]) {
    assert.ok(help("rate_window_minutes").includes(label(key)), `rate_window_minutes: ${key}`)
  }
})

// With "UDP queries per minute" set, "Queries per minute" is the bar of
// the other transports alone, DoQ and DoH on HTTP/3 among them.
// The help of each bar quotes the label of the other, and the bar of UDP
// counts over the window and the network as the other bar does.
test("the help of the two bars of queries quotes the label of the other and names the transports", () => {
  const label = (key: string) => `"${english(`settingsFields.server.${key}.label`)}"`
  const help = (key: string) => String(english(`settingsFields.server.${key}.help`))
  assert.ok(help("rate_queries_per_minute").includes(label("rate_udp_queries_per_minute")))
  const queries = help("rate_queries_per_minute")
  // A shorter name matches inside a longer one, such as "DNS over HTTPS" in
  // "DNS over HTTPS on HTTP/3", so the list is one whole sentence.
  assert.ok(queries.includes("They are TCP, DNS over TLS, DNS over HTTPS, DNS over QUIC and DNS over HTTPS on HTTP/3."))
  assert.match(queries, /DNS over QUIC and HTTP\/3 [^.]*\bkeep this limit\./)
  // Past the limit, a query over UDP gets no answer, and the others get
  // REFUSED and lose their connection, so the help does not say "drops" alone.
  assert.ok(!queries.includes("drops the rest"))
  assert.match(
    queries,
    /drops a query over UDP[^.]*\. Over the other transports, it answers REFUSED and closes the connection\./,
  )
  for (const key of ["rate_queries_per_minute", "rate_window_minutes", "rate_prefix"]) {
    assert.ok(help("rate_udp_queries_per_minute").includes(label(key)), `rate_udp_queries_per_minute: ${key}`)
  }
})

// Above the list of the review, a refused field with no row gives its
// label, then the words of the server (labeledProblem of
// lib/drafts/check.ts).
test("the words of a refused field above the review list hold its label and the words of the server", () => {
  assert.equal(english("settings.check.named"), "{{label}}: {{detail}}")
})

// The words of the setting Blocking of the Blocking page: the name of the section, the label and
// the short text in one cell, and the help, with the cells as the page has them. A change of a word
// changes this table and common.json together.
const BLOCKING_SETTING_ROWS: readonly (readonly [string, string])[] = [
  ["settingsSections.blocking.enabled", "Blocking"],
  [
    "settingsFields.blocking.enabled",
    'Label "Blocking". Short text, one sentence: "Off stops every rule for every device, and a restart keeps it off."',
  ],
  [
    "settingsFields.blocking.enabled.help",
    "Off turns blocking off for every device, as a saved change that the Audit page lists and a restart keeps. The switch of the top bar turns blocking off for a while, and a restart turns it on again. For example, turn this off on a server that only answers names.",
  ],
]

function blockingSettingRows(): Map<string, string> {
  return new Map(BLOCKING_SETTING_ROWS.map(([key, spec]): [string, string] => [key, spec]))
}

test("the setting Blocking has the words of the table of the setting and the top bar", () => {
  const rows = blockingSettingRows()
  assert.equal(english("settingsSections.blocking.enabled"), rows.get("settingsSections.blocking.enabled"))
  const parts = /^Label "([^"]+)"\. Short text, one sentence: "([^"]+)"$/.exec(
    rows.get("settingsFields.blocking.enabled") ?? "",
  )
  assert.ok(parts, "the table has no label and short text of settingsFields.blocking.enabled")
  assert.equal(english("settingsFields.blocking.enabled.label"), parts[1])
  assert.equal(english("settingsFields.blocking.enabled.short"), parts[2])
  assert.equal(english("settingsFields.blocking.enabled.help"), rows.get("settingsFields.blocking.enabled.help"))
})

// The words of "Add a public forwarder", from FORWARDERS_WORDS. The table holds every key of
// settings.catalog, and the help of Forwarders and of Servers of a forward. A change of a help
// changes its row in the same commit.
const FORWARDERS = rowsOf(FORWARDERS_WORDS)

test("each key of the public forwarders has the text of the table, with the help of the two fields", () => {
  const rows = FORWARDERS
  assert.ok(rows.length >= 60, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
  const keys = rows.map(([key]) => key)
  assert.ok(keys.includes("settingsFields.server.forwarders.help"), "the table has no help of Forwarders")
  assert.ok(keys.includes("settingsTableMembers.forward.to.help"), "the table has no help of Servers")
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

test("common.json holds no key of the public forwarders that the table does not", () => {
  const table = new Set(FORWARDERS.map(([key]) => key))
  const leaves = (prefix: string, node: unknown): string[] =>
    typeof node === "object" && node !== null
      ? Object.entries(node).flatMap(([part, child]) => leaves(`${prefix}.${part}`, child))
      : [prefix]
  const keys = leaves("settings.catalog", english("settings.catalog"))
  assert.ok(keys.length >= 60, `common.json gave only ${keys.length} keys`)
  for (const key of keys) assert.ok(table.has(key), `the table has no ${key}`)
})

// The help of Forwarders and of Servers names the forms tcp:// and h3://. The
// sentence on tcp:// comes before the sentence on the encrypted forms, and
// the sentence on h3:// after it. A shorter scheme matches inside a longer
// one, such as "https://" in a list, so each check reads a whole sentence.
test("the help of Forwarders and of Servers names tcp:// and h3://", () => {
  const sentences = (key: string) => String(english(key)).split(/(?<=\.) (?=[A-Z"])/)
  const forwarders = sentences("settingsFields.server.forwarders.help")
  const tcp = forwarders.indexOf(
    "An address after tcp://, such as tcp://192.0.2.1, gets its questions over TCP alone, with no encryption.",
  )
  const encrypted = forwarders.indexOf(
    "An entry that starts with tls://, https://, quic:// or h3:// names the server and its addresses, such as tls://dns.example.net (192.0.2.1).",
  )
  assert.ok(tcp >= 0, "no sentence on tcp://")
  assert.equal(encrypted, tcp + 1, "the sentence on the encrypted forms does not follow the one on tcp://")
  assert.equal(
    forwarders[encrypted + 1],
    "An h3:// entry asks DNS over HTTPS on HTTP/3, which runs on UDP, and needs a path, as https:// does, such as h3://dns.example.net/dns-query (192.0.2.1).",
  )
  assert.equal(
    forwarders[encrypted + 2],
    "If the forwarders go through a SOCKS5 proxy, a tls:// or https:// entry can leave out its addresses, because the proxy looks up the name.",
  )
  assert.equal(forwarders[encrypted + 3], "A quic:// or h3:// entry always needs its addresses.")
  const servers = sentences("settingsTableMembers.forward.to.help")
  assert.ok(servers.includes("A tcp:// server, such as tcp://192.168.1.1, gets its questions over TCP alone."))
  assert.ok(servers.includes("A tls://, https://, quic:// or h3:// server works too."))
})

// The way of a forwarder comes from three settings of This node, so the reason of a transport that the
// server refuses names each one by its label.
test("the reason of a refused transport names each setting that gives the forwarders their way", () => {
  const reason = String(english("settings.catalog.refused.other"))
  for (const key of ["outbound_proxy", "outbound_proxy_for", "outbound_proxy_bypass"]) {
    assert.ok(reason.includes(`"${String(english(`settingsFields.node.${key}.label`))}"`), key)
  }
})

// A secret has a label, a short text and a help, as a field does, and the
// help of the PKCS #12 file and of its password name the button that
// changes both in one revision, and the change of the password alone for a
// new file at the same path.
test("each secret has the words of a field, and the PKCS #12 helps name the change of both", () => {
  for (const secret of SECRETS) {
    for (const part of ["label", "short", "help"]) {
      const text = english(`settingsFields.${secret.file}.${secret.name}.${part}`)
      assert.equal(typeof text, "string", `${secret.name}.${part}`)
      assert.notEqual(String(text).trim(), "", `${secret.name}.${part}`)
    }
  }
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  for (const key of ["tls_pkcs12_file", "tls_pkcs12_password"]) {
    const help = String(english(`settingsFields.node.${key}.help`))
    assert.ok(help.includes(`"${english("settings.pkcs12.button")}"`), key)
    assert.ok(help.includes("changes both in one revision"), key)
    const buttons = `"${english("settings.secret.setButton")}" or "${english("settings.secret.change")}"`
    assert.ok(help.includes(`A new file at the same path needs ${buttons} alone.`), key)
  }
  assert.ok(String(english("settingsFields.node.tls_pkcs12_file.help")).includes(label("tls_pkcs12_password")))
})

// Each closed word of outbound_proxy_for in the schema has the words of the table of the set, and
// common.json holds no other word. The help of each setting of the proxy holds the facts that the
// test below lists.
test("each word of the set of the proxy has the text of the table, and the schema lists no other", () => {
  const words = english("settingsFields.node.outbound_proxy_for.choices") as Record<string, string>
  const schema = rulesOf(readFixture(), "node").get("outbound_proxy_for")?.choices
  assert.deepEqual(Object.keys(words), schema)
  const table = new Map(NEW_SETTINGS.map(([key, text]) => [key, text]))
  for (const [word, text] of Object.entries(words)) assert.equal(text, table.get(word), word)
})

test("the help of each setting of the outbound proxy holds the facts of its row", () => {
  const help = (key: string) => String(english(`settingsFields.node.${key}.help`))
  const label = (key: string) => `"${String(english(`settingsFields.node.${key}.label`))}"`
  const facts: Record<string, readonly string[]> = {
    outbound_proxy: [
      "http://",
      "socks5://",
      "never falls back to a direct connection",
      "NOTIFY",
      "DNS-01",
      "the DNS client always go direct",
      label("outbound_proxy_user"),
      label("outbound_proxy_password"),
      "no restart",
    ],
    outbound_proxy_for: [
      "port 443 alone",
      "A forwarder on the LAN then goes through the proxy too",
      label("outbound_proxy_bypass"),
      "refuses",
      "By default, all but the forwarders and the sign-in provider",
      `"${String(english("settingsFields.node.outbound_proxy_for.choices.sign-in"))}"`,
    ],
    outbound_proxy_bypass: ["lan", "Up to 64 entries", "10.0.0.0/8"],
    outbound_proxy_user: ["255 bytes", "no colon", "no encryption", label("outbound_proxy_password")],
    outbound_proxy_password: ["255 bytes", "no encryption", "other nodes keep their own", label("outbound_proxy_user")],
  }
  for (const [key, parts] of Object.entries(facts)) {
    for (const part of parts) assert.ok(help(key).includes(part), `${key} holds ${part}`)
  }
})

// The screen uses the terms of the server, "config root" and "state
// root", as the manual does. The help of "Fewest rules" names the config
// root, and no text of common.json says "configuration folder" or "state
// folder".
test("the screen says config root and state root, never configuration folder or state folder", () => {
  assert.ok(String(english("settingsFields.blocking.min_rules.help")).includes("a file of the config root"))
  const texts: string[] = []
  const walk = (value: unknown) => {
    if (typeof value === "string") texts.push(value)
    else if (value !== null && typeof value === "object") Object.values(value).forEach(walk)
  }
  walk(JSON.parse(readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8")))
  assert.ok(texts.length > 1000, `common.json gave only ${texts.length} texts`)
  for (const old of [
    "configuration folder",
    "configuration directory",
    "config folder",
    "state folder",
    "runtime directory",
  ]) {
    assert.deepEqual(
      texts.filter((text) => text.includes(old)),
      [],
      old,
    )
  }
})

// The row "Transfer identity" of This node: each key has the text of its table. The short text is
// one sentence, the help names the setting of a zone that shows the identity, the member of the
// rule of a primary that takes its pin, and the two buttons, and the question of a replace names
// the key that it removes and the new pin.
test("the row of the transfer identity has the words of its table, and its help names its buttons", () => {
  assert.ok(TRANSFER_IDENTITY_WORDS.length >= 25, `the table gave only ${TRANSFER_IDENTITY_WORDS.length} rows`)
  for (const [key, text] of TRANSFER_IDENTITY_WORDS) assert.equal(english(key), text, key)
  const table = new Set(TRANSFER_IDENTITY_WORDS.map(([key]) => key))
  const words = (key: string) => String(english(`settings.transferIdentity.${key}`))
  const short = words("short")
  assert.equal(short.split(". ").length, 1)
  assert.ok(short.split(" ").length <= 16, short)
  const help = words("help")
  assert.ok(help.length > short.length)
  for (const part of [
    "primary_client_certificate = true",
    "client_certificate",
    `"${words("make")}"`,
    `"${words("replace")}"`,
    "only its pin",
  ]) {
    assert.ok(help.includes(part), part)
  }
  assert.ok(words("replaceDescription").includes("removes the key of the pin {{pin}}"))
  assert.ok(words("replaceDescription").includes("new pin"))
  for (const action of ["make", "replace"]) assert.ok(table.has(`settings.transferIdentity.running.${action}`))
})

// On lets a stranger use the resolver from a forged private address, so the help says that, and
// when to turn it on, in plain words.
test("the help of recursion_private_on_global says who it lets in and what to block", () => {
  const label = (key: string) => `"${english(`settingsFields.node.${key}.label`)}"`
  const help = String(english("settingsFields.node.recursion_private_on_global.help"))
  assert.ok(help.includes("Off by default"))
  assert.ok(help.includes("If you turn this on, strangers on the internet can make this server resolve names"))
  assert.ok(help.includes("only if your own devices ask a public address of this server from a private address"))
  assert.ok(help.includes("block packets from private addresses in your firewall"))
  // The server cannot see a port forward, so off does not protect a private address behind one.
  assert.ok(
    help.includes(
      "If your router forwards port 53 to a private address of this server, this setting does not protect it, so block packets from private addresses on the router.",
    ),
  )
  assert.ok(help.includes(label("listen")))
  assert.ok(help.includes(label("allow_recursion")))
})

test("the help of the answers to strangers quotes the labels of the settings that it uses", () => {
  const label = (path: string) => `"${english(`settingsFields.${path}.label`)}"`
  const minute = String(english("settingsFields.server.rate_stranger_answers_per_minute.help"))
  for (const path of [
    "server.rate_window_minutes",
    "server.rate_prefix",
    "node.allow_recursion",
    "node.recursion_private_on_global",
    "node.rate_bypass",
  ]) {
    assert.ok(minute.includes(label(path)), path)
  }
  const second = String(english("settingsFields.server.rate_stranger_answers_per_second.help"))
  for (const path of [
    "server.rate_stranger_answers_per_minute",
    "node.allow_recursion",
    "node.recursion_private_on_global",
    "node.rate_bypass",
  ]) {
    assert.ok(second.includes(label(path)), path)
  }
  // Both limits drop these answers.
  for (const help of [minute, second]) {
    assert.ok(help.includes("Past the limit, a signed update, a signed NOTIFY and a TSIG error get no answer."))
  }
})
