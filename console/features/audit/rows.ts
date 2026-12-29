// The rows of the audit in plain words: who, how they came in, what they did, on what, and how it ended.
// The server gives a fixed word for each action, and a short text of its own beside some of them, such as
// "600 seconds". Each function takes `t`, because a text can hold another one, such as a role. A word
// that a newer server sends shows as it comes.
import type { AuditLedger, AuditOutcome, AuditRow } from "../../lib/api/audit.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import { formatDateTime, spanParts } from "../../lib/format.ts"
import { SECOND_MS } from "../../lib/hours.ts"

// The actions of each ledger, in the order of the choice box.
export const ACTIONS: Readonly<Record<AuditLedger, readonly string[]>> = {
  configuration: ["change", "records", "keys"],
  accounts: [
    "create",
    "rename",
    "role",
    "display",
    "password",
    "delete",
    "token",
    "revoke-token",
    "group-create",
    "group-rename",
    "group-role",
    "group-delete",
    "member-add",
    "member-remove",
    "right",
    "group-right",
    "disable",
    "enable",
    "totp-on",
    "totp-off",
    "recovery-codes",
    "group-map",
    "group-unmap",
    "link-remove",
    "link-add",
    "provider-groups",
    "unknown",
  ],
  sessions: ["login", "logout", "end-session", "login-guessed", "codes-guessed"],
  acts: [
    "blocking-off",
    "blocking-on",
    "list-refresh",
    "list-accept",
    "cache-flush",
    "secret-set",
    "secret-clear",
    "tsig-add",
    "tsig-remove",
    "transfer-identity",
    "log-redact",
    "clock-resume",
    "zone-refresh",
    "audit-pruned",
  ],
  overrides: ["serve", "leave", "delete", "resume", "finish", "cancel-rollover", "state-server", "state-parent"],
}

const KNOWN: ReadonlySet<string> = new Set(Object.values(ACTIONS).flat())

// The ledger decides where two ledgers have the same word: an account and a zone both end with "delete".
// With no ledger, as in the choice box for every kind, the text names both.
export function actionWords(action: string, t: Translate, ledger: AuditLedger | null): string {
  if (action === "delete" && ledger !== "accounts")
    return t(ledger === null ? "audit.action.delete-any" : "audit.action.delete-zone")
  return KNOWN.has(action) ? t(`audit.action.${action}`) : t("audit.action.other", { action })
}

const WAYS: ReadonlySet<string> = new Set(["session", "token", "socket", "cli", "server"])

// The way that somebody came in, in a word or two, or null where the row does not say it.
export function wayWords(how: string | null | undefined, t: Translate): string | null {
  if (how == null) return null
  return WAYS.has(how) ? t(`audit.way.${how}`) : how
}

// Who did it. The two words of the server that name no account have their own text. An account can have
// the same name as such a word, so the identifier decides where the row has one.
export function whoWords({ actor, actor_name: name, how }: AuditRow, t: Translate): string {
  if (how === "server") return t("audit.who.server")
  if (actor === "setup" || actor === "cli") return t(`audit.who.${actor}`)
  return name ?? t("audit.who.unnamed")
}

export type ResultWord = { key: string; color: "pine" | "ochre" | "crimson" }

const RESULTS: Readonly<Record<AuditOutcome, ResultWord>> = {
  done: { key: "audit.result.done", color: "pine" },
  failed: { key: "audit.result.failed", color: "crimson" },
  started: { key: "audit.result.started", color: "ochre" },
  unknown: { key: "audit.result.unknown", color: "ochre" },
}

export const resultOf = ({ outcome }: AuditRow): ResultWord => RESULTS[outcome]

// The codes of the server for an act that failed. The reason of a refused change is a text of its own.
const PROBLEMS: ReadonlySet<string> = new Set([
  "another-body",
  "bad-key",
  "bad-value",
  "busy",
  "lock-missing",
  "not-published",
  "not-resumed",
  "not-started",
  "not-taken",
  "nothing-refused",
  "pass-running",
  "pkcs12-pending",
  "refresh-busy",
  "refresh-not-running",
  "refresh-running",
  "refreshed-lately",
  "revision-moved",
  "secret-refused",
  "stopping",
  "transfer-identity-exists",
  "transfer-identity-moved",
  "transfer-identity-unreadable",
  "tsig-algorithm",
  "tsig-key-exists",
  "tsig-key-unknown",
  "tsig-keys-full",
  "tsig-keys-unreadable",
  "tsig-keys-unwritten",
  "unknown-source",
  "unopened",
  "unwritten",
  "zone-pending",
])

export function problemWords({ ledger, problem }: AuditRow, t: Translate): string | null {
  if (problem == null) return null
  return ledger === "acts" && PROBLEMS.has(problem) ? t(`audit.problem.${problem}`) : problem
}

// The names of the accounts by identifier, for a row that has no name.
export type Names = ReadonlyMap<string, string>

// `mono` is for a name of the DNS, of a list or of a key.
export type OnWords = { text: string; mono: boolean }

const FLUSHED: Readonly<Record<string, string>> = { all: "all", "one name": "name", "one name and below": "below" }
const REDACTED: ReadonlySet<string> = new Set(["name", "client"])
const SECRETS: ReadonlySet<string> = new Set(["tls_pkcs12_password", "outbound_proxy_password"])

// Whether the text of a row names no single thing, such as "all" of a flush and "all" of the blocklists.
export function isShared({ action, object }: Pick<AuditRow, "action" | "object">): boolean {
  if (object == null) return false
  if (action === "cache-flush") return FLUSHED[object] !== undefined
  return (action === "list-refresh" && object === "all") || (action === "log-redact" && REDACTED.has(object))
}

// What it was done to, or null where the action says it all.
export function onWords(row: AuditRow, names: Names, t: Translate): OnWords | null {
  const { ledger, action, object, revision } = row
  if (revision != null) return { text: t("audit.on.revision", { revision }), mono: false }
  if (object == null) return null
  const words = (key: string): OnWords => ({ text: t(key), mono: false })
  if (ledger === "accounts") return { text: row.name ?? object, mono: false }
  if (ledger === "sessions") {
    const own = object === row.actor ? row.actor_name : undefined
    return { text: own ?? names.get(object) ?? object, mono: false }
  }
  if (ledger === "acts") {
    const reach = FLUSHED[object]
    if (action === "cache-flush" && reach !== undefined) return words(`audit.on.flush.${reach}`)
    if (action === "list-refresh" && object === "all") return words("audit.on.allLists")
    if (action === "log-redact" && REDACTED.has(object)) return words(`audit.on.log.${object}`)
    if (action.startsWith("secret-") && SECRETS.has(object)) return words(`settingsFields.node.${object}.label`)
  }
  return { text: object, mono: true }
}

const ROLES: ReadonlySet<string> = new Set(["admin", "operator", "viewer", "limited"])
const roleWords = (role: string, t: Translate) => (ROLES.has(role) ? t(`role.${role}`) : role)

const LEVELS: ReadonlySet<string> = new Set(["none", "view", "modify", "delete"])
const levelWords = (level: string, t: Translate) => (LEVELS.has(level) ? t(`audit.level.${level}`) : level)

const SECTIONS: ReadonlySet<string> = new Set([
  "zones",
  "blocking",
  "clients",
  "resolver",
  "node",
  "cache",
  "queries",
  "logs",
  "dns_client",
  "history",
])

const fromTo = (from: string, to: string, t: Translate) => t("audit.more.fromTo", { from, to })

// More about what was done, from the short text of the server, or null for a row that has none. A text
// that does not have the form that the page knows shows as it comes.
export function moreWords({ ledger, action, detail, was }: AuditRow, t: Translate): string | null {
  // The text of these rows is the identifier of a session, which the panel shows with its label.
  if (detail == null || action === "login" || action === "logout" || action === "end-session") return null
  if (ledger === "accounts") return accountMore(action, detail, was, t)
  if (action === "login-guessed") {
    const count = /^(\d+) failed logins in an hour$/.exec(detail)?.[1]
    return count === undefined ? detail : t("audit.more.guessed", { count: Number(count) })
  }
  if (action === "codes-guessed") {
    const count = /^(\d+) wrong codes since the last good one$/.exec(detail)?.[1]
    return count === undefined ? detail : t("audit.more.codesGuessed", { count: Number(count) })
  }
  if (action === "blocking-off") {
    if (detail === "until an enable") return t("audit.more.untilOn")
    const seconds = /^(\d+) seconds$/.exec(detail)?.[1]
    if (seconds === undefined) return detail
    const time = spanParts(Number(seconds)).map(({ unit, count }) => t(`cache.span.${unit}`, { n: count }))
    return t("audit.more.offFor", { time: time.join(" ") })
  }
  if (action === "log-redact" && detail === "purge") return t("audit.more.purge")
  return detail
}

function accountMore(action: string, detail: string, was: string | null | undefined, t: Translate): string | null {
  switch (action) {
    case "create":
    case "group-create":
      return t("audit.more.as", { role: roleWords(detail, t) })
    case "rename":
    case "group-rename":
      return t("audit.more.to", { to: detail })
    case "role":
      return was == null
        ? t("audit.more.to", { to: roleWords(detail, t) })
        : fromTo(roleWords(was, t), roleWords(detail, t), t)
    case "display": {
      const shown = (name: string) => (name === "" ? t("audit.more.noName") : name)
      return was == null ? t("audit.more.to", { to: shown(detail) }) : fromTo(shown(was), shown(detail), t)
    }
    case "group-role": {
      const [, from, to] = /^(\S+) -> (\S+)$/.exec(detail) ?? []
      return from === undefined || to === undefined ? detail : fromTo(roleWords(from, t), roleWords(to, t), t)
    }
    case "member-add":
    case "member-remove":
      // The identifier of the group, then its name.
      return t("audit.more.group", { group: /^\S+ (.+)$/.exec(detail)?.[1] ?? detail })
    case "right":
    case "group-right": {
      const [, kind, thing, from, to] = /^(section|zone) (.+): (\S+) -> (\S+)$/.exec(detail) ?? []
      if (thing === undefined || from === undefined || to === undefined) return detail
      const name = kind === "section" && SECTIONS.has(thing) ? t(`audit.section.${thing}`) : thing
      return `${name}: ${fromTo(levelWords(from, t), levelWords(to, t), t)}`
    }
    default:
      return detail
  }
}

// The time with its year, because the audit goes back further than one.
export const timeWords = ({ at }: AuditRow) => formatDateTime(at * SECOND_MS)
