// The rules of the Accounts page and of Your account: the rows of the
// accounts, the tokens and the history, and the check of a new password.
// The component calls `t`, so this file gives keys of common.json and no
// English. The server gives each time in seconds since the Unix epoch, and
// each account by its id.
import type { AccountGroup } from "../../lib/api/account-groups.ts"
import type { AccountChangeRow, AccountRow, ChangeAccount, NewAccount } from "../../lib/api/accounts.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { codeRefusal } from "../../lib/api/code.ts"
import type { ProofPart } from "../../lib/api/proof.ts"
import type { TokenRow } from "../../lib/api/tokens.ts"
import { formatDateTime, formatDayClock, formatHourOfDate } from "../../lib/format.ts"
import { DAY_MS, SECOND_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The id of the menu button of an account, so a form can give the focus back to it.
export const accountMenuId = (id: string) => `account-menu-${id}`

// One row of the accounts table. `label` is the name, or "dana (you)" on the
// row of the user. `name` and `display` are the words of the server.
export type AccountViewRow = {
  id: string
  name: string
  label: Phrase | string
  mine: boolean
  display: string | null
  role: Phrase
  password: Phrase
  // The account is off, so nobody can use it.
  off: boolean
  // Its second factor is on.
  factor: boolean
  changed: string
}

// The "What" of a history row. A role in it is a phrase of its own: the
// component gives `role` its text first, and passes that text as the value
// `role` of the phrase.
export type ChangeWhat = Phrase & { role?: Phrase }

// One row of the history table. `who` is the name of the actor as the
// server gives it, or a text of common.json.
export type HistoryViewRow = { time: string; who: Phrase | string; what: ChangeWhat }

// One row of a tokens table. `account` is the name of the account, or its id
// when the accounts do not hold it. The times of the table have no seconds, and those of `detail`, the
// panel of the token, have them.
export type TokenViewRow = {
  id: string
  label: string | null
  account: string
  made: string
  ends: Phrase | string
  // The token ended, or it ends soon.
  mark: "ended" | "soon" | null
  lastUsed: Phrase | string
  madeBy: Phrase | string
  detail: { made: string; ends: Phrase | string; lastUsed: Phrase | string }
}

// The server refuses a shorter password with 422 /problems/weak-password. It
// counts characters, not bytes (PASSWORD_LENGTH in crates/api/src/routes/first_admin.rs).
const PASSWORD_LENGTH = 12

// The roles that a form offers.
const ROLE_NAMES = ["admin", "operator", "viewer", "limited"] as const
const ROLES: ReadonlySet<string> = new Set(ROLE_NAMES)

// The key of the help under the role of an account, or undefined where the role says enough.
export function roleHelp(role: string): string | undefined {
  return role === "limited" ? "accounts.limitedHelp" : undefined
}

// The word of a role. A role that a newer server sends shows as it comes.
export function rolePhrase(role: string): Phrase {
  if (ROLES.has(role)) return { key: `role.${role}`, values: {} }
  return { key: "accounts.roleOther", values: { role } }
}

// The roles of the choice box of a form. A role of the server that the console
// does not know stays a choice, so "Edit" does not change it by mistake.
export function roleChoices(current?: string): string[] {
  const offered: readonly string[] = ROLE_NAMES
  return current === undefined || offered.includes(current) ? [...offered] : [...offered, current]
}

// The fields of an account form, as the user typed them. An empty shown
// name means no shown name.
export type AccountFields = { name: string; role: string; display: string }

// The body of "New account", with the first password of the account and the proof of the user. An empty shown name stays out of it.
export function newAccountBody(fields: AccountFields, password: string, proof: ProofPart): NewAccount {
  const { name, role, display } = fields
  return { name, role, ...(display === "" ? {} : { display }), password, ...proof }
}

// True where an edit makes the account an administrator, so the server asks for the password of the
// user again.
export function givesAdmin(before: string, role: string): boolean {
  return role === "admin" && before !== "admin"
}

// True where the account is an administrator, by its own role or by a group, so the server asks for the
// password of the user before it turns the account on. The groups can be missing or old, and the server decides.
export function hasAdminRights(account: AccountRow, groups: readonly AccountGroup[] = []): boolean {
  return (
    account.role === "admin" ||
    groups.some((group) => group.role === "admin" && group.members.some((member) => member.id === account.id))
  )
}

// The body of "Edit": only the fields that changed, or null when none did.
// An emptied shown name sends "", which clears it on the server.
export function accountChange(before: AccountRow, after: AccountFields): ChangeAccount | null {
  const change: ChangeAccount = {}
  if (after.name !== before.name) change.name = after.name
  if (after.role !== before.role) change.role = after.role
  if (after.display !== (before.display ?? "")) change.display = after.display
  return Object.keys(change).length === 0 ? null : change
}

// The rows by name. `me` is the id of the user, as the session holds it.
export function accountRows(accounts: readonly AccountRow[], me: string): AccountViewRow[] {
  return [...accounts]
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((account) => {
      const mine = account.id === me
      return {
        id: account.id,
        name: account.name,
        label: mine ? { key: "accounts.you", values: { name: account.name } } : account.name,
        mine,
        display: account.display ?? null,
        role: rolePhrase(account.role),
        password: { key: account.can_log_in ? "accounts.passwordSet" : "accounts.passwordNone", values: {} },
        off: account.disabled_at !== undefined,
        factor: account.second_factor_since !== undefined,
        changed: formatDayClock(account.updated_at * SECOND_MS),
      }
    })
}

// The rows of the history in the order of the server: newest first, in the
// order of the writes. No sort by time, because a clock that stepped back
// gives a newer change an older time. An older page goes under the rows
// loaded, so it keeps that order too.
export function historyRows(changes: readonly AccountChangeRow[]): HistoryViewRow[] {
  return changes.map((change) => ({
    time: formatDayClock(change.at * SECOND_MS),
    who: whoOf(change),
    what: whatOf(change),
  }))
}

function whoOf(change: AccountChangeRow): Phrase | string {
  if (change.actor === "setup" || change.actor === "cli") return { key: `accounts.actor.${change.actor}`, values: {} }
  return change.actor_name
}

// `detail` is data: the new role, the new name or the label of a token.
function whatOf(change: AccountChangeRow): ChangeWhat {
  const { name } = change
  const detail = change.detail ?? ""
  switch (change.action) {
    case "create":
      // A create row names the role. Without one, the row names no role.
      return detail === ""
        ? { key: "accounts.action.createNoRole", values: { name } }
        : { key: "accounts.action.create", values: { name }, role: rolePhrase(detail) }
    case "rename":
      return { key: "accounts.action.rename", values: { name, detail } }
    case "role":
      return { key: "accounts.action.role", values: { name }, role: rolePhrase(detail) }
    case "display":
      return { key: "accounts.action.display", values: { name } }
    case "password":
      return { key: "accounts.action.password", values: { name } }
    case "disable":
      return { key: "accounts.action.disable", values: { name } }
    case "enable":
      return { key: "accounts.action.enable", values: { name } }
    case "totp-on":
      return { key: "accounts.action.totpOn", values: { name } }
    case "totp-off":
      return { key: "accounts.action.totpOff", values: { name } }
    case "recovery-codes":
      return { key: "accounts.action.recoveryCodes", values: { name } }
    case "delete":
      return { key: "accounts.action.delete", values: { name } }
    case "token":
      return detail === ""
        ? { key: "accounts.action.tokenNoLabel", values: { name } }
        : { key: "accounts.action.token", values: { name, detail } }
    case "revoke-token":
      return { key: "accounts.action.revokeToken", values: { name } }
    // The name of these rows is the one of the group. The detail of a new role has both, with an arrow.
    case "group-create":
      return { key: "accounts.action.groupCreate", values: { name }, role: rolePhrase(detail) }
    case "group-rename":
      return { key: "accounts.action.groupRename", values: { name, detail } }
    case "group-role":
      return { key: "accounts.action.groupRole", values: { name }, role: rolePhrase(detail.split(" -> ").at(-1) ?? "") }
    case "group-right":
      return { key: "accounts.action.groupRight", values: { name } }
    case "group-delete":
      return { key: "accounts.action.groupDelete", values: { name } }
    // The name is the one of the group of this server. The detail names the login provider and its group.
    case "group-map":
      return { key: "accounts.action.groupMap", values: { name } }
    case "group-unmap":
      return { key: "accounts.action.groupUnmap", values: { name } }
    case "link-remove":
      return { key: "accounts.action.linkRemove", values: { name } }
    case "link-add":
      return { key: "accounts.action.linkAdd", values: { name } }
    // The detail has each group that came with a "+" and each one that went with a "-".
    case "provider-groups":
      return { key: "accounts.action.providerGroups", values: { name, detail } }
    // The name is the one of the account. The detail holds the id of the group, a space and its name.
    case "member-add":
    case "member-remove":
      return {
        key: change.action === "member-add" ? "accounts.action.memberAdd" : "accounts.action.memberRemove",
        values: { name, group: detail.slice(detail.indexOf(" ") + 1) },
      }
    case "right":
      return { key: "accounts.action.right", values: { name } }
    // The server holds a word of a newer build, and does not say which one.
    case "unknown":
      return { key: "accounts.action.unknown", values: { name } }
    // A word that a later server adds to the set.
    default:
      return { key: "accounts.action.other", values: { action: change.action, name } }
  }
}

// How long before its end a token has the badge "Ends soon", as the health of the server counts it.
const ENDS_SOON_MS = 14 * DAY_MS

// The server refuses a token from the second of its end on.
function endMark(end: number | null | undefined, now: number): TokenViewRow["mark"] {
  if (end == null) return null
  const left = end * SECOND_MS - now
  if (left <= 0) return "ended"
  return left <= ENDS_SOON_MS ? "soon" : null
}

function madeByOf(maker: TokenRow["made_by"]): Phrase | string {
  if (maker === undefined) return { key: "tokens.madeByItself", values: {} }
  return maker.name ?? { key: "tokens.madeByGone", values: {} }
}

// The tokens that end soon, the first end at the top, because they wait for the user. Then all the others in
// the order of the server, which is newest first.
function soonFirst(tokens: readonly TokenRow[], now: number): TokenRow[] {
  const isSoon = ({ expires_at }: TokenRow) => endMark(expires_at, now) === "soon"
  const soon = tokens.filter(isSoon).sort((one, other) => (one.expires_at ?? 0) - (other.expires_at ?? 0))
  return [...soon, ...tokens.filter((token) => !isSoon(token))]
}

// The rows of the tokens, in the order of `soonFirst`. `now` is the time of the read, in epoch milliseconds.
export function tokenRows(tokens: readonly TokenRow[], accounts: readonly AccountRow[], now: number): TokenViewRow[] {
  const names = new Map(accounts.map((account) => [account.id, account.name]))
  return soonFirst(tokens, now).map((token) => {
    const timeOr = (key: string, seconds: number | null | undefined, format: (ms: number) => string) =>
      seconds == null ? { key, values: {} } : format(seconds * SECOND_MS)
    return {
      id: token.id,
      label: token.label ?? null,
      account: names.get(token.account) ?? token.account,
      made: formatHourOfDate(token.created_at * SECOND_MS),
      ends: timeOr("tokens.noEnd", token.expires_at, formatHourOfDate),
      mark: endMark(token.expires_at, now),
      lastUsed: timeOr("tokens.notUsed", token.last_used_at, formatHourOfDate),
      madeBy: madeByOf(token.made_by),
      detail: {
        made: formatDateTime(token.created_at * SECOND_MS),
        ends: timeOr("tokens.noEnd", token.expires_at, formatDateTime),
        lastUsed: timeOr("tokens.notUsed", token.last_used_at, formatDateTime),
      },
    }
  })
}

// The choices of "Ends" in "New token": a number of days, a number that the user types, or no end.
export const TOKEN_ENDS = ["30", "90", "365", "other", "none"] as const
export type TokenEnds = (typeof TOKEN_ENDS)[number]
export const FIRST_TOKEN_ENDS: TokenEnds = "90"

// The server takes no token that lasts longer (MOST_DAYS in crates/api/src/routes/tokens.rs).
const MOST_TOKEN_DAYS = 3650

// The days until the end of a new token, null for no end, or the problem of the number that the user typed.
export function tokenDays(ends: TokenEnds, typed: string): { days: number | null } | { error: Phrase } {
  if (ends === "none") return { days: null }
  if (ends !== "other") return { days: Number(ends) }
  const text = typed.trim()
  const days = /^[0-9]+$/.test(text) ? Number(text) : 0
  return days >= 1 && days <= MOST_TOKEN_DAYS ? { days } : { error: { key: "tokens.badDays", values: {} } }
}

// The line under a new token with the time of its end.
export function newTokenEnd(end: number | null | undefined): Phrase {
  if (end == null) return { key: "tokens.newNoEnd", values: {} }
  return { key: "tokens.newEnds", values: { time: formatHourOfDate(end * SECOND_MS) } }
}

// The tokens of the user. An admin gets the tokens of every account, so Your
// account keeps only those of the id of the user.
export function ownTokens(tokens: readonly TokenRow[], me: string): TokenRow[] {
  return tokens.filter((token) => token.account === me)
}

// How many of the tokens of the user work now and are older than the second factor. `since` is in seconds
// since the Unix epoch, and `now` in milliseconds.
export function olderTokens(tokens: readonly TokenRow[], me: string, since: number, now: number): number {
  return ownTokens(tokens, me).filter(
    ({ created_at: made, expires_at: end }) => made < since && (end == null || end * SECOND_MS > now),
  ).length
}

// What the form "New token" holds. `days` is the number that the user typed.
export type NewTokenFields = { label: string; ends: TokenEnds; days: string; password: string }

// True when a close of "New token" asks first: the user changed a field, or the token shows and "Copy" has not put it on the clipboard.
// The server shows a token once, so a close by mistake must not lose it. Once
// "Copy" worked, the user has the token, and a close needs no second click.
export function newTokenEdited(typed: NewTokenFields, token: string | null, copied = false): boolean {
  if (token !== null) return !copied
  return typed.label !== "" || typed.ends !== FIRST_TOKEN_ENDS || typed.days !== "" || typed.password !== ""
}

// The toast after an admin set the password of another account. The server
// counts the API tokens of the account that the new password ended.
export function passwordSetPhrase(name: string, tokensEnded: number): Phrase {
  if (tokensEnded === 0) return { key: "accounts.passwordDone", values: { name } }
  return { key: "accounts.passwordDoneTokens", values: { name, count: tokensEnded } }
}

// The toast after an account went off, with the count of its sessions that ended. The answer has no count
// where the account was off already.
export function turnedOffPhrase(name: string, sessionsEnded = 0): Phrase {
  if (sessionsEnded === 0) return { key: "accounts.turnedOff", values: { name } }
  return { key: "accounts.turnedOffSessions", values: { name, count: sessionsEnded } }
}

// The toast after an account came on again, with the count of its API tokens. The server counts each one that did
// not end in `tokensAgain`, and the ones among them that wait for a login at the provider in `resting`: all or none.
export function turnedOnPhrase(name: string, tokensAgain = 0, resting = 0): Phrase {
  if (tokensAgain > resting) return { key: "accounts.turnedOnTokens", values: { name, count: tokensAgain - resting } }
  if (resting > 0) return { key: "accounts.turnedOnResting", values: { name, count: resting } }
  return { key: "accounts.turnedOn", values: { name } }
}

// Whether the second factor of an account is on, and since when.
export function factorPhrase({ second_factor_since: since }: AccountRow): Phrase {
  if (since === undefined) return { key: "accounts.factorOff", values: {} }
  return { key: "accounts.factorOn", values: { time: formatDateTime(since * SECOND_MS) } }
}

// The toast after the removal of a second factor, with the count of the sessions of the account that ended.
export function factorRemovedPhrase(name: string, sessionsEnded: number): Phrase {
  if (sessionsEnded === 0) return { key: "accounts.removedFactor", values: { name } }
  return { key: "accounts.removedFactorSessions", values: { name, count: sessionsEnded } }
}

// The toast after a change of the own password, with the count of the API
// tokens of the user that ended.
export function ownPasswordPhrase(tokensEnded: number): Phrase {
  if (tokensEnded === 0) return { key: "yourAccount.changed", values: {} }
  return { key: "yourAccount.changedTokens", values: { count: tokensEnded } }
}

// The words of the armed "Close" under a shown token, as keys of
// common.json. A close does not revoke the token, so the words say what it
// loses: the one view of the token. They take the place of "Discard changes".
export const TOKEN_ARMED = { word: "yourAccount.closeUncopied", line: "yourAccount.closeAgain" }

// The problem of a new password and its second copy, with the field that it
// shows under: a short password under the first field, a pair that does not
// match under the second.
export type PasswordProblem = { field: "password" | "again"; phrase: Phrase }

// The problem of the pair, or null for a good pair. The form checks this
// before it sends the request.
export function passwordProblem(password: string, again: string): PasswordProblem | null {
  if ([...password].length < PASSWORD_LENGTH)
    return { field: "password", phrase: { key: "accounts.tooShort", values: {} } }
  if (password !== again) return { field: "again", phrase: { key: "accounts.noMatch", values: {} } }
  return null
}

// Where Your account shows a refusal of the own password change. A 401 is a
// wrong current password, or a session that ended: the console does not
// tell the two apart by the words of the server, because those words can
// change. A 422 is a new password that the server refuses. A refusal of the
// code of the second factor has a type of its own, and shows under the code.
// Every other problem, such as a 429 or a 503, shows in the failed toast.
export type OwnPasswordPlace = "current" | "new" | "code" | "toast"

export function ownPasswordPlace(problem: Problem): OwnPasswordPlace {
  if (codeRefusal(problem) !== null) return "code"
  if (problem.status === 401) return "current"
  if (problem.status === 422) return "new"
  return "toast"
}
