// Turns a Problem into words for the screen. The i18next function comes in
// as a parameter, so a test gives a stub and Node never loads i18next.
import {
  BAD_BODY_PROBLEM_TYPE,
  COMMAND_REFUSED_PROBLEM_TYPE,
  COOKIE_UNKNOWN_PROBLEM_TYPE,
  NETWORK_PROBLEM_TYPE,
  type Problem,
  SUPERSEDED_PROBLEM_TYPE,
  LOGOUT_UNKNOWN_PROBLEM_TYPE,
  TOKEN_UNKNOWN_PROBLEM_TYPE,
  UNKNOWN_ROLE_PROBLEM_TYPE,
  NO_HEALTH_PROBLEM_TYPE,
} from "../api/problem.ts"
import type { Phrase } from "../phrase.ts"

// The i18next function, as this file calls it. Since i18next 27, its type takes the options as a
// separate form of the call, not as an optional parameter, so this type has one form for each.
export type Translate = {
  (key: string): string
  (key: string, options: Record<string, unknown>): string
}

export type Message = { title: string; detail?: string }

// The statuses that have a message of their own in common.json.
const KNOWN_STATUSES = new Set([400, 401, 403, 404, 409, 429, 500, 503])

// The problems that the console makes itself. Their titles are not words
// of the server, so each one has a message in common.json. A Map, and not an
// object, so a type such as "toString" finds nothing.
const CONSOLE_PROBLEMS = new Map<string, string>([
  [NETWORK_PROBLEM_TYPE, "problem.network"],
  [BAD_BODY_PROBLEM_TYPE, "problem.badBody"],
  [UNKNOWN_ROLE_PROBLEM_TYPE, "problem.unknownRole"],
  [NO_HEALTH_PROBLEM_TYPE, "problem.noHealth"],
  [SUPERSEDED_PROBLEM_TYPE, "problem.superseded"],
  [COMMAND_REFUSED_PROBLEM_TYPE, "problem.commandRefused"],
  [TOKEN_UNKNOWN_PROBLEM_TYPE, "problem.tokenUnknown"],
  [LOGOUT_UNKNOWN_PROBLEM_TYPE, "problem.logoutUnknown"],
  [COOKIE_UNKNOWN_PROBLEM_TYPE, "problem.cookieUnknown"],
])

// A problem document of the server gives its title and detail as they are.
// A problem of the console gives its own message and keeps the detail. The
// title of a problem of the type about:blank is only the status text of
// HTTP, so it gives the message for its status, as a problem without a title
// does. Both keep the detail of the server.
export function problemMessage(problem: Problem, t: Translate): Message {
  const consoleKey = CONSOLE_PROBLEMS.get(problem.type)
  if (consoleKey) return withDetail(t(consoleKey), problem.detail)
  if (problem.title && problem.type !== "about:blank") return withDetail(problem.title, problem.detail)
  return withDetail(statusMessage(problem.status, t), problem.detail)
}

// The problem as one line, such as under a field: its detail, or its title
// when it has no detail.
export function problemText(problem: Problem, t: Translate): string {
  const { title, detail } = problemMessage(problem, t)
  return detail ?? title
}

// The grants that the console has words for. Another grant, from a newer
// server, gets the words of `other` with its own name.
const GRANTS = new Set(["private", "proxied", "proxy"])

// One line for each list of a needs-admin: the list, and the reach that only
// an admin gives it, in plain words. A problem with no lists gives none.
export function grantPhrases(problem: Pick<Problem, "sources">): Phrase[] {
  return (problem.sources ?? []).map(({ id, grant }) => ({
    key: `problem.grants.${GRANTS.has(grant) ? grant : "other"}`,
    values: { id, grant },
  }))
}

function statusMessage(status: number, t: Translate): string {
  if (KNOWN_STATUSES.has(status)) return t(`problem.status.${status}`)
  return t("problem.status.other", { status })
}

function withDetail(title: string, detail: string | undefined): Message {
  return detail ? { title, detail } : { title }
}
