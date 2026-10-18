// Turns a Problem into words for the screen. The i18next function comes in
// as a parameter, so a test gives a stub and Node never loads i18next.
import { NETWORK_PROBLEM_TYPE } from "../api/client.ts"
import type { Problem } from "../api/problem.ts"
import { UNKNOWN_ROLE_PROBLEM_TYPE } from "../api/session.ts"

export type Translate = (key: string, options?: Record<string, unknown>) => string

export type Message = { title: string; detail?: string }

// The statuses that have a message of their own in common.json.
const KNOWN_STATUSES = new Set([400, 401, 403, 404, 409, 429, 500, 503])

// The problems that the console makes itself. Their titles are not words
// of the server, so each one has a message in common.json.
const CONSOLE_PROBLEMS: Record<string, string> = {
  [NETWORK_PROBLEM_TYPE]: "problem.network",
  [UNKNOWN_ROLE_PROBLEM_TYPE]: "problem.unknownRole",
}

// A problem document of the server gives its title and detail as they are.
// A problem of the console gives its own message and keeps the detail. A
// body that was not a problem document has only the status text of HTTP as
// its title, so it gives the message for its status, as a problem without a
// title does.
export function problemMessage(problem: Problem, t: Translate): Message {
  const consoleKey = CONSOLE_PROBLEMS[problem.type]
  if (consoleKey) return withDetail(t(consoleKey), problem.detail)
  if (problem.title && problem.type !== "about:blank") return withDetail(problem.title, problem.detail)
  return { title: statusMessage(problem.status, t) }
}

function statusMessage(status: number, t: Translate): string {
  if (KNOWN_STATUSES.has(status)) return t(`problem.status.${status}`)
  return t("problem.status.other", { status })
}

function withDetail(title: string, detail: string | undefined): Message {
  return detail ? { title, detail } : { title }
}
