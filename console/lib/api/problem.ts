// One failure of the API, as RFC 9457 describes it. This type follows the
// Problem schema of the server by hand, and does not use the generated type.
// The generated type needs a detail, and a body that is not a problem
// document has none.
export type Problem = {
  type: string
  title: string
  status: number
  detail?: string
  instance?: string
  setting?: string
  line?: number
  file?: string
  current_revision?: number
  // How many seconds to wait, from the header Retry-After and not from the body.
  retry_after?: number
  // A refusal of a dry run (POST /api/server/check and /api/node/check)
  // carries true where the save tries an owed result of a zone first. The
  // save can then answer otherwise.
  results_owed?: boolean
  // A refusal of a change of the records of a zone (POST
  // /api/zones/{id}/records) names the rule that it breaks, the command
  // that the answer names, and the line that caused it: its list, such as
  // `add`, its index in that list, in the order sent, and an excerpt.
  rule?: string
  command?: string
  list?: string
  index?: number
  excerpt?: string
  // A refusal of an upload of a list file (PUT
  // /api/blocking/sources/{id}/list). `source` names the other source of a
  // 409 list-shared, where a server sends it. `counts` of a 422
  // list-unusable is what the reader made of the list. The page reads each
  // count of it on its own (features/blocklists/upload.ts). `checksum` of a
  // 409 list-shrinks names the list, and the same upload with the query
  // `accept` set to it lands the smaller list.
  source?: string
  counts?: Readonly<Record<string, unknown>>
  checksum?: string
  // A 403 needs-admin of a change of blocking.toml or node.toml, of its
  // check or of a rollback names each list whose reach only an admin gives.
  sources?: readonly GrantedSource[]
  // A 409 catalog-in-use of a removal of a catalog zone names the ids of the
  // zones that name it in catalog or catalog_leaving.
  zones?: readonly string[]
  // A 409 tsig-key-in-use of a removal of a shared key names each setting of
  // the revision in force that names the key.
  used_by?: readonly KeyUse[]
  // A 409 catalog-moved of a release of a secondary catalog carries the plan
  // that waits now, or null where none waits.
  held?: HeldPlan | null
  // A refusal to turn on the signing of a name whose signing ended before
  // (PUT /api/zones/{id}/signing) names each earlier end.
  old_ds_ends?: OldDsEnds
}

// One list of a 403 needs-admin: its id, and the reach that the change gives
// it, which only an admin gives. The server names `private`, `proxied` and
// `proxy`, and a newer one can name another, so `grant` stays a string.
export type GrantedSource = { id: string; grant: string }

// One setting that names a shared key: the id of the zone whose zone.toml
// names it, or no zone for server.toml, and the setting as its file spells it.
export type KeyUse = { zone?: string; setting: string }

// The plan of a secondary catalog that waits for a release, as the read of
// its zone gives it (HeldRow of lib/api/zones.ts).
export type HeldPlan = {
  reason: string
  serial: number
  digest: string
  adds: number
  removes: number
  changes: number
  members: number
}

// One earlier end of the signing of a name: what ended it, `leave` or
// `delete`, and when, in seconds since 1970. A newer server can name another
// way, so `action` stays a string.
export type OldDsEnd = { action: string; at: number; command: string }

// The first ends, how many more there are, and the mark of all of them. The
// server gives the mark to an administrator alone.
export type OldDsEnds = { ends: readonly OldDsEnd[]; more: number; mark?: string }

const PROBLEM_CONTENT_TYPE = "application/problem+json"

// The types of the problems that the console makes itself. The server never
// sends them, so the feedback helpers can name the cause.
// - Network: the console cannot reach the server.
// - Bad body: the server answers a success, but the console cannot read its
//   body. The JSON is broken, or the connection drops in the middle of the
//   body.
//   The body can also be empty, or have no identity where the console needs
//   one.
// - Unknown role: the server names a role that the console does not know.
// - Superseded: a newer request of the same kind started before the answer
//   came, so the console drops the answer.
export const NETWORK_PROBLEM_TYPE = "console/network"
export const BAD_BODY_PROBLEM_TYPE = "console/bad-body"
export const UNKNOWN_ROLE_PROBLEM_TYPE = "console/unknown-role"
// The server answers that it lives and gives no report of its health, because the account has no right
// to read it.
export const NO_HEALTH_PROBLEM_TYPE = "console/no-health"
export const SUPERSEDED_PROBLEM_TYPE = "console/superseded"
// - Command refused: the history says that the server refused a write whose
//   outcome was not known at its answer. The detail is the reason of its row.
export const COMMAND_REFUSED_PROBLEM_TYPE = "console/command-refused"
// - Token unknown: a request for a new token has no answer that says whether the
//   server made it. The detail tells the user what to do.
export const TOKEN_UNKNOWN_PROBLEM_TYPE = "console/token-unknown"
// - Logout unknown: the browser can still have a session, and the console could not learn whether it has.
export const LOGOUT_UNKNOWN_PROBLEM_TYPE = "console/logout-unknown"
// - Cookie unknown: the same where the session of the page is over, so the page has no "Log out" any more.
export const COOKIE_UNKNOWN_PROBLEM_TYPE = "console/cookie-unknown"

// The server refuses a change with this type and the status 403 when the
// forgery token is missing or wrong. The console sends the token of its
// store. So this answer means that the cookie belongs to another session:
// a login in another tab replaced it. The console takes it as an ended
// session.
export const FORGERY_TOKEN_PROBLEM_TYPE = "/problems/forgery-token"

// The server refuses a cursor with this type and the status 400 when it did
// not write it, or when it belongs to another sort, such as after a restore of
// the query log. The query log then reads its first page again.
export const BAD_CURSOR_PROBLEM_TYPE = "/problems/bad-cursor"

// True when the problem means that the session of the store is over: a 401,
// or a 403 that refuses the forgery token.
export function endsSession(problem: Problem): boolean {
  return problem.status === 401 || (problem.status === 403 && problem.type === FORGERY_TOKEN_PROBLEM_TYPE)
}

// True when the change can have reached the store, because its answer got lost or does not read, or because the
// server failed.
export function isUnknown({ type, status }: Problem): boolean {
  return type === NETWORK_PROBLEM_TYPE || type === BAD_BODY_PROBLEM_TYPE || status >= 500
}

// The server refuses a request that the account has no right to with the first
// type, and a change that touches a part that the account cannot change with
// the second.
const NO_RIGHT_PROBLEM_TYPES: readonly string[] = ["/problems/forbidden", "/problems/not-permitted"]

// True when the problem means that the account does not have a right.
export function lacksRight(problem: Problem): boolean {
  return problem.status === 403 && NO_RIGHT_PROBLEM_TYPES.includes(problem.type)
}

// The server asks the account of the session for a second factor, and it has none. It refuses each request but
// the ones that turn it on, the read of the session and the logout.
export const ENROLLMENT_NEEDED_PROBLEM_TYPE = "/problems/enrollment-needed"

export function needsEnrollment(problem: Problem): boolean {
  return problem.status === 403 && problem.type === ENROLLMENT_NEEDED_PROBLEM_TYPE
}

export type ConsoleProblemType =
  | typeof NETWORK_PROBLEM_TYPE
  | typeof BAD_BODY_PROBLEM_TYPE
  | typeof UNKNOWN_ROLE_PROBLEM_TYPE
  | typeof NO_HEALTH_PROBLEM_TYPE
  | typeof SUPERSEDED_PROBLEM_TYPE
  | typeof COMMAND_REFUSED_PROBLEM_TYPE
  | typeof TOKEN_UNKNOWN_PROBLEM_TYPE
  | typeof LOGOUT_UNKNOWN_PROBLEM_TYPE
  | typeof COOKIE_UNKNOWN_PROBLEM_TYPE

const CONSOLE_TITLES: Record<ConsoleProblemType, string> = {
  [NETWORK_PROBLEM_TYPE]: "Network failure",
  [BAD_BODY_PROBLEM_TYPE]: "Unreadable answer",
  [UNKNOWN_ROLE_PROBLEM_TYPE]: "Unknown role",
  [NO_HEALTH_PROBLEM_TYPE]: "No report",
  [SUPERSEDED_PROBLEM_TYPE]: "Superseded",
  [COMMAND_REFUSED_PROBLEM_TYPE]: "Refused",
  [TOKEN_UNKNOWN_PROBLEM_TYPE]: "Unknown outcome",
  [LOGOUT_UNKNOWN_PROBLEM_TYPE]: "Unknown outcome",
  [COOKIE_UNKNOWN_PROBLEM_TYPE]: "Unknown outcome",
}

// A problem of the console. Its status is 0, so no caller takes it for a
// success.
export function consoleProblem(type: ConsoleProblemType, detail: string): Problem {
  return { type, title: CONSOLE_TITLES[type], status: 0, detail }
}

// Reads the body of a failed answer. A problem document comes back as it is.
// Any other body becomes a problem of the type about:blank with the HTTP
// status, so the caller always gets one shape.
export async function toProblem(response: Response): Promise<Problem> {
  return problemOf(isProblemDocument(response) ? await readJson(response) : undefined, response)
}

// The same rules for a body that the client of the SDK has parsed already.
export function problemOf(body: unknown, response: Response): Problem {
  const read = isProblemDocument(response) ? readProblem(body) : undefined
  const problem = read ?? { type: "about:blank", title: response.statusText, status: response.status }
  const wait = secondsToWait(response)
  return wait === undefined ? problem : { ...problem, retry_after: wait }
}

// The seconds of Retry-After. The server sends no date there, so a date gives none.
function secondsToWait(response: Response): number | undefined {
  const value = response.headers.get("retry-after")
  return value !== null && /^\d{1,9}$/.test(value) ? Number(value) : undefined
}

function isProblemDocument(response: Response): boolean {
  const contentType = response.headers.get("content-type") ?? ""
  return contentType.split(";")[0]?.trim().toLowerCase() === PROBLEM_CONTENT_TYPE
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return JSON.parse(await response.text())
  } catch {
    return undefined
  }
}

function readProblem(value: unknown): Problem | undefined {
  if (typeof value !== "object" || value === null) return undefined
  const fields = value as Record<string, unknown>
  const { type, title, status } = fields
  if (typeof type !== "string" || typeof title !== "string" || typeof status !== "number") {
    return undefined
  }
  const problem: Problem = { type, title, status }
  if (typeof fields.detail === "string") problem.detail = fields.detail
  if (typeof fields.instance === "string") problem.instance = fields.instance
  if (typeof fields.setting === "string") problem.setting = fields.setting
  if (typeof fields.line === "number") problem.line = fields.line
  if (typeof fields.file === "string") problem.file = fields.file
  if (typeof fields.current_revision === "number") problem.current_revision = fields.current_revision
  if (typeof fields.results_owed === "boolean") problem.results_owed = fields.results_owed
  if (typeof fields.rule === "string") problem.rule = fields.rule
  if (typeof fields.command === "string") problem.command = fields.command
  if (typeof fields.list === "string") problem.list = fields.list
  if (typeof fields.index === "number") problem.index = fields.index
  if (typeof fields.excerpt === "string") problem.excerpt = fields.excerpt
  if (typeof fields.source === "string") problem.source = fields.source
  if (typeof fields.checksum === "string") problem.checksum = fields.checksum
  const sources = grantedSources(fields.sources)
  if (sources.length > 0) problem.sources = sources
  // A list with an item that is not a string is no list of ids, so it goes whole.
  const { zones } = fields
  if (Array.isArray(zones) && zones.every((zone) => typeof zone === "string")) problem.zones = zones
  const uses = keyUses(fields.used_by)
  if (uses.length > 0) problem.used_by = uses
  const held = heldPlan(fields.held)
  if (held !== undefined) problem.held = held
  const ends = oldDsEnds(fields.old_ds_ends)
  if (ends !== undefined) problem.old_ds_ends = ends
  const { counts } = fields
  if (typeof counts === "object" && counts !== null && !Array.isArray(counts)) {
    problem.counts = counts as Record<string, unknown>
  }
  return problem
}

// The lists of a needs-admin, each with an id and a grant. A malformed item
// goes, so the screen never shows half a line.
function grantedSources(value: unknown): GrantedSource[] {
  if (!Array.isArray(value)) return []
  return value.flatMap((item: unknown) => {
    if (typeof item !== "object" || item === null) return []
    const { id, grant } = item as Record<string, unknown>
    return typeof id === "string" && typeof grant === "string" ? [{ id, grant }] : []
  })
}

// The settings of a tsig-key-in-use, each with a setting and a zone that is a
// string where it is there. A malformed item goes, as in grantedSources.
function keyUses(value: unknown): KeyUse[] {
  if (!Array.isArray(value)) return []
  return value.flatMap((item: unknown) => {
    if (typeof item !== "object" || item === null) return []
    const { setting, zone } = item as Record<string, unknown>
    if (typeof setting !== "string") return []
    if (zone === undefined) return [{ setting }]
    return typeof zone === "string" ? [{ zone, setting }] : []
  })
}

// The plan of a catalog-moved: null stays null, because it says that no plan
// waits. A plan with a part that is missing goes whole.
function heldPlan(value: unknown): HeldPlan | null | undefined {
  if (value === null) return null
  if (typeof value !== "object") return undefined
  const { reason, serial, digest, adds, removes, changes, members } = value as Record<string, unknown>
  if (typeof reason !== "string" || typeof digest !== "string") return undefined
  if (typeof serial !== "number" || typeof members !== "number") return undefined
  if (typeof adds !== "number" || typeof removes !== "number" || typeof changes !== "number") return undefined
  return { reason, serial, digest, adds, removes, changes, members }
}

const ENDS_MARK = /^[0-9a-f]{32}$/

// The earlier ends of a signing. A person answers for each one of them, so a
// part that does not read drops the whole, and the words of the server, which
// name the same ends, show in its place.
function oldDsEnds(value: unknown): OldDsEnds | undefined {
  if (typeof value !== "object" || value === null) return undefined
  const { ends, more, mark } = value as Record<string, unknown>
  if (!Array.isArray(ends) || ends.length === 0 || !isCount(more)) return undefined
  const read = ends.flatMap((item: unknown) => {
    if (typeof item !== "object" || item === null) return []
    const { action, at, command } = item as Record<string, unknown>
    if (typeof action !== "string" || !isCount(at) || typeof command !== "string") return []
    return [{ action, at, command }]
  })
  if (read.length !== ends.length) return undefined
  if (mark === undefined) return { ends: read, more }
  return typeof mark === "string" && ENDS_MARK.test(mark) ? { ends: read, more, mark } : undefined
}

const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0
