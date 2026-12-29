// The session routes: read the session back, log in, set up the first
// administrator, and log out. Tests give their own fetch as the last
// parameter.
import type { QueryClient } from "@tanstack/query-core"

import { latest } from "../latest.ts"
import * as session from "../session/store.ts"
import type { Identity, Role, Session } from "../session/store.ts"
import { tell } from "../session/tabs.ts"
import { startWork } from "../session/work.ts"
import { forgetWrongCodes, keepWrongCodes, keptWrongCodes } from "../session/wrong-codes.ts"
import { call, isRenewing, renewed, type Result } from "./client.ts"
import * as sdk from "./gen/sdk.gen.ts"
import { keys } from "./keys.ts"
import { ENDS_SESSION, STARTS_SESSION } from "./query-client.ts"
import { secretChange } from "./secret-change.ts"
import {
  BAD_BODY_PROBLEM_TYPE,
  consoleProblem,
  COOKIE_UNKNOWN_PROBLEM_TYPE,
  endsSession,
  FORGERY_TOKEN_PROBLEM_TYPE,
  LOGOUT_UNKNOWN_PROBLEM_TYPE,
  NETWORK_PROBLEM_TYPE,
  type Problem,
  SUPERSEDED_PROBLEM_TYPE,
  UNKNOWN_ROLE_PROBLEM_TYPE,
} from "./problem.ts"
import type * as Gen from "./gen/types.gen.ts"

export type Login = Gen.Login

const ROLES: readonly string[] = ["admin", "operator", "viewer", "limited"] satisfies Role[]

function isRole(role: string): role is Role {
  return ROLES.includes(role)
}

// Login and setup share one series. The user can send a login, go to setup
// and back, and send another. Only the answer to the newest request counts.
// An older answer gives a superseded problem and does not touch the store.
const sessionCalls = latest()

// At most one login or setup runs. The browser applies the cookie of any
// answer that it gets, and a check after the answer cannot undo that. So a
// newer login or setup stops the older request before its answer comes.
let running: AbortController | null = null

// The logout that runs, so a second click gets the same answer.
let leaving: { promise: Promise<Result<undefined>>; controller: AbortController } | null = null

// The document of the server names the cookie as a header of the read and
// of the logout, and the forgery token as a header of the logout. The
// browser sends the cookie, and the interceptor of client.ts sets the token.
// So a route function sets neither.
const SET_ELSEWHERE = {} as { cookie: string; "x-csrf-token": string }

// A 401 to the read, the login or setup means no session or wrong words, not
// an ended session.
const IGNORE_UNAUTHORIZED = { ignoreUnauthorized: true }

const SUPERSEDED: Result<never> = {
  ok: false,
  problem: consoleProblem(SUPERSEDED_PROBLEM_TYPE, "a newer login or setup started"),
}

// Starts a login or setup. It stops the older one, and also a logout that
// still runs: the answer to a logout removes the cookie, and it must not
// remove the cookie of the new login. It also ends the session in the store,
// with the reason "start". The user can go Back to the login page while
// logged in. The answer to the new login replaces the cookie, even when the
// login fails later or stops. So the old forgery token is of no use after
// that, and the store must not keep it.
function startSessionCall(): { isNewest: () => boolean; signal: AbortSignal } {
  running?.abort()
  leaving?.controller.abort()
  session.clear(undefined, "start")
  running = new AbortController()
  return { isNewest: sessionCalls.start(), signal: running.signal }
}

// Stops the running login or setup. The form calls it when its page closes.
export function stopSessionCalls(): void {
  running?.abort()
  running = null
  sessionCalls.stop()
}

// How long the read of the session waits for the server. After that, the
// dashboard shows the failure and offers to read again, and not a blank page.
const READ_DEADLINE_MS = 10_000

// GET /api/session, once when the page loads, as the query
// ["session"] of the cache. The cookie outlives the page, so the server knows
// the session after a reload or in a new tab. The answer fills the store as a
// login does. A network failure, a read past the deadline and a server error
// (5xx) make the state "unreachable": the session can still be open, so the
// login page does not open. Any other refusal, a 401 included, leaves the
// store empty with the reason "start": the server knows no session for this
// browser, or is older than the route. A login or setup that starts while the
// read runs changes the generation, and the answer of the read then changes
// nothing. With a session in the store, nothing is read. A second call while
// the read runs joins it, so it sends no request. It never throws: a query
// that the cache cancels changes nothing.
export async function readSession(
  client: QueryClient,
  send?: typeof fetch,
  deadline = READ_DEADLINE_MS,
): Promise<void> {
  if (session.get() !== null) return
  // send and deadline are the fetch and the deadline of a test. They do not
  // change what the read means, so they stay out of the key.
  await client
    .query({
      queryKey: keys.session,
      // The query keeps what the read found, and never the session itself: the
      // store holds the forgery token.
      queryFn: async ({ signal }) => {
        await readBack(send, signal, deadline)
        return session.state().kind
      },
      staleTime: 0,
    })
    .catch(() => undefined)
}

// Reads the session after session.restart. A read from before asked for another session, so it stops first.
export async function readSessionAnew(client: QueryClient, send?: typeof fetch): Promise<void> {
  await client.cancelQueries({ queryKey: keys.session, exact: true })
  await readSession(client, send)
}

// The cache gives cancel, the signal of the query. A read that the cache
// cancelled changes nothing in the store. A read past the deadline is
// unreachable.
async function readBack(send: typeof fetch | undefined, cancel: AbortSignal, deadline: number): Promise<void> {
  session.beginRead()
  const generation = session.generation()
  const signal = AbortSignal.any([cancel, AbortSignal.timeout(deadline)])
  const answer = await call(sdk.readSession({ headers: SET_ELSEWHERE, signal, fetch: send, meta: IGNORE_UNAUTHORIZED }))
  if (cancel.aborted || session.generation() !== generation) return
  if (!answer.ok && notReached(answer.problem)) {
    session.unreachable(generation, answer.problem)
    return
  }
  const identity = answer.ok ? toIdentity(answer.data) : answer
  if (!answer.ok || !identity.ok) {
    forgetWrongCodes()
    session.clear(generation, "start")
    return
  }
  const wrongCodesBefore = keptWrongCodes(identity.data.id)
  session.set({
    ...toSession(identity.data, answer.data),
    ...(wrongCodesBefore === undefined ? {} : { wrongCodesBefore }),
  })
}

// The refusals that a second read of the session did not explain: it gave the same rights. The same
// refusal then says nothing new, so a poll that the server refuses each time reads the session once.
// Other rights, or another session, start the list again.
const explained = { generation: -1, refusals: new Set<string>() }

// The second read that runs, with its generation, so the refusals of one poll share it.
let rereading: { generation: number; done: Promise<unknown> } | null = null

// The reads of the rights share one series, so an answer from before a change never replaces a newer one.
const rightsReads = latest()

// Reads the session again after the server refused a request for a right that the account does not have,
// because an admin can have changed the rights. The store then holds the new rights, and the pages and
// the parts that they do not give go away. The session goes on, with its generation. A read that fails
// changes nothing, and the next refusal reads again. A 401 ends the session, as for any call. refusal
// names the request that was refused (setForbiddenHandler). It is null for a session that has to turn a second
// factor on first. The setting of the server decides that, and it can change back and forth with the same
// rights, so each such refusal reads.
export async function readRightsAgain(
  sentUnder: number,
  refusal: string | null,
  send?: typeof fetch,
  deadline = READ_DEADLINE_MS,
): Promise<void> {
  const generation = session.generation()
  // A late answer to a call of an older session says nothing about this one.
  if (sentUnder !== generation || session.get() === null) return
  if (explained.generation !== generation) {
    explained.generation = generation
    explained.refusals.clear()
  }
  if (refusal !== null) {
    if (explained.refusals.has(refusal)) return
    explained.refusals.add(refusal)
  }
  if (rereading?.generation !== generation) {
    const mine = { generation, done: rereadRights(generation, send, deadline) }
    rereading = mine
    void mine.done.finally(() => {
      if (rereading === mine) rereading = null
    })
  }
  await rereading.done
}

// What a second read of the session found.
// - read: the store holds what the server says now.
// - failed: no answer, a refusal, or an answer that a newer read replaced. The store did not change.
// - ended: the session is over.
export type SessionRead = "read" | "failed" | "ended"

// Reads the session again after a change of the user that can touch the own rights, such as one of a group
// that the user is in, or the second factor. The store then holds the new facts. With no session, it reads
// nothing.
export function readOwnRights(send?: typeof fetch, deadline = READ_DEADLINE_MS): Promise<SessionRead> {
  return session.get() === null ? Promise.resolve("ended") : rereadRights(session.generation(), send, deadline)
}

// Reads the session again to learn whether another tab changed it. "changed" says that the cookie opens another
// session than the one of the store, which stays as it is. isWhole looks at the second factor too. The other
// answers are those of readOwnRights, but an answer that a newer read or a newer session overtook is no failure.
export function lookAtSession(isWhole: boolean, send?: typeof fetch): Promise<SessionRead | "changed"> {
  const look = (held: Session, next: Session) => isOtherSession(held, next) || (isWhole && isOtherFactor(held, next))
  return rereadRights(session.generation(), send, READ_DEADLINE_MS, look)
}

const isOtherSession = (held: Session, next: Session) =>
  next.identity.id !== held.identity.id ||
  (next.csrf !== undefined && held.csrf !== undefined && next.csrf !== held.csrf)

// The factor went, or it has more recovery codes than before. A login takes codes away, and never adds one. A
// factor that came has another forgery token.
function isOtherFactor(held: Session, next: Session): boolean {
  const { recoveryCodesLeft: before } = held
  const { recoveryCodesLeft: left } = next
  if (before === undefined) return false
  return left === undefined || left > before
}

async function rereadRights(generation: number, send: typeof fetch | undefined, deadline: number): Promise<SessionRead>
async function rereadRights(
  generation: number,
  send: typeof fetch | undefined,
  deadline: number,
  isChanged: (held: Session, next: Session) => boolean,
): Promise<SessionRead | "changed">
async function rereadRights(
  generation: number,
  send: typeof fetch | undefined,
  deadline: number,
  isChanged?: (held: Session, next: Session) => boolean,
): Promise<SessionRead | "changed"> {
  const isNewest = rightsReads.start()
  const signal = AbortSignal.timeout(deadline)
  const answer = await call(sdk.readSession({ headers: SET_ELSEWHERE, signal, fetch: send }))
  const held = session.get()
  if (held === null) return "ended"
  if (session.generation() !== generation) return isChanged === undefined ? "failed" : "read"
  const identity = answer.ok ? toIdentity(answer.data) : answer
  if (answer.ok && identity.ok && isChanged?.(held, toSession(identity.data, answer.data))) return "changed"
  // A newer read can fail too, so a look that got no session does not count as an answer.
  if (!isNewest()) return isChanged !== undefined && identity.ok ? "read" : "failed"
  if (!answer.ok || !identity.ok) {
    explained.refusals.clear()
    return !answer.ok && endsSession(answer.problem) ? "ended" : "failed"
  }
  // A login in another tab replaced the cookie, so this session is over.
  if (identity.data.id !== held.identity.id) {
    session.clear(generation)
    return "ended"
  }
  // Only the answer of a login counts the wrong codes, so the count of before stays.
  const { wrongCodesBefore } = held
  const next = {
    ...toSession(identity.data, answer.data),
    ...(wrongCodesBefore === undefined ? {} : { wrongCodesBefore }),
  }
  if (JSON.stringify(next) === JSON.stringify(held)) return "read"
  if (JSON.stringify([next.identity, next.rights]) !== JSON.stringify([held.identity, held.rights])) {
    explained.refusals.clear()
  }
  // Another forgery token for the same account comes with another cookie, such as the one of a second factor
  // that went on while its answer got lost. A request with the old ones is then one of an older session.
  const renewsSession = next.csrf !== undefined && held.csrf !== undefined && next.csrf !== held.csrf
  if (renewsSession) session.renew(generation, next)
  else session.refresh(generation, next)
  return "read"
}

function notReached(problem: Problem): boolean {
  return problem.type === NETWORK_PROBLEM_TYPE || problem.status >= 500
}

// How long a login waits for the server. The server ends each request after 35 seconds, so an answer
// that did not come by then is lost.
export const LOGIN_DEADLINE_MS = 40_000

// POST /api/session. The server sets the cookie, and the console keeps the
// identity, the forgery token and the end of the session in the store. A
// login past the deadline ends like one that did not reach the server.
export async function logIn(
  login: Gen.Login,
  send?: typeof fetch,
  deadline = LOGIN_DEADLINE_MS,
): Promise<Result<Identity>> {
  const { isNewest, signal: stopped } = startSessionCall()
  const signal = AbortSignal.any([stopped, AbortSignal.timeout(deadline)])
  const answer = await call(sdk.logIn({ body: login, signal, fetch: send, meta: IGNORE_UNAUTHORIZED }))
  // The browser took the cookie, also where this answer is of no use here.
  if (answer.ok) tell("login", endOf(answer.data))
  if (!isNewest()) return SUPERSEDED
  if (!answer.ok) return answer
  const identity = toIdentity(answer.data)
  if (!identity.ok) return identity
  // How many wrong codes came with the right password before this login.
  const { wrong_codes_before: wrong } = answer.data as Record<string, unknown>
  const wrongCodesBefore = typeof wrong === "number" && wrong > 0 ? wrong : undefined
  if (wrongCodesBefore === undefined) forgetWrongCodes()
  else keepWrongCodes(identity.data.id, wrongCodesBefore)
  session.set({
    ...toSession(identity.data, answer.data),
    ...(wrongCodesBefore === undefined ? {} : { wrongCodesBefore }),
  })
  return identity
}

function endOf(answer: unknown): number | undefined {
  const { expires_at: end } = (answer ?? {}) as Record<string, unknown>
  return typeof end === "number" ? end : undefined
}

// The session of an identity that the server answered. The rights, the forgery token, the
// end and the facts of the second factor are optional, and a value of another type counts as absent.
function toSession(identity: Identity, answer: unknown): Session {
  const {
    csrf,
    expires_at: expiresAt,
    rights,
    must_enroll: mustEnroll,
    second_factor_since: secondFactorSince,
    recovery_codes_left: recoveryCodesLeft,
  } = answer as Record<string, unknown>
  return {
    identity,
    ...(isRights(rights) ? { rights: toRights(rights) } : {}),
    ...(mustEnroll === true ? { mustEnroll } : {}),
    csrf: typeof csrf === "string" ? csrf : undefined,
    ...(typeof expiresAt === "number" ? { expiresAt } : {}),
    ...(typeof secondFactorSince === "number" ? { secondFactorSince } : {}),
    ...(typeof recoveryCodesLeft === "number" ? { recoveryCodesLeft } : {}),
  }
}

type RightsAnswer = { admin: boolean; sections: unknown[]; zones?: unknown }

function isRights(rights: unknown): rights is RightsAnswer {
  if (typeof rights !== "object" || rights === null) return false
  const { admin, sections } = rights as Record<string, unknown>
  return typeof admin === "boolean" && Array.isArray(sections)
}

// The rights with each entry that has its two words. An entry of another shape gives nothing.
function toRights({ admin, sections, zones }: RightsAnswer): session.Rights {
  return {
    admin,
    sections: sections.flatMap((right) => {
      const { section, level } = (right ?? {}) as Record<string, unknown>
      return typeof section === "string" && typeof level === "string" ? [{ section, level }] : []
    }),
    zones: (Array.isArray(zones) ? (zones as unknown[]) : []).flatMap((right) => {
      const { zone, level } = (right ?? {}) as Record<string, unknown>
      return typeof zone === "string" && typeof level === "string" ? [{ zone, level }] : []
    }),
  }
}

// POST /api/setup. The server answers the identity of the new administrator,
// but sets no cookie and sends no forgery token. So the store stays empty,
// and the user logs in next.
export async function setUp(setup: Gen.Setup, send?: typeof fetch): Promise<Result<Identity>> {
  const { isNewest, signal } = startSessionCall()
  const answer = await call(sdk.setup({ body: setup, signal, fetch: send, meta: IGNORE_UNAUTHORIZED }))
  if (!isNewest()) return SUPERSEDED
  if (!answer.ok) return answer
  return toIdentity(answer.data)
}

// DELETE /api/session. Only one logout runs: a second call while one runs
// gets the same answer and sends no request.
export function logOut(send?: typeof fetch): Promise<Result<undefined>> {
  if (leaving) return leaving.promise
  const controller = new AbortController()
  const entry = {
    controller,
    promise: endSession(controller.signal, send).finally(() => {
      if (leaving === entry) leaving = null
    }),
  }
  leaving = entry
  return entry.promise
}

// The interceptor of the client sends the forgery token. The store is cleared when
// the server ends the session, or answers 401 because the session ended
// before. A request that renews the session goes first, because its answer brings another cookie. On a 403
// that refuses the forgery token, the browser has another cookie than this page knows. The console then reads
// whose it is: the logout goes out once more with its token, and a cookie of another account stays. If the
// console cannot learn that, the logout did not work, and it says so. On any other
// refusal, the store stays. While the request runs, the
// store marks the logout. So a clear in that time ends the session with the
// reason "logout", and the dashboard opens the login page with no next. A newer login stops
// the request, and the answer gives a superseded problem and touches nothing. Any other answer acts on the
// session of that moment, because another read can renew the session while the logout runs.
async function endSession(signal: AbortSignal, send?: typeof fetch): Promise<Result<undefined>> {
  const work = startWork()
  const account = session.get()?.identity.id
  let ends = session.get()?.expiresAt
  session.beginLogout()
  if (isRenewing()) await renewed()
  if (signal.aborted) return SUPERSEDED
  // The end of the session is the matter of this function, so the handler of a 401 does not run.
  const leave = (csrf?: string) =>
    call(
      sdk.logOut({
        headers: csrf === undefined ? SET_ELSEWHERE : { ...SET_ELSEWHERE, "x-csrf-token": csrf },
        signal,
        fetch: send,
        meta: IGNORE_UNAUTHORIZED,
      }),
    )
  // The session can end while the logout waits, or another person can log in in another tab. The browser can then
  // have a newer cookie, so the logout looks whose it is.
  let answer: Result<unknown> | null = session.get() !== null && work.isHere() ? await leave() : null
  let isGone = false
  if (answer === null || (!answer.ok && answer.problem.type === FORGERY_TOKEN_PROBLEM_TYPE)) {
    const found = await cookieToken(account, signal, send)
    if (found === "none") {
      isGone = true
      answer = { ok: true, data: undefined, etag: undefined }
    } else if (found === "unknown") answer = LOGOUT_UNKNOWN
    else {
      ends = found.ends
      answer = await leave(found.csrf)
      if (!answer.ok && answer.problem.type === FORGERY_TOKEN_PROBLEM_TYPE) answer = LOGOUT_UNKNOWN
    }
  }
  if (signal.aborted) return SUPERSEDED
  if (answer.ok || answer.problem.status === 401) {
    tell(answer.ok && !isGone ? "logout" : "ended", ends)
    if (session.get()?.identity.id === account) session.clear()
    return { ok: true, data: undefined, etag: undefined }
  }
  session.cancelLogout()
  return answer === LOGOUT_UNKNOWN && session.get() === null ? COOKIE_UNKNOWN : answer
}

const LOGOUT_UNKNOWN: Result<never> = {
  ok: false,
  problem: consoleProblem(LOGOUT_UNKNOWN_PROBLEM_TYPE, "the server did not say whose session the cookie opens"),
}

// The same after the end of the session: the login page has no "Log out".
const COOKIE_UNKNOWN: Result<never> = {
  ok: false,
  problem: consoleProblem(COOKIE_UNKNOWN_PROBLEM_TYPE, "the server did not say whose session the cookie opens"),
}

// The forgery token of the session that the cookie of the browser opens. "none" where it opens no session of
// this account, and "unknown" where the server does not say.
async function cookieToken(
  account: string | undefined,
  stopped: AbortSignal,
  send: typeof fetch | undefined,
): Promise<{ csrf: string; ends?: number } | "none" | "unknown"> {
  const signal = AbortSignal.any([stopped, AbortSignal.timeout(READ_DEADLINE_MS)])
  const answer = await call(sdk.readSession({ headers: SET_ELSEWHERE, signal, fetch: send, meta: IGNORE_UNAUTHORIZED }))
  if (!answer.ok) return endsSession(answer.problem) ? "none" : "unknown"
  const { id, csrf } = (answer.data ?? {}) as Record<string, unknown>
  if (typeof id !== "string") return "unknown"
  if (id !== account) return "none"
  return typeof csrf === "string" ? { csrf, ends: endOf(answer.data) } : "unknown"
}

// Ends the session in the store after a 401 or a refused forgery token, for the handler of client.ts, and tells
// the other tabs. A late answer to an older session does neither.
export function endRefused(sentUnder: number): void {
  const held = session.get()
  session.clear(sentUnder)
  if (held !== null && session.get() === null) tell("ended", held.expiresAt)
}

// Checks the shape of the answer. The body can be empty or null, or have no
// id, user or role. Each of those is a problem, and never reaches the store.
function toIdentity(answer: unknown): Result<Identity> {
  if (typeof answer !== "object" || answer === null) {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer has no identity") }
  }
  const { id, user, role } = answer as Record<string, unknown>
  if (typeof id !== "string" || typeof user !== "string" || typeof role !== "string") {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the identity needs an id, a user and a role") }
  }
  if (!isRole(role)) {
    return { ok: false, problem: consoleProblem(UNKNOWN_ROLE_PROBLEM_TYPE, `the server named the role "${role}"`) }
  }
  return { ok: true, data: { id, user, role }, etag: undefined }
}

// The login, the setup and the log out as changes of the cache of queries. They fill or
// clear the store, which stays the source of the identity and the forgery token. They mark no
// answer: the end of a session drops the answers (end-session.ts). The variables of a login and a
// setup hold a password, so those two leave the cache as they settle.
export function logInChange(send?: typeof fetch) {
  return secretChange({ mutationFn: (login: Gen.Login) => logIn(login, send), meta: STARTS_SESSION })
}

export function setUpChange(send?: typeof fetch) {
  return secretChange({ mutationFn: (setup: Gen.Setup) => setUp(setup, send), meta: STARTS_SESSION })
}

export function logOutChange(send?: typeof fetch) {
  return { mutationFn: () => logOut(send), gcTime: 0, meta: ENDS_SESSION }
}
