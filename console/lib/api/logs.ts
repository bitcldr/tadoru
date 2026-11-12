// GET /api/logs: the recent lines of the server log, from the ring of the server, for an operator
// or an administrator. The server filters the lines by level and by time, and walks them with the
// cursors `before` and `after` (docs/07-parity/05-server-log.md). Tests give their own fetch as
// the last parameter.
import { call, type Result } from "./client.ts"
import { logs } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type LogAnswer = Gen.LogPage
export type LogLine = Gen.LogLine
export type LogLevel = Gen.LogLevel

// Each part is optional, and the read leaves out each part that it does not get. `level` is the
// quietest level to give, `info` on the server by default. `since` and `until` are seconds since
// 1970, and `until` leaves its own second out.
export type LogFilter = {
  level?: LogLevel
  since?: number
  until?: number
  limit?: number
}

// `before` reads a page of the past, newest first, and `after` reads the lines since a poll,
// oldest first. The server refuses both at once with a 400, so the type takes one of them at most.
export type LogAsk = LogFilter & ({ before?: string; after?: never } | { after?: string; before?: never })

export function readLogs(
  { level, since, until, before, after, limit }: LogAsk,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<LogAnswer>> {
  return call(logs({ query: { level, since, until, before, after, limit }, signal, fetch: send }))
}
