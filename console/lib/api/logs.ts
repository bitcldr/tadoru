// GET /api/logs: the recent lines of the server log, from the ring of the server, for an operator
// or an administrator. The server filters the lines by level, by time, by text and by source, and
// walks them with the cursors `before` and `after`. Tests give their own fetch as
// the last parameter.
import { call, type Result } from "./client.ts"
import { logs } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type LogAnswer = Gen.LogPage
export type LogLine = Gen.LogLine
export type LogLevel = Gen.LogLevel

// Each part is optional, and the read leaves out each part that it does not get. `level` is the
// quietest level to give, `info` on the server by default. `since` and `until` are seconds since
// 1970, and `until` leaves its own second out. `text` keeps the lines that hold it, with the letters
// A to Z in either case. `source` keeps the lines of a target and of the targets under it at `::`.
export type LogFilter = {
  level?: LogLevel
  since?: number
  until?: number
  limit?: number
  text?: string
  source?: string
}

// `before` reads a page of the past, newest first, and `after` reads the lines since a poll,
// oldest first. The server refuses both at once with a 400, so the type takes one of them at most.
export type LogAsk = LogFilter & ({ before?: string; after?: never } | { after?: string; before?: never })

export function readLogs(
  { level, since, until, before, after, limit, text, source }: LogAsk,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<LogAnswer>> {
  return call(logs({ query: { level, since, until, before, after, limit, text, source }, signal, fetch: send }))
}
