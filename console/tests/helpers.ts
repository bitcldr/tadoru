// Helpers that more than one test file uses.
import { readdirSync } from "node:fs"
import { join } from "node:path"

export type Call = { url: string; init: RequestInit }

// A stub of fetch that keeps each call and gives back one answer.
export function stubFetch(answer: () => Response): { calls: Call[]; send: typeof fetch } {
  const calls: Call[] = []
  const send = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    calls.push({ url: String(input), init })
    return answer()
  }
  return { calls, send: send as typeof fetch }
}

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  })
}

// The folder of the repository.
export const ROOT = join(import.meta.dirname, "..")

// Folders that hold no source code of the console.
const SKIPPED = new Set(["node_modules", ".git", ".next", "out", "dist", "tests", "docs", "manual", "public"])

// Every source file of the console under the folder, for the tests that scan
// the code for a hard rule.
export function sourceFiles(folder: string = ROOT): string[] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) return SKIPPED.has(entry.name) ? [] : sourceFiles(path)
    return /\.(ts|tsx|mts|js|mjs)$/.test(entry.name) ? [path] : []
  })
}

// A stub of fetch that answers only when the test calls answer. It keeps the
// options of each call, so a test can read the abort signal.
export function heldFetch(): { calls: Call[]; send: typeof fetch; answer: (response: Response) => void } {
  const calls: Call[] = []
  let answer: (response: Response) => void = () => {}
  const held = new Promise<Response>((resolve) => {
    answer = resolve
  })
  const send = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    calls.push({ url: String(input), init })
    return held
  }
  return { calls, send: send as typeof fetch, answer }
}
