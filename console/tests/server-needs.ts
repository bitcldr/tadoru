// What each read of the API needs, from the table of the server (ROUTES of crates/api/src/guard.rs), so
// a rendered test can play a server that refuses what the real one refuses.
import { readFileSync } from "node:fs"
import { join } from "node:path"

import { can, canSomeZone, type Level, type Section } from "../lib/session/rights.ts"
import { isAdmin, type Session } from "../lib/session/store.ts"
import { problem, ROOT } from "./helpers.ts"

type Read = { path: RegExp; need: string; section: string }

const SECTIONS: Record<string, Section> = {
  Zones: "zones",
  Blocking: "blocking",
  Clients: "clients",
  Resolver: "resolver",
  Node: "node",
  Cache: "cache",
  Queries: "queries",
  Logs: "logs",
  DnsClient: "dns_client",
  History: "history",
}

const source = readFileSync(join(ROOT, "..", "crates", "api", "src", "guard.rs"), "utf8")

export const READS: readonly Read[] = [
  ...source.matchAll(
    /\n {4}read\(\s*"(\/api[^"]*)",\s*Needs::(\w+)(?:\((?:Section|Level)::(\w+)\))?,\s*(?:true|false),?\s*\)/g,
  ),
].map(([, path = "", need = "", of = ""]) => ({
  path: new RegExp(`^${path.replaceAll(/\{[^}]+\}/g, "[^/]+")}$`),
  need,
  section: of,
}))

// Whether the server lets the account read the path. A read that the table does not name is a fault of
// the test.
export function serves(session: Session | null, path: string): boolean {
  const read = READS.find((each) => each.path.test(path))
  if (read === undefined) throw new Error(`the table of the server has no read ${path}`)
  if (read.need === "Open" || read.need === "Own") return true
  if (read.need === "Admin") return isAdmin(session)
  if (read.need === "Zones" || read.need === "Zone") return canSomeZone(session, "view")
  const section = SECTIONS[read.section]
  if (section === undefined) throw new Error(`the read ${path} names the section ${read.section}`)
  return can(session, section, read.need as Level)
}

export const forbidden = () => problem(403, { type: "/problems/forbidden", title: "That is not allowed", detail: "no" })
