// The rows of the sessions, for Your account and for the Accounts page. The address and the text of
// the browser come from whoever logged in, so they are data and prove nothing. This file gives keys
// of common.json and no English, but for the names of browsers and systems.
import type { AccountRow } from "../../lib/api/accounts.ts"
import type { SessionRow } from "../../lib/api/sessions.ts"
import { formatDayClock } from "../../lib/format.ts"
import { SECOND_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"

// One session. `agent` is the whole text of the browser, which the panel shows. `account` is the name
// of the account, or its id when the accounts do not hold it.
export type SessionViewRow = {
  id: string
  accountId: string
  account: string
  address: Phrase | string
  browser: Phrase | string
  agent: string | null
  loggedIn: string
  lastUsed: Phrase | string
  ends: string
  current: boolean
}

// The first mark that a text holds names it. A browser that is made from another one names both, such
// as Edge, which also says Chrome and Safari, so the more special one comes first.
const BROWSERS: readonly (readonly [mark: string, name: string])[] = [
  ["Edg/", "Edge"],
  ["EdgA/", "Edge"],
  ["EdgiOS/", "Edge"],
  ["OPR/", "Opera"],
  ["SamsungBrowser/", "Samsung Internet"],
  ["Firefox/", "Firefox"],
  ["FxiOS/", "Firefox"],
  ["CriOS/", "Chrome"],
  ["Chrome/", "Chrome"],
  ["Safari/", "Safari"],
]
const SYSTEMS: readonly (readonly [mark: string, name: string])[] = [
  ["iPhone", "iPhone"],
  ["iPad", "iPad"],
  ["Android", "Android"],
  ["CrOS", "ChromeOS"],
  ["Windows", "Windows"],
  ["Mac OS X", "macOS"],
  ["Linux", "Linux"],
]

const nameIn = (marks: typeof BROWSERS, text: string) => marks.find(([mark]) => text.includes(mark))?.[1]

// A short name of the browser, such as "Firefox on Linux". A text that names no known browser on a
// known system, such as the one of a script, shows as it is.
export function browserName(agent: string | null | undefined): Phrase | string {
  if (agent == null || agent.trim() === "") return { key: "sessions.unknown", values: {} }
  const browser = nameIn(BROWSERS, agent)
  const system = nameIn(SYSTEMS, agent)
  if (browser === undefined || system === undefined) return agent
  return { key: "sessions.browserOn", values: { browser, system } }
}

// A login over the socket has the number of a user of the machine in place of an address.
function addressOf(client: string | null | undefined): Phrase | string {
  if (client == null || client === "") return { key: "sessions.unknown", values: {} }
  return client.startsWith("uid:") ? { key: "sessions.machine", values: {} } : client
}

// The rows in the order of the server, which is newest first.
export function sessionRows(sessions: readonly SessionRow[], accounts: readonly AccountRow[]): SessionViewRow[] {
  const names = new Map(accounts.map((account) => [account.id, account.name]))
  return sessions.map((session) => ({
    id: session.id,
    accountId: session.account,
    account: names.get(session.account) ?? session.account,
    address: addressOf(session.client),
    browser: browserName(session.agent),
    agent: session.agent ?? null,
    loggedIn: formatDayClock(session.created_at * SECOND_MS),
    lastUsed:
      session.last_used_at == null
        ? { key: "sessions.notUsed", values: {} }
        : formatDayClock(session.last_used_at * SECOND_MS),
    ends: formatDayClock(session.expires_at * SECOND_MS),
    current: session.current,
  }))
}
