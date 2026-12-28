// The keys of the cache of queries, and what each change of the server does to them. Each key
// starts with the family of its routes, so a reader can see it, and a prefix matches a family.
// No React here: a test runs it in Node.
import type { InfiniteData, QueryClient, QueryFilters, QueryKey } from "@tanstack/query-core"

import * as session from "../session/store.ts"

export type SettingsFile = "server" | "node" | "blocking" | "clients"

export const keys = {
  openapi: ["openapi"],
  session: ["session"],
  setup: ["setup"],
  health: ["health"],
  info: ["info"],
  stats: ["stats"],
  hourly: (span: string) => ["stats", "hourly", span],
  latency: (span: string) => ["stats", "latency", span],
  top: (list: string, span: string) => ["stats", "top", list, span],
  topBlocked: (span: string) => ["stats", "top-blocked", span],
  upstreams: ["stats", "upstreams"],
  logDevices: (range: string) => ["stats", "top", "devices", "log", range],
  devicesSeen: ["stats", "top", "devices", "seen"],
  blocking: ["blocking"],
  blockingState: ["blocking", "state"],
  blockingSources: ["blocking", "sources"],
  // `source` of each known list reads the running blocking.toml, so a save of the file marks it.
  blockingCatalog: ["blocking", "catalog"],
  blockingSearches: ["blocking", "search"],
  blockingSearch: (name: string, by: "address" | "name", device: string, type: string | null) => [
    "blocking",
    "search",
    name,
    by,
    device,
    type,
  ],
  queries: ["queries"],
  queryPage: (filters: Readonly<Record<string, unknown>>) => ["queries", filters],
  logs: ["logs"],
  logPage: (filters: Readonly<Record<string, unknown>>) => ["logs", filters],
  cache: ["cache"],
  cacheName: (name: string, order: string) => ["cache", "name", name, order],
  cacheSearch: (text: string, state: string | null) => ["cache", "search", text, state],
  settings: (file: SettingsFile) => ["settings", file],
  // The settings of the login at a provider. An administrator alone reads them.
  signInSettings: ["settings", "sign-in"],
  // A save of server.toml or of node.toml marks it: `in_use` follows
  // server.toml, and the mark on each profile, whether this node can reach it
  // now, follows the proxy of node.toml.
  forwarderCatalog: ["forwarders", "catalog"],
  // Which secrets of the node are set. No answer holds a value.
  nodeSecrets: ["secrets", "node"],
  // Every kind of secret of the server, set or not. No answer holds a value.
  secretList: ["secrets", "all"],
  revisions: ["revisions", "list"],
  difference: (revision: string) => ["revisions", "difference", revision],
  madeChange: (revision: string) => ["revisions", "changes", revision],
  auditPages: ["audit", "page"],
  auditPage: (filters: Readonly<Record<string, unknown>>) => ["audit", "page", filters],
  auditEntry: (ledger: string, row: string) => ["audit", "entry", ledger, row],
  accounts: ["accounts", "list"],
  accountHistory: ["accounts", "history"],
  // What one account can do, and what gives it.
  accountRights: (id: string) => ["accounts", "rights", id],
  // The groups of accounts, with their members and their rights.
  accountGroups: ["account-groups"],
  tokens: ["tokens"],
  // The logins of the accounts. The session of this page has the key above.
  sessions: ["sessions"],
  sessionsOf: (of: "own" | "all") => ["sessions", of],
  zones: ["zones", "list"],
  zone: (id: string) => ["zones", "one", id],
  records: (id: string) => ["zones", "records", id],
  // The state, the public keys and the DS records of a zone that this server signs.
  zoneSigning: (id: string) => ["zones", "signing", id],
  // The shared keys of TSIG. No answer of the list holds a secret.
  tsigKeys: ["tsig-keys"],
  // The client identity of zone transfers of this node. No answer holds its key.
  transferIdentity: ["transfer-identity"],
} as const satisfies Record<string, QueryKey | ((...parts: never[]) => QueryKey)>

// Each family of keys, by what a change does to it. "pages": the family holds pages read with a
// cursor or a version, so a change resets it and never marks it stale. "restart": pages too, but a
// change keeps the first page on the screen while it reads that page again. "kept": the end of a
// session and a rollback leave it. Each other family is "plain".
export const families: readonly { key: QueryKey; kind: "plain" | "pages" | "restart" | "kept" }[] = [
  { key: keys.openapi, kind: "kept" },
  { key: keys.session, kind: "kept" },
  { key: keys.setup, kind: "plain" },
  { key: keys.health, kind: "plain" },
  { key: keys.info, kind: "plain" },
  { key: keys.stats, kind: "plain" },
  { key: keys.blocking, kind: "plain" },
  // A page of the log reads with a cursor, and its poll merges a count into the newest page.
  { key: keys.queries, kind: "pages" },
  // A page of the server log reads with a cursor, and its poll counts the new lines.
  { key: keys.logs, kind: "pages" },
  { key: keys.cache, kind: "pages" },
  { key: ["settings"], kind: "plain" },
  { key: ["forwarders"], kind: "plain" },
  { key: ["secrets"], kind: "plain" },
  // The revisions of the Audit page and the history of the accounts keep their rows while they read again.
  { key: keys.revisions, kind: "restart" },
  // The preview of a rollback reads its files page by page, with the `next` of the page before.
  { key: ["revisions", "difference"], kind: "pages" },
  { key: ["revisions", "changes"], kind: "pages" },
  // A page of the audit reads with a cursor. The page reads on open, so no other change marks it.
  { key: ["audit"], kind: "pages" },
  { key: keys.accounts, kind: "plain" },
  { key: keys.accountHistory, kind: "restart" },
  { key: ["accounts", "rights"], kind: "plain" },
  { key: keys.accountGroups, kind: "plain" },
  { key: keys.tokens, kind: "plain" },
  { key: keys.sessions, kind: "plain" },
  { key: keys.zones, kind: "plain" },
  { key: ["zones", "one"], kind: "plain" },
  { key: ["zones", "records"], kind: "pages" },
  { key: ["zones", "signing"], kind: "plain" },
  { key: keys.tsigKeys, kind: "plain" },
  { key: keys.transferIdentity, kind: "plain" },
]

// "invalidate" marks a plain query stale, and a page that watches it reads again. "reset" drops
// the pages of a query and reads the first page again, so no older page is read with an old cursor
// or version. "restart" keeps the first page alone on the screen, and reads it again
// (restartPages). "set" writes the answer of the change into the key, with no read. exact: false
// matches each key that starts with the key.
export type Action =
  | { do: "invalidate" | "reset" | "restart"; key: QueryKey; exact: boolean }
  | { do: "set"; key: QueryKey; data: unknown }

// The changes of the server that make answers stale. A login, a setup and a log out are not here:
// they end the session (end-session.ts).
export type Change =
  | { kind: "settings"; file: SettingsFile }
  | { kind: "rollback" }
  | { kind: "rollback-failed" }
  | { kind: "blocking-switch"; state: unknown }
  | { kind: "blocking-switch-failed" }
  | { kind: "settings-conflict"; file: SettingsFile }
  | { kind: "secret" }
  // A change of the PKCS #12 file with its password, or one whose answer did not come.
  | { kind: "pkcs12" }
  | { kind: "blocklists" }
  | { kind: "cache-flush" }
  | { kind: "log-clear" }
  | { kind: "account" }
  // A change of the own rights of an account, or one whose answer did not come.
  | { kind: "account-rights" }
  // A change of a group of accounts, or one whose answer did not come.
  | { kind: "account-group" }
  | { kind: "token" }
  // The end of one session or of all of an account, or one whose answer did not come.
  | { kind: "sessions" }
  | { kind: "zone-list" }
  | { kind: "zone"; id: string }
  | { kind: "zone-file"; id: string }
  | { kind: "records"; id: string }
  // A change of the member keys of the zone `member` from the page of the
  // catalog zone `catalog`.
  | { kind: "catalog-member"; catalog: string; member: string }
  // An add or a remove of a shared key, or one whose answer did not come.
  | { kind: "tsig-keys" }
  // A make or a replace of the client identity of transfers, or one whose answer did not come.
  // `data` is the answer that the read of the identity takes at once, from a make that took.
  | { kind: "transfer-identity"; data?: unknown }

const invalidate = (key: QueryKey, exact = true): Action => ({ do: "invalidate", key, exact })
const reset = (key: QueryKey, exact = true): Action => ({ do: "reset", key, exact })
const restart = (key: QueryKey, exact = true): Action => ({ do: "restart", key, exact })

// A change that writes a revision: the list of the revisions reads its first page again.
const newRevision = (): Action[] => [restart(keys.revisions)]

// The actions of each change on the cache.
export function afterChange(change: Change): Action[] {
  switch (change.kind) {
    case "settings": {
      const actions = [invalidate(keys.settings(change.file)), ...newRevision()]
      // A device or a group of clients.toml changes what a search answers.
      if (change.file === "clients") return [...actions, invalidate(keys.blockingSearches, false)]
      actions.push(invalidate(keys.health))
      if (change.file === "blocking") actions.push(invalidate(keys.blocking, false))
      else actions.push(invalidate(keys.forwarderCatalog))
      // node.toml holds the name of the node, which the top bar reads from GET /api/info.
      if (change.file === "node") actions.push(invalidate(keys.info))
      return actions
    }
    case "rollback":
      return families.flatMap(({ key, kind }) => {
        if (kind === "kept") return []
        if (kind === "restart") return [restart(key, false)]
        return [kind === "pages" ? reset(key, false) : invalidate(key, false)]
      })
    // A rollback that did not apply changed no file, but the list can be older than the server.
    case "rollback-failed":
      return newRevision()
    // The policy of each search follows the switch.
    case "blocking-switch":
      return [{ do: "set", key: keys.blockingState, data: change.state }, invalidate(keys.blockingSearches, false)]
    // The change stopped the read in flight first, and the state on the server did not change. The
    // searches read again with the state, so a search never shows a policy older than the switch.
    case "blocking-switch-failed":
      return [invalidate(keys.blockingState), invalidate(keys.blockingSearches, false)]
    // A save of a settings file met a newer revision (409 stale-revision). The read of the file
    // runs the merge under the draft.
    case "settings-conflict":
      return [invalidate(keys.settings(change.file))]
    // A write or a clear of a secret, or one whose answer did not come. The health names each
    // secret that does not read, and the state of the certificate that its reload served.
    case "secret":
      return [invalidate(keys.nodeSecrets), invalidate(keys.health)]
    // It writes a revision of node.toml and the password at once, so it does what both do.
    case "pkcs12":
      return [...afterChange({ kind: "settings", file: "node" }), invalidate(keys.nodeSecrets)]
    case "blocklists":
      // A new read of a list changes what a search answers.
      return [invalidate(keys.blockingSources), invalidate(keys.health), invalidate(keys.blockingSearches, false)]
    case "cache-flush":
      return [reset(keys.cache, false)]
    case "log-clear":
      return [reset(keys.queries, false), invalidate(keys.stats, false)]
    // A removed account takes its tokens, and the history holds each change of an account and of
    // a token, so both changes mark the three lists. A removal and a new password also end sessions. A group
    // names its members, so a rename and a removal of an account change it too.
    case "account":
      return [
        ...afterChange({ kind: "token" }),
        ...afterChange({ kind: "sessions" }),
        invalidate(keys.accountGroups),
        invalidate(["accounts", "rights"], false),
      ]
    case "account-rights":
      return [invalidate(["accounts", "rights"], false), restart(keys.accountHistory)]
    // A member gets the role and the rights of its group.
    case "account-group":
      return [invalidate(keys.accountGroups), ...afterChange({ kind: "account-rights" })]
    case "token":
      return [invalidate(keys.accounts), invalidate(keys.tokens), restart(keys.accountHistory)]
    case "sessions":
      return [invalidate(keys.sessions, false)]
    case "zone-list":
      return [invalidate(keys.zones), invalidate(keys.health), ...newRevision()]
    // The health names each name that gives no answer once its zone is off or gone.
    case "zone":
      return [
        invalidate(keys.zones),
        invalidate(keys.zone(change.id)),
        invalidate(keys.zoneSigning(change.id)),
        invalidate(keys.health),
        ...newRevision(),
      ]
    case "zone-file":
      return [...afterChange({ kind: "zone", id: change.id }), reset(keys.records(change.id))]
    // The signed zone has a new serial and new signatures.
    case "records":
      return [
        invalidate(keys.zone(change.id)),
        invalidate(keys.zoneSigning(change.id)),
        invalidate(keys.zones),
        reset(keys.records(change.id)),
      ]
    // The catalog zone lists its members, and the version of its records moves with each member, so
    // its records reset. The member changes its zone.toml.
    case "catalog-member":
      return [
        invalidate(keys.zones),
        invalidate(keys.zone(change.catalog)),
        invalidate(keys.zone(change.member)),
        reset(keys.records(change.catalog)),
        ...newRevision(),
      ]
    // The health names a key file that does not read, and a change of a key reads the file again.
    case "tsig-keys":
      return [invalidate(keys.tsigKeys), invalidate(keys.health)]
    // The health names an identity that does not read, and a replace puts a new one in its place.
    case "transfer-identity": {
      const read = [invalidate(keys.transferIdentity), invalidate(keys.health)]
      return change.data === undefined ? read : [{ do: "set", key: keys.transferIdentity, data: change.data }, ...read]
    }
  }
}

// Keeps the session of a change when it starts, and gives the function that runs the actions of
// the change when it answers. A mutation calls it in onMutate, and the answer in onSuccess.
export function startChange(client: QueryClient): (change: Change) => Promise<void> {
  const startedUnder = session.generation()
  return (change) => applyActions(client, afterChange(change), startedUnder)
}

// Runs the actions of a change on the cache. The end of a session does not stop a change in flight.
// So a change that answers in a later session, after a log out or a login, does nothing: its answer
// never reaches the next session. A reset first stops the read in flight, so its answer never
// lands over the first page that the reset reads.
export async function applyActions(
  client: QueryClient,
  actions: readonly Action[],
  startedUnder: number,
): Promise<void> {
  if (session.generation() !== startedUnder) return
  await Promise.all(
    actions.map(async (action) => {
      if (action.do === "set") {
        client.setQueryData(action.key, action.data)
        return
      }
      const filters = { queryKey: action.key, exact: action.exact }
      if (action.do === "invalidate") return client.invalidateQueries(filters)
      if (action.do === "restart") return restartPages(client, filters)
      await client.cancelQueries(filters)
      return client.resetQueries(filters)
    }),
  )
}

// Reads the first page of an infinite query again, and keeps it on the screen while it reads. The
// read in flight stops first, so a late older page never lands. The older pages go before the read,
// so none is read again with an old cursor. A query with no data reads its first page as usual.
// "Read again" of a page with older pages runs it too.
export async function restartPages(client: QueryClient, filters: QueryFilters): Promise<void> {
  await client.cancelQueries(filters)
  client.setQueriesData<InfiniteData<unknown>>(filters, (data) =>
    data === undefined ? data : { pages: data.pages.slice(0, 1), pageParams: data.pageParams.slice(0, 1) },
  )
  await client.refetchQueries({ ...filters, type: "active" })
}
