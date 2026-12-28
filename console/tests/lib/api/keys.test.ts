// Each change gives its actions and no other, and no change marks a
// family of pages stale.
import assert from "node:assert/strict"
import { test } from "node:test"

import { InfiniteQueryObserver, QueryObserver } from "@tanstack/query-core"

import {
  type Action,
  afterChange,
  applyActions,
  type Change,
  families,
  keys,
  restartPages,
  startChange,
} from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"

const invalidate = (key: readonly unknown[], exact = true): Action => ({ do: "invalidate", key, exact })
const reset = (key: readonly unknown[], exact = true): Action => ({ do: "reset", key, exact })
const restart = (key: readonly unknown[], exact = true): Action => ({ do: "restart", key, exact })

const TABLE: [Change, Action[]][] = [
  [
    { kind: "settings", file: "server" },
    [
      invalidate(["settings", "server"]),
      restart(["revisions", "list"]),
      invalidate(["health"]),
      invalidate(["forwarders", "catalog"]),
    ],
  ],
  [
    { kind: "settings", file: "node" },
    [
      invalidate(["settings", "node"]),
      restart(["revisions", "list"]),
      invalidate(["health"]),
      invalidate(["forwarders", "catalog"]),
      invalidate(["info"]),
    ],
  ],
  [
    { kind: "settings", file: "blocking" },
    [
      invalidate(["settings", "blocking"]),
      restart(["revisions", "list"]),
      invalidate(["health"]),
      invalidate(["blocking"], false),
    ],
  ],
  [
    { kind: "settings", file: "clients" },
    [invalidate(["settings", "clients"]), restart(["revisions", "list"]), invalidate(["blocking", "search"], false)],
  ],
  [
    { kind: "blocking-switch", state: { enabled: false } },
    [{ do: "set", key: ["blocking", "state"], data: { enabled: false } }, invalidate(["blocking", "search"], false)],
  ],
  [{ kind: "blocking-switch-failed" }, [invalidate(["blocking", "state"]), invalidate(["blocking", "search"], false)]],
  [{ kind: "rollback-failed" }, [restart(["revisions", "list"])]],
  [{ kind: "settings-conflict", file: "node" }, [invalidate(["settings", "node"])]],
  [{ kind: "secret" }, [invalidate(["secrets", "node"]), invalidate(["health"])]],
  // The file of node.toml and the password change in one revision.
  [
    { kind: "pkcs12" },
    [
      invalidate(["settings", "node"]),
      restart(["revisions", "list"]),
      invalidate(["health"]),
      invalidate(["forwarders", "catalog"]),
      invalidate(["info"]),
      invalidate(["secrets", "node"]),
    ],
  ],
  [
    { kind: "blocklists" },
    [invalidate(["blocking", "sources"]), invalidate(["health"]), invalidate(["blocking", "search"], false)],
  ],
  [{ kind: "cache-flush" }, [reset(["cache"], false)]],
  [{ kind: "log-clear" }, [reset(["queries"], false), invalidate(["stats"], false)]],
  // A removal and a new password end the sessions of the account too.
  [
    { kind: "account" },
    [
      invalidate(["accounts", "list"]),
      invalidate(["tokens"]),
      restart(["accounts", "history"]),
      invalidate(["sessions"], false),
      invalidate(["account-groups"]),
      invalidate(["accounts", "rights"], false),
    ],
  ],
  [{ kind: "account-rights" }, [invalidate(["accounts", "rights"], false), restart(["accounts", "history"])]],
  // A member gets what its group gives.
  [
    { kind: "account-group" },
    [invalidate(["account-groups"]), invalidate(["accounts", "rights"], false), restart(["accounts", "history"])],
  ],
  [{ kind: "sessions" }, [invalidate(["sessions"], false)]],
  [{ kind: "token" }, [invalidate(["accounts", "list"]), invalidate(["tokens"]), restart(["accounts", "history"])]],
  [{ kind: "zone-list" }, [invalidate(["zones", "list"]), invalidate(["health"]), restart(["revisions", "list"])]],
  [
    { kind: "zone", id: "z1" },
    [
      invalidate(["zones", "list"]),
      invalidate(["zones", "one", "z1"]),
      invalidate(["zones", "signing", "z1"]),
      invalidate(["health"]),
      restart(["revisions", "list"]),
    ],
  ],
  [
    { kind: "zone-file", id: "z1" },
    [
      invalidate(["zones", "list"]),
      invalidate(["zones", "one", "z1"]),
      invalidate(["zones", "signing", "z1"]),
      invalidate(["health"]),
      restart(["revisions", "list"]),
      reset(["zones", "records", "z1"]),
    ],
  ],
  [
    { kind: "records", id: "z1" },
    [
      invalidate(["zones", "one", "z1"]),
      invalidate(["zones", "signing", "z1"]),
      invalidate(["zones", "list"]),
      reset(["zones", "records", "z1"]),
    ],
  ],
  // The catalog zone lists its members, and the version of its records moves with each member.
  [
    { kind: "catalog-member", catalog: "cat", member: "z1" },
    [
      invalidate(["zones", "list"]),
      invalidate(["zones", "one", "cat"]),
      invalidate(["zones", "one", "z1"]),
      reset(["zones", "records", "cat"]),
      restart(["revisions", "list"]),
    ],
  ], // The health names a key file that does not read.
  [{ kind: "tsig-keys" }, [invalidate(["tsig-keys"]), invalidate(["health"])]],
  // The health names a client identity of transfers that does not read, and a replace puts a new
  // one in its place.
  [{ kind: "transfer-identity" }, [invalidate(["transfer-identity"]), invalidate(["health"])]],
  // A make that took puts its identity in the read first, so the new pin shows at once.
  [
    { kind: "transfer-identity", data: { kind: "made" } },
    [
      { do: "set", key: ["transfer-identity"], data: { kind: "made" } },
      invalidate(["transfer-identity"]),
      invalidate(["health"]),
    ],
  ],
]

test("each change gives the actions of the table, and no other", () => {
  for (const [change, actions] of TABLE) assert.deepEqual(afterChange(change), actions, change.kind)
})

test("a rollback resets each family of pages and marks every other family but the kept ones stale", () => {
  assert.deepEqual(afterChange({ kind: "rollback" }), [
    invalidate(["setup"], false),
    invalidate(["health"], false),
    invalidate(["info"], false),
    invalidate(["stats"], false),
    invalidate(["blocking"], false),
    reset(["queries"], false),
    reset(["logs"], false),
    reset(["cache"], false),
    invalidate(["settings"], false),
    invalidate(["forwarders"], false),
    invalidate(["secrets"], false),
    restart(["revisions", "list"], false),
    reset(["revisions", "difference"], false),
    reset(["revisions", "changes"], false),
    reset(["audit"], false),
    invalidate(["accounts", "list"], false),
    restart(["accounts", "history"], false),
    invalidate(["accounts", "rights"], false),
    invalidate(["account-groups"], false),
    invalidate(["tokens"], false),
    invalidate(["sessions"], false),
    invalidate(["zones", "list"], false),
    invalidate(["zones", "one"], false),
    reset(["zones", "records"], false),
    invalidate(["zones", "signing"], false),
    invalidate(["tsig-keys"], false),
    invalidate(["transfer-identity"], false),
  ])
})

// One key starts with the other, so a match of one can reach the other.
function overlaps(key: readonly unknown[], other: readonly unknown[]): boolean {
  const length = Math.min(key.length, other.length)
  return key.slice(0, length).every((part, index) => part === other[index])
}

test("no change marks a family of pages stale, so no older page is read with an old cursor", () => {
  const pages = families.filter((family) => family.kind !== "plain" && family.kind !== "kept").map((f) => f.key)
  for (const change of [...TABLE.map(([change]) => change), { kind: "rollback" } as const]) {
    for (const action of afterChange(change)) {
      if (action.do !== "invalidate") continue
      for (const key of pages) assert.ok(!overlaps(action.key, key), `${change.kind} marks ${key.join("/")} stale`)
    }
  }
})

test("each key of the table belongs to one family", () => {
  const sample = [
    keys.openapi,
    keys.session,
    keys.hourly("day"),
    keys.latency("day"),
    keys.top("names", "day"),
    keys.logDevices("24h"),
    keys.blockingState,
    keys.blockingSearch("ads.example.com", "address", "192.168.1.20", null),
    keys.queryPage({ client: "a" }),
    keys.logPage({ level: "info" }),
    keys.cacheName("example.com.", "name"),
    keys.cacheSearch("news", "failed"),
    keys.settings("clients"),
    keys.forwarderCatalog,
    keys.nodeSecrets,
    keys.secretList,
    keys.difference("7"),
    keys.auditPage({ who: "ada" }),
    keys.auditEntry("acts", "7"),
    keys.accountRights("a1"),
    keys.accountGroups,
    keys.sessionsOf("own"),
    keys.zone("z1"),
    keys.records("z1"),
    keys.zoneSigning("z1"),
  ]
  for (const key of sample) {
    const owners = families.filter((family) => overlaps(family.key, key) && family.key.length <= key.length)
    assert.equal(owners.length, 1, key.join("/"))
  }
})

// A mounted query of key, whose reads the test counts.
function watched(client: ReturnType<typeof makeQueryClient>, key: readonly unknown[]) {
  const reads = { count: 0 }
  const observer = new QueryObserver(client, {
    queryKey: key,
    queryFn: async () => {
      reads.count += 1
      return reads.count
    },
  })
  const stop = observer.subscribe(() => undefined)
  return { reads, stop }
}

async function settle(client: ReturnType<typeof makeQueryClient>): Promise<void> {
  while (client.isFetching() > 0) await new Promise((resolve) => setTimeout(resolve, 1))
}

test("a change of the records reads the zone again, and only the first page of its records", async () => {
  const client = makeQueryClient()
  const zone = watched(client, keys.zone("z1"))
  const records = watched(client, keys.records("z1"))
  const other = watched(client, keys.records("z2"))
  await settle(client)
  client.setQueryData(keys.records("z1"), 99)

  await startChange(client)({ kind: "records", id: "z1" })
  await settle(client)

  assert.equal(zone.reads.count, 2)
  assert.equal(records.reads.count, 2)
  assert.equal(client.getQueryData(keys.records("z1")), 2, "the reset dropped the old pages and read again")
  assert.equal(other.reads.count, 1, "the records of another zone stay")
  for (const query of [zone, records, other]) query.stop()
})

test("an exact action on a zone leaves its records, and a set writes the answer with no read", async () => {
  const client = makeQueryClient()
  const records = watched(client, keys.records("z1"))
  const state = watched(client, keys.blockingState)
  await settle(client)

  await applyActions(client, [invalidate(["zones", "one", "z1"])], session.generation())
  await startChange(client)({ kind: "blocking-switch", state: 42 })
  await settle(client)

  assert.equal(records.reads.count, 1)
  assert.equal(state.reads.count, 1)
  assert.equal(client.getQueryData(keys.blockingState), 42)
  records.stop()
  state.stop()
})

// A list in pages whose reads the test holds: page 0 is the first page, and each next page is one
// more. Each read of the first page gives the count of its reads.
function pagedList(client: ReturnType<typeof makeQueryClient>) {
  const held: (() => void)[] = []
  let firsts = 0
  const observer = new InfiniteQueryObserver(client, {
    queryKey: keys.revisions,
    queryFn: ({ pageParam }: { pageParam: number }) =>
      new Promise<string>((resolve) => {
        const page = pageParam === 0 ? `first ${(firsts += 1)}` : `older ${pageParam}`
        held.push(() => resolve(page))
      }),
    initialPageParam: 0,
    getNextPageParam: (_last: string, pages: string[]) => pages.length,
  })
  const stop = observer.subscribe(() => undefined)
  const release = async () => {
    while (held.length > 0) held.shift()?.()
    await settle(client)
  }
  return { observer, stop, release, pages: () => observer.getCurrentResult().data?.pages }
}

test("a restart keeps the first page on the screen while it reads it again, and drops the older pages", async () => {
  const client = makeQueryClient()
  const list = pagedList(client)
  await new Promise((resolve) => setTimeout(resolve, 1))
  await list.release()
  void list.observer.fetchNextPage()
  await new Promise((resolve) => setTimeout(resolve, 1))
  await list.release()
  assert.deepEqual(list.pages(), ["first 1", "older 1"])

  void list.observer.fetchNextPage()
  await new Promise((resolve) => setTimeout(resolve, 1))
  const restarting = startChange(client)({ kind: "rollback-failed" })
  await new Promise((resolve) => setTimeout(resolve, 1))
  assert.deepEqual(list.pages(), ["first 1"], "the older pages go, and the first page stays")
  await list.release()
  await restarting
  assert.deepEqual(list.pages(), ["first 2"], "the late older page did not land")
  list.stop()
})

test("a restart of a list with no data reads its first page", async () => {
  const client = makeQueryClient()
  const list = pagedList(client)
  const restarting = restartPages(client, { queryKey: keys.revisions, exact: true })
  await new Promise((resolve) => setTimeout(resolve, 1))
  await list.release()
  await restarting
  assert.equal(list.pages()?.length, 1)
  assert.match(list.pages()?.[0] ?? "", /^first /)
  list.stop()
})

test("a save of blocking.toml marks the known lists stale, and a save of server.toml does not", async () => {
  const client = makeQueryClient()
  const catalog = watched(client, keys.blockingCatalog)
  await settle(client)

  await startChange(client)({ kind: "settings", file: "server" })
  await settle(client)
  assert.equal(catalog.reads.count, 1)

  await startChange(client)({ kind: "settings", file: "blocking" })
  await settle(client)
  assert.equal(catalog.reads.count, 2)
  catalog.stop()
})

// node.toml holds the name of the node, and the top bar reads it from GET /api/info. No other
// change of a settings file reads it again.
test("a save of node.toml reads the info query again, and a save of another file does not", async () => {
  const client = makeQueryClient()
  const info = watched(client, keys.info)
  await settle(client)

  for (const file of ["server", "blocking", "clients"] as const) {
    await startChange(client)({ kind: "settings", file })
    await settle(client)
  }
  assert.equal(info.reads.count, 1)

  await startChange(client)({ kind: "settings", file: "node" })
  await settle(client)
  assert.equal(info.reads.count, 2)
  info.stop()
})
