// 07-server-state.md, "Query keys" and "Changes" (ADR-046.5). Each change gives its actions and no
// other, and no change marks a family of pages stale.
import assert from "node:assert/strict"
import { test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import {
  type Action,
  afterChange,
  applyActions,
  type Change,
  families,
  keys,
  startChange,
} from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"

const invalidate = (key: readonly unknown[], exact = true): Action => ({ do: "invalidate", key, exact })
const reset = (key: readonly unknown[], exact = true): Action => ({ do: "reset", key, exact })

const TABLE: [Change, Action[]][] = [
  [
    { kind: "settings", file: "server" },
    [invalidate(["settings", "server"]), reset(["revisions", "list"]), invalidate(["health"])],
  ],
  [
    { kind: "settings", file: "node" },
    [invalidate(["settings", "node"]), reset(["revisions", "list"]), invalidate(["health"])],
  ],
  [
    { kind: "settings", file: "blocking" },
    [
      invalidate(["settings", "blocking"]),
      reset(["revisions", "list"]),
      invalidate(["health"]),
      invalidate(["blocking"], false),
    ],
  ],
  [{ kind: "settings", file: "clients" }, [invalidate(["settings", "clients"]), reset(["revisions", "list"])]],
  [
    { kind: "blocking-switch", state: { enabled: false } },
    [{ do: "set", key: ["blocking", "state"], data: { enabled: false } }],
  ],
  [{ kind: "blocking-switch-failed" }, [invalidate(["blocking", "state"])]],
  [{ kind: "settings-conflict", file: "node" }, [invalidate(["settings", "node"])]],
  [{ kind: "blocklists" }, [invalidate(["blocking", "sources"]), invalidate(["health"])]],
  [{ kind: "cache-flush" }, [reset(["cache"], false)]],
  [{ kind: "log-clear" }, [reset(["queries"], false), invalidate(["stats"], false)]],
  [{ kind: "account" }, [invalidate(["accounts", "list"]), reset(["accounts", "history"])]],
  [{ kind: "token" }, [invalidate(["tokens"])]],
  [{ kind: "zone-list" }, [invalidate(["zones", "list"]), reset(["revisions", "list"])]],
  [
    { kind: "zone", id: "z1" },
    [invalidate(["zones", "list"]), invalidate(["zones", "one", "z1"]), reset(["revisions", "list"])],
  ],
  [
    { kind: "zone-file", id: "z1" },
    [
      invalidate(["zones", "list"]),
      invalidate(["zones", "one", "z1"]),
      reset(["revisions", "list"]),
      reset(["zones", "records", "z1"]),
    ],
  ],
  [
    { kind: "records", id: "z1" },
    [invalidate(["zones", "one", "z1"]), invalidate(["zones", "list"]), reset(["zones", "records", "z1"])],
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
    reset(["cache"], false),
    invalidate(["settings"], false),
    reset(["revisions", "list"], false),
    invalidate(["revisions", "difference"], false),
    invalidate(["accounts", "list"], false),
    reset(["accounts", "history"], false),
    invalidate(["tokens"], false),
    invalidate(["zones", "list"], false),
    invalidate(["zones", "one"], false),
    reset(["zones", "records"], false),
  ])
})

// One key starts with the other, so a match of one can reach the other.
function overlaps(key: readonly unknown[], other: readonly unknown[]): boolean {
  const length = Math.min(key.length, other.length)
  return key.slice(0, length).every((part, index) => part === other[index])
}

test("no change marks a family of pages stale, so no older page is read with an old cursor", () => {
  const pages = families.filter((family) => family.kind === "pages").map((family) => family.key)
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
    keys.top("names", "day"),
    keys.blockingState,
    keys.queryPage({ client: "a" }),
    keys.cacheName("example.com."),
    keys.settings("clients"),
    keys.difference("7"),
    keys.zone("z1"),
    keys.records("z1"),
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
