import assert from "node:assert/strict"
import { test } from "node:test"

import type { Revision } from "../../../lib/api/revisions.ts"
import { headerPhrase } from "../../../features/settings/header.ts"
import { laterWord, serverTag } from "../../helpers.ts"

// A row of the History, made by dana through the API, unless parts say
// otherwise.
function revision(parts: Partial<Revision> = {}): Revision {
  const row: Partial<Revision> = {
    tag: serverTag(parts.revision ?? 42),
    running: false,
    revision: 42,
    command: "c-42",
    summary: "set max_retries to 4 in server.toml",
    origin: "api",
    actor: "dana",
    state: "activated",
    at: 0,
    ...parts,
  }
  return row as Revision
}

test("headerPhrase names who made the running revision for each origin", () => {
  const summary = "set max_retries to 4 in server.toml"
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, actor: "dana", summary })]), {
    key: "settings.header.byActor",
    values: { revision: 43, actor: "dana", summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, origin: "filesystem", summary })]), {
    key: "settings.header.byFile",
    values: { revision: 43, summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, origin: "cluster", summary })]), {
    key: "settings.header.byCluster",
    values: { revision: 43, summary },
  })
  assert.deepEqual(
    headerPhrase(43, [revision({ revision: 43, origin: "dynamic-update", actor: "example.com", summary })]),
    {
      key: "settings.header.byUpdate",
      values: { revision: 43, summary },
    },
  )
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, origin: "acme", actor: "example.com", summary })]), {
    key: "settings.header.byAcme",
    values: { revision: 43, summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, origin: "witness", actor: "example.com", summary })]), {
    key: "settings.header.byWitness",
    values: { revision: 43, summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, origin: laterWord("replica"), summary })]), {
    key: "settings.header.byOther",
    values: { revision: 43, origin: "replica", summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, actor: null, summary })]), {
    key: "settings.header.byOther",
    values: { revision: 43, origin: "api", summary },
  })
})

test("headerPhrase gives the revision alone with no row of it", () => {
  assert.deepEqual(headerPhrase(43, [revision({ revision: 42 })]), {
    key: "settings.header.revision",
    values: { revision: 43 },
  })
  assert.deepEqual(headerPhrase(43, []), { key: "settings.header.revision", values: { revision: 43 } })
})
