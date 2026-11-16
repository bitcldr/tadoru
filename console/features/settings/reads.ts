// The reads and the changes of a settings form on the cache of queries (07-server-state.md). A new
// answer of the query of the file lands under the draft ("A page opened again, and drafts"): the
// first read gives the draft, and a later read, such as "Read again", a rollback or the read after a
// save, keeps the edits on top of the new answer, by the merge after a conflict. The save and the
// dry run are mutations. Tests give their own fetch as the last parameter.

import type { MutationFunctionContext, QueryFunctionContext } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { readForwarderCatalog } from "../../lib/api/forwarders.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import {
  changeBlocking,
  changeNodeSettings,
  changeServerSettings,
  checkBlocking,
  checkNodeSettings,
  checkServerSettings,
  type Guard,
  type Settings,
  type SettingsBody,
} from "../../lib/api/settings.ts"
import { type Conflict, conflictsAfterRead } from "../../lib/drafts/conflicts.ts"
import type { Draft, Pending } from "../../lib/drafts/draft.ts"
import type { Field, SettingsFile } from "../../lib/drafts/fields.ts"
import { afterRead } from "../../lib/drafts/form.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import { type SaveOutcome, sendGuarded } from "../../lib/drafts/save.ts"
import type { Answer } from "../../lib/drafts/values.ts"
import { settleRead } from "./blocking.ts"

export type FormRead = {
  // The base and the tag of the draft come from the same answer, so a save never sends the tag of
  // one read with the values of another.
  draft: Draft
  // Each conflict, with the pick of the user where it stays.
  conflicts: Conflict[]
  // The conflicts of this merge. The form opens the tab of the first one.
  merged: string[]
  // The toast of the merge, when the revision moved under the edits.
  notices: Notice[]
}

// A newer read can change the mode of blocking.toml under the edits, and the rule of the addresses
// can then take out a conflict and its notice.
export function takeRead(
  file: SettingsFile,
  form: { draft: Draft | null; conflicts: readonly Conflict[] },
  read: Settings<Answer>,
  fields: readonly Field[],
): FormRead {
  const next = settleRead(file, afterRead(form.draft, read.settings, read.etag), fields)
  const conflicts = conflictsAfterRead(form.conflicts, next.conflicts, next.draft)
  return { draft: next.draft, conflicts, merged: next.conflicts, notices: next.notices }
}

const CHANGES = { server: changeServerSettings, node: changeNodeSettings, blocking: changeBlocking }
const CHECKS = { server: checkServerSettings, node: checkNodeSettings, blocking: checkBlocking }

// One save of the form: the body and the key of the draft, the tag of its read, the signal of the
// page, which stops the resends when the page closes, and the step that puts the outcome into the
// form. The step comes with the save, so the options of the mutation hold no state of the page.
export type Save = {
  sent: Pending
  etag: string
  signal?: AbortSignal
  settle: (outcome: SaveOutcome, sent: Pending) => void
}

// The save of a settings file, with the resends of ADR-023 (sendGuarded), so it never throws. It
// keeps the session of its start (startChange). The `settle` of the save puts the outcome into the form first, so
// the read that a saved or a stale save starts lands on the draft of the save. Then a saved save
// runs the actions of the file, and a save that met a newer revision marks the file stale, so the
// merge runs on the new read. A page that closed gives aborted, and changes nothing.
export function saveChange(file: SettingsFile, send?: typeof fetch) {
  return {
    mutationFn: ({ sent, etag, signal }: Save) =>
      sendGuarded((guard) => CHANGES[file](sent.body, guard, send), etag, sent.key, { signal }),
    // The variables hold the step of the page and its signal, so the mutation goes from the cache
    // as soon as it ends, and keeps no page alive.
    gcTime: 0,
    onMutate: (_save: Save, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (outcome: SaveOutcome, { sent, settle }: Save, apply: ReturnType<typeof startChange> | undefined) => {
      settle(outcome, sent)
      if (!apply) return
      if (outcome.kind === "saved") void apply({ kind: "settings", file })
      if (outcome.kind === "conflict") void apply({ kind: "settings-conflict", file })
    },
  }
}

// One dry run: the body and the guard that the save would send.
export type DryRun = { body: SettingsBody; guard: Guard }

// The dry run of the review (ADR-036). It changes nothing, so it has no action. The token of
// lib/drafts/check.ts drops the answer of a check that an edit, a read or a save ended.
export function checkChange(file: SettingsFile, send?: typeof fetch) {
  return { mutationFn: ({ body, guard }: DryRun) => CHECKS[file](body, guard, send) }
}

// The public forwarders of "Add a public forwarder". The picker reads them only while it is open,
// and does not poll (ADR-009). A save of server.toml or of node.toml marks them stale: `in_use`
// follows server.toml, and the mark of decision 360 follows the proxy of node.toml
// (docs/07-parity/02-forwarders.md, "The read").
export function forwarderCatalogQuery(send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.forwarderCatalog,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readForwarderCatalog(signal, send)),
  }
}
