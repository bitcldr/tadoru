// The reads and the changes of a settings form on the cache of queries. A new answer of the query
// of the file lands under the draft: the first read gives the draft, and a later read, such as
// "Read again", a rollback or the read after a save, keeps the edits on top of the new answer, by
// the merge after a conflict. The save and the dry run are mutations. Tests give their own fetch as
// the last parameter.

import type { MutationFunctionContext, QueryFunctionContext } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { readForwarderCatalog } from "../../lib/api/forwarders.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { secretChange } from "../../lib/api/secret-change.ts"
import { changePkcs12, clearSecret, readNodeSecrets, type SecretName, writeSecret } from "../../lib/api/secrets.ts"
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
import type { Field, FormFile, SettingsFile } from "../../lib/drafts/fields.ts"
import { afterRead } from "../../lib/drafts/form.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import { type SaveOutcome, sendGuarded } from "../../lib/drafts/save.ts"
import type { Answer } from "../../lib/drafts/values.ts"
import { settleRead } from "./blocking.ts"
import { pairOutcome } from "./pair-outcome.ts"
import { type SecretChange, secretOutcome } from "./secret-outcome.ts"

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

// The save of a settings file, with the resends of sendGuarded, so it never throws. It keeps the
// session of its start (startChange). The `settle` of the save puts the outcome into the form
// first, so the read that a saved or a stale save starts lands on the draft of the save. Then a
// saved save runs the actions of the file, and a save that met a newer revision marks the file
// stale, so the merge runs on the new read. A page that closed gives aborted, and changes nothing.
export function saveChange(file: FormFile, send?: typeof fetch) {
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

// The dry run of the review. It changes nothing, so it has no action. The token of
// lib/drafts/check.ts drops the answer of a check that an edit, a read or a save ended.
export function checkChange(file: FormFile, send?: typeof fetch) {
  return { mutationFn: ({ body, guard }: DryRun) => CHECKS[file](body, guard, send) }
}

// The public forwarders of "Add a public forwarder". The picker reads them only while it is open,
// and does not poll. A save of server.toml or of node.toml marks them stale: `in_use` follows
// server.toml, and the mark on each profile, whether this node can reach it now, follows the proxy
// of node.toml.
export function forwarderCatalogQuery(send?: typeof fetch) {
  return {
    queryKey: keys.forwarderCatalog,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readForwarderCatalog(signal, send)),
  }
}

// Which secrets of the node are set. It reads with
// the form, and after each write or clear. No answer holds a value.
export function nodeSecretsQuery(send?: typeof fetch) {
  return {
    queryKey: keys.nodeSecrets,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readNodeSecrets(signal, send)),
  }
}

type Apply = ReturnType<typeof startChange>

// One write or clear of a secret. It keeps the session of its start (startChange), and reads the
// secrets and the health again where the state can have changed (secretOutcome).
function secretRun<V>(change: SecretChange, run: (variables: V) => ReturnType<typeof writeSecret>) {
  return {
    mutationFn: run,
    onMutate: (_variables: V, { client }: MutationFunctionContext): Apply => startChange(client),
    onSuccess: (answer: Awaited<ReturnType<typeof writeSecret>>, _variables: V, apply: Apply | undefined) => {
      if (apply && secretOutcome(change, answer).reread) void apply({ kind: "secret" })
    },
  }
}

export type SecretWrite = { name: SecretName; value: string }

// The variables hold the value, so the change leaves the cache of changes as it settles
// (secretChange), and the page sends it through runSecret, which resets its observer.
export function secretWriteChange(send?: typeof fetch) {
  return secretChange(secretRun("write", ({ name, value }: SecretWrite) => writeSecret(name, value, send)))
}

export function secretClearChange(send?: typeof fetch) {
  return secretRun("clear", ({ name }: { name: SecretName }) => clearSecret(name, send))
}

// A new PKCS #12 file with its password, and the tag of the read of node.toml for If-Match.
export type Pkcs12Write = { file: string; password: string; etag: string | undefined }

// The variables hold the password, so the change leaves the cache of changes as it settles
// (secretChange), and the page sends it through runSecret. It keeps the session of its start, and
// reads node.toml, the secrets and the health again where the state can have changed
// (pairOutcome), or node.toml alone where the revision moved under it.
export function pkcs12Change(send?: typeof fetch) {
  return secretChange({
    mutationFn: ({ file, password, etag }: Pkcs12Write) => changePkcs12(file, password, etag, send),
    onMutate: (_variables: Pkcs12Write, { client }: MutationFunctionContext): Apply => startChange(client),
    onSuccess: (
      answer: Awaited<ReturnType<typeof changePkcs12>>,
      _variables: Pkcs12Write,
      apply: Apply | undefined,
    ) => {
      const { reread } = pairOutcome(answer)
      if (!apply || reread === null) return
      void apply(reread === "pkcs12" ? { kind: "pkcs12" } : { kind: "settings-conflict", file: "node" })
    },
  })
}
