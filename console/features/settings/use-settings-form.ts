import { useQuery } from "@tanstack/react-query"
import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useApi } from "@/contexts/api"
import { useUnsaved } from "@/contexts/unsaved"
import { nodeSaved } from "@/hooks/use-node-name"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Result } from "@/lib/api/client"
import { readRevisions, type Revision } from "@/lib/api/revisions"
import {
  type Applied,
  changeBlocking,
  changeNodeSettings,
  changeServerSettings,
  type CheckedChange,
  checkBlocking,
  checkNodeSettings,
  checkServerSettings,
  type Guard,
  type Settings,
  type SettingsBody,
  settingsQuery,
} from "@/lib/api/settings"
import { notify, type ToastAction } from "@/lib/feedback/toast"
import type { Phrase } from "@/lib/phrase"
import { type Panel, panelOf } from "@/lib/polling/panel"
import { type Choice, type Conflict, editConflict, pickValue, waiting } from "@/lib/drafts/conflicts"
import { editInDraft, hiddenKeys, settleDraft } from "@/features/settings/blocking"
import { changesOf, type Changes, type Draft } from "@/lib/drafts/draft"
import { type Field, fieldsOf, type SettingsFile } from "@/lib/drafts/fields"
import { headerPhrase } from "@/features/settings/header"
import {
  afterCheck,
  afterReadRun,
  type Check,
  type CheckRun,
  checkSignal,
  checkStart,
  closeCheck as closeRun,
  dropCheck,
  NO_CHECK,
} from "@/lib/drafts/check"
import { takeRead } from "@/features/settings/reads"
import { changeCount } from "@/lib/drafts/form"
import { afterSave, type Refusal, saveRequest } from "@/lib/drafts/outcome"
import { NO_RULES, rulesOf, withRules } from "@/lib/drafts/rules"
import { sendGuarded } from "@/lib/drafts/save"
import type { Answer, Input } from "@/lib/drafts/values"

const CHANGES: Record<SettingsFile, (body: SettingsBody, guard: Guard) => Promise<Result<Applied>>> = {
  server: changeServerSettings,
  node: changeNodeSettings,
  blocking: changeBlocking,
}

const CHECKS: Record<SettingsFile, (body: SettingsBody, guard: Guard) => Promise<Result<CheckedChange>>> = {
  server: checkServerSettings,
  node: checkNodeSettings,
  blocking: checkBlocking,
}

export type SettingsForm = {
  // The last read, for the loading state and the error state. A failed read
  // keeps the data that the panel had, with its problem.
  panel: Panel<Settings<Answer>>
  reading: boolean
  readAgain: () => void
  // The line of the running revision: "Running revision 43, by dana: set
  // max_retries to 4 in server.toml". Null before the first read.
  header: Phrase | null
  // The fields of the file, in the order of the page, each with the rules
  // of the schema of the server.
  fields: Field[]
  // The OpenAPI document did not load, so the fields have no limits, no
  // defaults and no restart marks.
  noRules: boolean
  // The draft of the form, or null before the first read.
  draft: Draft | null
  // The changes and the field errors of the draft.
  changes: Changes
  // Each edit, also one that does not parse yet.
  count: number
  // The settings that both sides changed to different values, each with the
  // pick of the user.
  conflicts: readonly Conflict[]
  // The conflicts of the last merge. The form opens the tab of the first one
  // and gives it the focus.
  merged: readonly string[]
  // The keys of the conflicts that wait for a pick. The save waits for them.
  waiting: string[]
  edit: (key: string, input: Input) => void
  pick: (key: string, pick: Choice) => void
  discard: () => void
  // True while "Save changes" runs.
  saving: boolean
  // Sends the changes. The page gives the action of the toast after a save,
  // "Show in History", because lib/ cannot use the router.
  save: (show: (revision: number) => ToastAction) => Promise<void>
  refusal: Refusal | null
  // The last save gave no outcome, and its key waits on the draft.
  unknown: boolean
  // The dry run of the review (ADR-036), or null before the review opens,
  // and after an edit, a read or a save.
  check: Check | null
  // Sends the dry run, as "Review and save" opens.
  startCheck: () => Promise<void>
  // The review closed with no save. A check that runs stops. A refused field
  // of the check opens its tab and takes the focus, as a refusal of a save
  // does.
  closeCheck: () => void
}

const NO_CHANGES: Changes = { changes: [], errors: {} }

// The state of one settings form: the query of the file, the draft, and the
// count of changes. Each new answer of the query runs takeRead, so "Read
// again" keeps the edits on top of the new read and shows the toast of the
// merge when the revision changed. A page opened again shows its loading
// state, because the cache drops the query when its page goes (gcTime 0).
// The form tells useUnsaved the count, so the shell asks before it leaves a
// page with changes. A scope keeps the fields of its keys alone, for a page
// that shows a part of a file, such as the sources of blocking.toml
// (ADR-040). With no scope, the form shows the whole file.
export function useSettingsForm(file: SettingsFile, scope?: readonly string[]): SettingsForm {
  const { t } = useTranslation()
  const [draft, setDraft] = useState<Draft | null>(null)
  const [conflicts, setConflicts] = useState<readonly Conflict[]>([])
  const [merged, setMerged] = useState<readonly string[]>([])
  const [saving, setSaving] = useState(false)
  const [refusal, setRefusal] = useState<Refusal | null>(null)
  const [unknown, setUnknown] = useState(false)
  const [run, setRun] = useState<CheckRun>(NO_CHECK)
  // Stops the request of the check that runs, when its run ends.
  const checking = useRef<AbortController | null>(null)
  // The rows of GET /api/revisions, for the who and the summary of the
  // header. A failed read keeps the rows before, and the header then gives
  // the revision alone.
  const [revisions, setRevisions] = useState<readonly Revision[]>([])
  const life = useUnmountSignal()

  // The read and the save read the draft, the conflicts and the words when
  // their answer comes. Each write of the draft or the conflicts goes
  // through put or putConflicts, which set this at once.
  const latest = useRef({ draft, conflicts, unknown, run, t, fields: [] as readonly Field[] })
  useEffect(() => {
    latest.current = { ...latest.current, t }
  }, [t])

  // Sets the draft now, for a read or a save that comes before the next
  // render.
  const put = useCallback((next: Draft | null) => {
    latest.current = { ...latest.current, draft: next }
    setDraft(next)
  }, [])

  // Sets the conflicts now, for a pick that comes before the next render.
  const putConflicts = useCallback((next: readonly Conflict[]) => {
    latest.current = { ...latest.current, conflicts: next }
    setConflicts(next)
  }, [])

  // Sets the run of the check now. A new token ends the check before it,
  // so its request stops, and afterCheck drops its answer.
  const putRun = useCallback((next: CheckRun) => {
    if (next.token !== latest.current.run.token) {
      checking.current?.abort()
      checking.current = null
    }
    latest.current = { ...latest.current, run: next }
    setRun(next)
  }, [])

  // The dry run of the review (ADR-036), as it opens and after a read while
  // it is open. checkStart takes the key of the draft, as the save does, and
  // keeps it in checked, never in pending (ADR-023). The deadline of one try
  // of a save, or a network problem, gives unsettled.
  const runCheck = useCallback(async (): Promise<void> => {
    const start = checkStart(latest.current.run, latest.current.draft, latest.current.conflicts)
    putRun(start.run)
    if (start.request === null) return
    put(start.draft)
    const controller = new AbortController()
    checking.current = controller
    const { token, body, guard } = start.request
    const result = await CHECKS[file](body, { ...guard, signal: checkSignal([life(), controller.signal]) })
    if (life().aborted) return
    putRun(afterCheck(latest.current.run, token, file, result))
  }, [file, life, put, putRun])

  // Sets the line of a save with no answer now, for the next outcome.
  const putUnknown = useCallback((next: boolean) => {
    latest.current = { ...latest.current, unknown: next }
    setUnknown(next)
  }, [])

  const query = useQuery(settingsQuery(file))
  const reading = query.isFetching
  const { refetch } = query
  const readAgain = useCallback(() => void refetch(), [refetch])
  const read: Settings<Answer> | undefined = query.data
  const panel = panelOf({ data: read, error: query.error })
  const updatedAt = query.dataUpdatedAt

  // The revisions of the header are read beside each read of the file, as
  // it starts: on open, on "Read again" and after a save. A slow list never
  // holds up the form. A new read stops the one before, and so does the end
  // of the page.
  const listing = useRef<AbortController | null>(null)
  useEffect(() => {
    if (!reading) return
    listing.current?.abort()
    const controller = new AbortController()
    listing.current = controller
    void readRevisions({}, controller.signal).then((history) => {
      if (history.ok && !controller.signal.aborted) setRevisions(history.data)
    })
  }, [reading])
  useEffect(() => () => listing.current?.abort(), [])

  const api = useApi()
  const rules = useMemo(() => (api.kind === "ready" ? rulesOf(api.spec, file) : NO_RULES), [api, file])
  // The scope as JSON text, so a new array with the same keys keeps the
  // fields.
  const scoped = scope === undefined ? undefined : JSON.stringify(scope)
  const fields = useMemo(() => {
    const keys = scoped === undefined ? undefined : (JSON.parse(scoped) as string[])
    return fieldsOf(file, keys).map((field) => withRules(field, rules))
  }, [file, scoped, rules])
  useEffect(() => {
    latest.current = { ...latest.current, fields }
  }, [fields])

  // Each new answer lands under the draft once: the first read, "Read
  // again", and a change that marks the key stale. The base and the tag of
  // the draft change in one step. The guard on dataUpdatedAt matters: the
  // effect also runs again with the same answer, on a new identity of a
  // callback or under StrictMode. A second merge of that answer gives no
  // conflict, so it would clear the merged keys that open the tab of the
  // first conflict, and it would run the check of an open review again.
  const landed = useRef(0)
  useEffect(() => {
    if (read === undefined || landed.current === updatedAt) return
    landed.current = updatedAt
    const now = latest.current
    const next = takeRead(file, now, read, now.fields)
    put(next.draft)
    putConflicts(next.conflicts)
    setMerged(next.merged)
    // A check answers for the revision of its If-Match. While the review is
    // open, the check runs again on the new read.
    const after = afterReadRun(latest.current.run, latest.current.draft, latest.current.conflicts)
    if (after.kind === "again") void runCheck()
    else putRun(after.run)
    notify(next.notices, now.t)
  }, [file, read, updatedAt, put, putConflicts, putRun, runCheck])

  const changes = useMemo(() => (draft ? changesOf(draft, rules) : NO_CHANGES), [draft, rules])
  const count = draft ? changeCount(draft) : 0
  const revision = draft?.revision ?? null
  const header = useMemo(() => (revision === null ? null : headerPhrase(revision, revisions)), [revision, revisions])
  const waitingKeys = useMemo(() => waiting(conflicts), [conflicts])
  useUnsaved(count)

  // An edit of the field that the server refused clears the refusal. An
  // edit of a field in conflict is the value of the user, and counts as a
  // pick of it.
  const edit = useCallback(
    (key: string, input: Input) => {
      const now = latest.current.draft
      if (now === null) return
      const next = editInDraft(file, now, key, input, fields)
      put(next)
      // The refusal goes with an edit of its field: by the user, by a rule,
      // or a field that a rule now hides.
      const hidden = hiddenKeys(file, fields, next)
      setRefusal((old) => {
        const field = old?.field
        if (field === null || field === undefined) return old
        const ruled = next.edits[field] !== now.edits[field]
        return field === key || ruled || hidden.includes(field) ? null : old
      })
      putConflicts(editConflict(latest.current.conflicts, key, input))
      // The check answered for the body before the edit.
      putRun(dropCheck(latest.current.run, latest.current.run.open))
    },
    [put, putConflicts, putRun, file, fields],
  )

  // The pick of a value for a setting in conflict.
  const pick = useCallback(
    (key: string, choice: Choice) => {
      const now = latest.current.draft
      if (now === null) return
      const next = pickValue(now, latest.current.conflicts, key, choice)
      put(settleDraft(file, next.draft, fields, key))
      putConflicts(next.conflicts)
    },
    [put, putConflicts, file, fields],
  )

  // The form goes back to the values of the server. The pending save goes
  // with the edits, and so do the refusal and the line of no answer.
  const discard = useCallback(() => {
    const now = latest.current.draft
    put(now ? { ...now, edits: {}, pending: null, checked: null } : now)
    putConflicts([])
    setMerged([])
    setRefusal(null)
    putUnknown(false)
    putRun(dropCheck(latest.current.run, false))
  }, [put, putConflicts, putRun, putUnknown])

  // The review closed with no save. The refused field of the check becomes
  // the refusal of the form, so its tab opens and the field takes the focus.
  // The check goes with the dialog.
  const closeCheck = useCallback(() => {
    const next = closeRun(latest.current.run, null)
    putRun(next.run)
    if (next.refusal !== null) setRefusal(next.refusal)
  }, [putRun])

  // The save of the form (ADR-023). The key stays on the draft until the
  // outcome is known or the body changes: a save after no answer sends the
  // same key, so the change never applies twice. afterSave of
  // lib/drafts/outcome.ts holds the state after each outcome.
  const save = useCallback(
    async (show: (revision: number) => ToastAction): Promise<void> => {
      const request = saveRequest(latest.current.draft, latest.current.conflicts)
      if (request === null) {
        // The dialog closes with no save, so the run closes too.
        putRun(dropCheck(latest.current.run, false))
        return
      }
      const { pending: sent, etag } = request
      put(request.draft)
      setSaving(true)
      setRefusal(null)
      // The save gives its own answer, so the check goes, and the dialog
      // closes after the save.
      putRun(dropCheck(latest.current.run, false))
      const change = CHANGES[file]
      const outcome = await sendGuarded((guard) => change(sent.body, guard), etag, sent.key, { signal: life() })
      if (outcome.kind === "aborted") return
      setSaving(false)
      const { draft: now, conflicts: picks, unknown: before, t: say } = latest.current
      const after = afterSave(
        file,
        { draft: now ?? request.draft, conflicts: picks, unknown: before },
        sent,
        outcome,
        rules,
      )
      put(after.draft)
      putConflicts(after.conflicts)
      if (after.conflicts.length === 0) setMerged([])
      putUnknown(after.unknown)
      setRefusal(after.refusal)
      notify(after.notices, say, show)
      // The sidebar shows the name of the node, which node.toml holds.
      if (file === "node" && outcome.kind === "saved") nodeSaved()
      if (after.readAgain) readAgain()
    },
    [file, life, put, putConflicts, putRun, putUnknown, readAgain, rules],
  )

  return {
    panel,
    reading,
    readAgain,
    header,
    fields,
    noRules: api.kind === "error",
    draft,
    changes,
    count,
    conflicts,
    merged,
    waiting: waitingKeys,
    edit,
    pick,
    discard,
    saving,
    save,
    refusal,
    unknown: unknown && draft !== null && draft.pending !== null,
    check: run.check,
    startCheck: runCheck,
    closeCheck,
  }
}
