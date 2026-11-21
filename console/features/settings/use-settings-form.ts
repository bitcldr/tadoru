import { useMutation, useQuery } from "@tanstack/react-query"
import { useCallback, useEffect, useMemo, useReducer, useRef } from "react"
import { useTranslation } from "react-i18next"

import { useApi } from "@/contexts/api"
import { useUnsaved } from "@/contexts/unsaved"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { type Settings, settingsQuery } from "@/lib/api/settings"
import { notify, type ToastAction } from "@/lib/feedback/toast"
import { type Panel, panelOf } from "@/lib/polling/panel"
import { type Choice, type Conflict, waiting } from "@/lib/drafts/conflicts"
import { changesOf, type Changes, type Draft, type Pending } from "@/lib/drafts/draft"
import { type Field, fieldsOf, type SettingsFile } from "@/lib/drafts/fields"
import { type Check, checkSignal, checkStart } from "@/lib/drafts/check"
import { checkChange, saveChange } from "@/features/settings/reads"
import { type FormAction, type FormStep, formStep, nextForm, NO_FORM } from "@/features/settings/form-steps"
import { changeCount } from "@/lib/drafts/form"
import { type Refusal, saveRequest } from "@/lib/drafts/outcome"
import { NO_RULES, rulesOf, withRules } from "@/lib/drafts/rules"
import type { SaveOutcome } from "@/lib/drafts/save"
import type { Answer, Input } from "@/lib/drafts/values"

export type SettingsForm = {
  // The last read, for the loading state and the error state. A failed read
  // keeps the data that the panel had, with its problem.
  panel: Panel<Settings<Answer>>
  reading: boolean
  readAgain: () => void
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
  const [form, dispatch] = useReducer(nextForm, NO_FORM)
  const { draft, conflicts, merged, refusal, unknown, run } = form
  // The state for a read, a check or a save that answers before the next
  // render. Each step goes to this ref and to React. The step is pure, so
  // both hold the same state.
  const latest = useRef(form)
  // Stops the request of the check that runs, when its run ends.
  const checking = useRef<AbortController | null>(null)
  // A new token of the run ends the check before it, so its request stops,
  // and afterCheck drops its answer.
  const step = useCallback((action: FormAction): FormStep => {
    const before = latest.current
    const done = formStep(before, action)
    if (done.form.run.token !== before.run.token) {
      checking.current?.abort()
      checking.current = null
    }
    latest.current = done.form
    dispatch(action)
    return done
  }, [])
  const life = useUnmountSignal()
  const { mutateAsync: sendCheck } = useMutation(checkChange(file))

  // The dry run of the review (ADR-036), as it opens and after a read while
  // it is open. checkStart takes the key of the draft, as the save does, and
  // keeps it in checked, never in pending (ADR-023). The deadline of one try
  // of a save, or a network problem, gives unsettled.
  const runCheck = useCallback(async (): Promise<void> => {
    const now = latest.current
    const start = checkStart(now.run, now.draft, now.conflicts)
    step({ kind: "check", start })
    if (start.request === null) return
    const controller = new AbortController()
    checking.current = controller
    const { token, body, guard } = start.request
    const result = await sendCheck({ body, guard: { ...guard, signal: checkSignal([life(), controller.signal]) } })
    if (life().aborted) return
    step({ kind: "checked", file, token, result })
  }, [file, life, sendCheck, step])

  const query = useQuery(settingsQuery(file))
  const reading = query.isFetching
  const { refetch } = query
  const readAgain = useCallback(() => void refetch(), [refetch])
  const read: Settings<Answer> | undefined = query.data
  const panel = panelOf({ data: read, error: query.error })
  const updatedAt = query.dataUpdatedAt

  const api = useApi()
  const rules = useMemo(() => (api.kind === "ready" ? rulesOf(api.spec, file) : NO_RULES), [api, file])
  // The scope as JSON text, so a new array with the same keys keeps the
  // fields.
  const scoped = scope === undefined ? undefined : JSON.stringify(scope)
  const fields = useMemo(() => {
    const keys = scoped === undefined ? undefined : (JSON.parse(scoped) as string[])
    return fieldsOf(file, keys).map((field) => withRules(field, rules))
  }, [file, scoped, rules])

  // Each new answer lands under the draft once: the first read, "Read
  // again", and a change that marks the key stale. The base and the tag of
  // the draft change in one step. The guard on dataUpdatedAt matters: the
  // effect also runs again with the same answer, on new fields, new words,
  // a new identity of a callback or under StrictMode. A second merge of that
  // answer gives no conflict, so it would clear the merged keys that open the
  // tab of the first conflict, and it would run the check of an open review
  // again.
  const landed = useRef(0)
  useEffect(() => {
    if (read === undefined || landed.current === updatedAt) return
    landed.current = updatedAt
    const done = step({ kind: "read", file, read, fields })
    if (done.again) void runCheck()
    notify(done.notices, t)
  }, [file, read, updatedAt, fields, t, step, runCheck])

  const changes = useMemo(() => (draft ? changesOf(draft, rules) : NO_CHANGES), [draft, rules])
  const count = draft ? changeCount(draft) : 0
  const waitingKeys = useMemo(() => waiting(conflicts), [conflicts])
  useUnsaved(count)

  const edit = useCallback(
    (key: string, input: Input) => void step({ kind: "edit", file, fields, key, input }),
    [file, fields, step],
  )

  // The pick of a value for a setting in conflict.
  const pick = useCallback(
    (key: string, choice: Choice) => void step({ kind: "pick", file, fields, key, choice }),
    [file, fields, step],
  )

  const discard = useCallback(() => void step({ kind: "discard" }), [step])

  // The review closed with no save. The refused field of the check becomes
  // the refusal of the form, so its tab opens and the field takes the focus.
  const closeCheck = useCallback(() => void step({ kind: "close" }), [step])

  const saver = useMutation(saveChange(file))
  const { mutateAsync: sendSave } = saver

  // The save of the form (ADR-023). The key stays on the draft until the
  // outcome is known or the body changes: a save after no answer sends the
  // same key, so the change never applies twice. The mutation puts the
  // outcome into the form before it marks the file stale, so the read again
  // lands on the draft of the save. `show` is the action of the toast after a
  // save, which the page gives.
  const save = useCallback(
    async (show: (revision: number) => ToastAction): Promise<void> => {
      const request = saveRequest(latest.current.draft, latest.current.conflicts)
      step({ kind: "save", request })
      if (request === null) return
      const settle = (outcome: SaveOutcome, sent: Pending) => {
        const done = step({ kind: "settle", file, sent, outcome, rules })
        notify(done.notices, t, show)
      }
      // The function of the save never throws: each problem is an outcome.
      await sendSave({ sent: request.pending, etag: request.etag, signal: life(), settle })
    },
    [file, life, rules, sendSave, step, t],
  )

  return {
    panel,
    reading,
    readAgain,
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
    saving: saver.isPending,
    save,
    refusal,
    unknown: unknown && draft !== null && draft.pending !== null,
    check: run.check,
    startCheck: runCheck,
    closeCheck,
  }
}
