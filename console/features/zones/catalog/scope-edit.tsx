import { type FormEvent, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { CheckWarnings } from "@/components/forms/check-warnings"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { TextField } from "@/components/forms/text-field"
import { Button } from "@/components/ui/button"
import type { MadeMembers } from "@/features/zones/catalog/made-members"
import {
  limitError,
  type ScopeBody,
  scopeClash,
  scopeBody,
  scopeEdited,
  type ScopeField,
  type ScopeInputs,
  scopeInputs,
  type ScopeLine,
  scopeLines,
  type ScopePlace,
  scopePlace,
  type ScopeRead,
  scopeRead,
  scopeRebase,
  scopeReview,
  type ScopeStep,
  scopeStep,
} from "@/features/zones/catalog/scope"
import { ListField } from "@/features/zones/list-field"
import { fieldRefusal } from "@/features/zones/outcome"
import { PanelList } from "@/features/zones/panel-parts"
import { ListDiffRows } from "@/features/zones/list-diff-rows"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { useDraftTag } from "@/features/zones/use-draft-tag"
import { useZoneCheck } from "@/features/zones/use-zone-check"
import { type ZoneRequests, useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"
import { ZoneCheckLines } from "@/features/zones/zone-check-lines"
import type { Problem } from "@/lib/api/problem"
import { revisionOf } from "@/lib/drafts/draft"
import { textOf } from "@/lib/phrase"

const NAMES_ID = "member-scope-names"
const LIMIT_ID = "member-scope-limit"
const PROBLEM_ID = "member-scope-problem"
const MOVED_ID = "member-scope-moved"
const UNKNOWN_ID = "member-scope-unknown"
const REVIEW_ID = "member-scope-review"
const REVIEW_BUTTON_ID = "member-scope-review-button"

// The field, or the lines above the fields, that takes the focus after a refusal.
const PLACE_IDS: Record<ScopePlace, string> = { names: NAMES_ID, limit: LIMIT_ID, above: PROBLEM_ID }

// The labels are those of "Add zone" and of the rows of the panel.
const LABELS: Record<ScopeField, string> = {
  names: "zones.newSecondaryCatalog.memberNames",
  limit: "zones.newSecondaryCatalog.maxMembers",
}

type EditScopeProps = {
  // Whether the account can change the settings. An open drawer stays without it, and still shows a refusal.
  canEdit: boolean
  id: string
  // The name of the catalog, with no final dot.
  name: string
  made: MadeMembers
  tag: string | undefined
  // The primaries of the catalog, for the words of the warnings of the check.
  primaries: readonly string[]
}

// "Edit" of the panel "Members" of a secondary catalog, for an account that can change the settings: the drawer with the names at or
// below which the catalog makes its members, and the most members that it makes.
export function EditScope({ canEdit, id, name, made, tag, primaries }: EditScopeProps) {
  const { t } = useTranslation()
  const read = useMemo(() => scopeRead(made), [made])
  const [open, setOpen] = useState(false)
  const editButton = useRef<HTMLButtonElement>(null)
  const save = useZoneSettingsSave<ScopeBody, ScopeStep>({ id, name, open, step: scopeStep })
  return (
    <>
      {canEdit ? (
        <Button ref={editButton} size="sm" variant="outline" onClick={() => setOpen(true)}>
          {t("zones.edit.edit")}
        </Button>
      ) : null}
      <FormDrawer
        open={open}
        title={t("zones.made.scope.titleOf", { name })}
        onClose={() => setOpen(false)}
        finalFocus={() => editButton.current ?? true}
      >
        <ScopeForm
          id={id}
          open={open}
          onClose={() => setOpen(false)}
          read={read}
          tag={tag}
          primaries={primaries}
          saving={save.saving}
          requests={save.requests}
          onSave={save.save}
        />
      </FormDrawer>
    </>
  )
}

function Value({ line }: { line: ScopeLine }) {
  if (line.row === "names") return <PanelList items={line.names} />
  return <span className="tabular-nums">{line.limit}</span>
}

// What the drawer shows after a save, as in the drawer of the transfers.
type Shown =
  | { kind: "none" }
  | { kind: "moved"; revision: number | null }
  | { kind: "refused"; problem: Problem; place: ScopePlace }
  | { kind: "unknown"; body: ScopeBody; problem: Problem }

type FormProps = {
  id: string
  open: boolean
  onClose: () => void
  // The latest read of the zone. After a 409 the inputs stay over it.
  read: ScopeRead
  tag: string | undefined
  primaries: readonly string[]
  saving: boolean
  // The request of the dry run of the review (useZoneCheck).
  requests: ZoneRequests
  onSave: (body: ScopeBody, tag: string | undefined) => Promise<ScopeStep | null>
}

// The form of the two settings, then its review in the same drawer. The form lives inside the
// drawer, so each open starts from the read.
function ScopeForm({ id, open, onClose, read, tag, primaries, saving, requests, onSave }: FormProps) {
  const { t } = useTranslation()
  const [inputs, setInputs] = useState(() => scopeInputs(read))
  // The tag that the save sends, before the inputs move onto a new read.
  const clashes = (before: ScopeRead, now: ScopeRead) => scopeClash(before, now, inputs)
  const draft = useDraftTag({ read, tag, clashes })
  // The read that the inputs stand on. A new read moves each setting that the user did not change
  // onto it (scopeRebase).
  const [opened, setOpened] = useState(read)
  if (opened !== read) {
    setOpened(read)
    setInputs(scopeRebase(opened, read, inputs))
  }
  const [view, setView] = useState<"form" | "review">("form")
  // After the first "Review", the check follows each change.
  const [checked, setChecked] = useState(false)
  const [shown, setShown] = useState<Shown>({ kind: "none" })
  const [focus, setFocus] = useState<{ id: string; count: number } | null>(null)
  const focusOn = (id: string) => setFocus((current) => ({ id, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus !== null) document.getElementById(focus.id)?.focus()
  }, [focus])

  const error = limitError(inputs)
  const edited = scopeEdited(read, inputs)
  // After an unknown outcome the same body goes again, so its key gets the first answer.
  const sent = shown.kind === "unknown" ? shown.body : null
  const body = sent ?? scopeBody(read, inputs)
  const changes = scopeReview(read, body)
  function onMoved(revision: number | null) {
    draft.onConflict(revision)
    setShown({ kind: "moved", revision })
    setView("form")
    focusOn(MOVED_ID)
  }
  // The form stays while the drawer slides out, so a closed drawer asks nothing.
  const active = open && view === "review" && !saving
  const check = useZoneCheck({ id, active, body, tag: draft.tag, requests, primaries, onMoved })
  const refused = check?.kind === "refused" ? check.problem : null
  const refusedPlace = refused === null ? null : scopePlace(refused)
  const underRow = changes.some((change) => change.new.row === refusedPlace)
  const refusalWords = (problem: Problem) => fieldRefusal(problem, [], t)

  function onReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setChecked(true)
    if (error !== null) return focusOn(LIMIT_ID)
    // The check of the review gives the words of the server for this body.
    if (shown.kind === "refused") setShown({ kind: "none" })
    setView("review")
    focusOn(REVIEW_ID)
  }

  // A refusal of the check goes with the user to its field, as a refusal of the save does.
  function back() {
    setView("form")
    if (refused === null || refusedPlace === null) return focusOn(REVIEW_BUTTON_ID)
    setShown({ kind: "refused", problem: refused, place: refusedPlace })
    focusOn(PLACE_IDS[refusedPlace])
  }

  async function save() {
    const step = await onSave(body, draft.tag)
    if (step === null) return
    switch (step.kind) {
      case "close":
        return onClose()
      case "moved":
        return onMoved(step.revision)
      case "form":
        setShown({ kind: "refused", problem: step.problem, place: step.place })
        setView("form")
        return focusOn(PLACE_IDS[step.place])
      case "unknown":
        setShown({ kind: "unknown", body, problem: step.problem })
        return focusOn(UNKNOWN_ID)
      case "aborted":
        return
    }
  }

  const movedRevision = shown.kind === "moved" ? Math.max(shown.revision ?? 0, revisionOf(tag) ?? 0) : 0
  const movedLine =
    movedRevision > 0 ? (
      <p id={MOVED_ID} tabIndex={-1} role="status" className="text-ochre text-sm outline-none">
        {t("zones.transfers.moved", { revision: movedRevision })}
      </p>
    ) : null

  // Each view has its own key, so a change of view mounts a new footer.
  if (view === "review") {
    const effects = scopeLines(read, body)
    return (
      <div key={view} className="flex min-h-0 flex-1 flex-col">
        <FormDrawerBody className="gap-3">
          {movedLine}
          {shown.kind === "unknown" ? (
            <UnknownLines id={UNKNOWN_ID} words={t("zones.edit.unknown")} problem={shown.problem} />
          ) : null}
          <ZoneCheckLines check={check} count={changes.length} above={underRow ? null : refused} />
          {effects.length > 0 ? (
            <div className="text-ochre flex flex-col gap-2 text-sm">
              {effects.map((line) => (
                <p key={line.key}>{textOf(line, t)}</p>
              ))}
            </div>
          ) : null}
          {changes.length > 0 ? (
            <ul id={REVIEW_ID} tabIndex={-1} className="divide-y rounded-lg border text-sm outline-none">
              {changes.map((change) => (
                <li key={change.new.row} className="flex flex-col gap-2 px-3 py-2">
                  <h3 className="font-semibold">{t(LABELS[change.new.row])}</h3>
                  <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[7rem_1fr]">
                    <dt className="text-muted-foreground">{t("settings.reviewOld")}</dt>
                    <dd className="min-w-0">
                      <Value line={change.old} />
                    </dd>
                    <dt className="text-muted-foreground">{t("settings.reviewNew")}</dt>
                    <dd className="min-w-0">
                      <Value line={change.new} />
                    </dd>
                    <ListDiffRows
                      old={change.old.row === "names" ? change.old.names : []}
                      next={change.new.row === "names" ? change.new.names : []}
                      draw={(entries) => <PanelList items={entries} />}
                    />
                  </dl>
                  {refused !== null && change.new.row === refusedPlace ? (
                    <p className="text-crimson text-xs break-words">{refusalWords(refused)}</p>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : null}
          {check?.kind === "accepted" ? <CheckWarnings warnings={check.warnings} /> : null}
        </FormDrawerBody>
        <FormDrawerFooter edited={edited} sending={saving}>
          <FormDrawerCancel />
          <Button type="button" variant="outline" disabled={saving} onClick={back}>
            {t("feedback.back")}
          </Button>
          <Button
            type="button"
            disabled={saving || (changes.length === 0 && sent === null)}
            aria-busy={saving}
            onClick={() => void save()}
          >
            {saving ? t("settings.saving") : t("settings.save")}
          </Button>
        </FormDrawerFooter>
      </div>
    )
  }

  const refusal = shown.kind === "refused" ? shown : null
  const wordsAt = (place: ScopeField) => (refusal?.place === place ? refusalWords(refusal.problem) : null)
  function onInputs(change: Partial<ScopeInputs>) {
    setInputs({ ...inputs, ...change })
    // The words of the server under a field go with the next edit, and so does the line of an
    // unknown outcome, which holds for the body sent.
    if ((refusal !== null && refusal.place !== "above") || shown.kind === "unknown") setShown({ kind: "none" })
  }
  return (
    <form key={view} onSubmit={onReview} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody className="gap-6">
        {refusal?.place === "above" ? <ProblemLines problem={refusal.problem} id={PROBLEM_ID} /> : null}
        {movedLine}
        <ListField
          id={NAMES_ID}
          label={LABELS.names}
          help="zones.newSecondaryCatalog.memberNamesHelp"
          value={inputs.names}
          onChange={(names) => onInputs({ names })}
          error={wordsAt("names")}
        />
        <TextField
          inputId={LIMIT_ID}
          label={LABELS.limit}
          help="zones.newSecondaryCatalog.maxMembersHelp"
          value={inputs.limit}
          onChange={(limit) => onInputs({ limit })}
          autoComplete="off"
          error={checked && error !== null ? error : wordsAt("limit")}
        />
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} sending={saving}>
        <FormDrawerCancel />
        <Button id={REVIEW_BUTTON_ID} type="submit" disabled={!edited}>
          {t("zones.transfers.review")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
