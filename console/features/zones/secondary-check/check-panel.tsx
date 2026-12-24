import { type FormEvent, type ReactNode, type RefObject, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection, ProblemLines } from "@/components/feedback/states"
import { CheckWarnings } from "@/components/forms/check-warnings"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import type { Problem } from "@/lib/api/problem"
import type { ZoneRow } from "@/lib/api/zones"
import { revisionOf } from "@/lib/drafts/draft"
import { textOf } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import type { LeaveStep } from "@/features/zones/catalog/catalog"
import { ListField } from "@/features/zones/list-field"
import { fieldRefusal } from "@/features/zones/outcome"
import { PanelItem, PanelList } from "@/features/zones/panel-parts"
import { PrimaryCheckFields } from "@/features/zones/primary-check-fields"
import {
  canChangeCheck,
  type CheckBody,
  checkClash,
  checkBody,
  checkEdited,
  checkErrors,
  type CheckField,
  checkInputs,
  type CheckInputs,
  type CheckLine,
  checkLines,
  type CheckPlace,
  checkPlace,
  type CheckRead,
  checkRead,
  checkRebase,
  checkReview,
  type CheckStep,
  checkStep,
  firstError,
  moveLines,
  RETURN_BODY,
  type ReturnBody,
  returnLines,
  returnStep,
  saveLines,
  scopeWords,
} from "@/features/zones/secondary-check/check"
import { linesOf } from "@/features/zones/transfers/transfers"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { type ZoneRequests, useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"
import { ListDiffRows } from "@/features/zones/list-diff-rows"
import { useDraftTag } from "@/features/zones/use-draft-tag"
import { useZoneCheck } from "@/features/zones/use-zone-check"
import { ZoneCheckLines } from "@/features/zones/zone-check-lines"
import { ZoneQuestion } from "@/features/zones/zone-question"

const PRIMARIES_ID = "primary-check-primaries"
const PINS_ID = "primary-check-pins"
const CERTIFICATE_ID = "primary-check-certificate"
const PROBLEM_ID = "primary-check-problem"
const MOVED_ID = "primary-check-moved"
const UNKNOWN_ID = "primary-check-unknown"
const REVIEW_ID = "primary-check-review"
const REVIEW_BUTTON_ID = "primary-check-review-button"

// The field, or the lines above the fields, that takes the focus after a refusal.
const PLACE_IDS: Record<CheckPlace, string> = {
  primaries: PRIMARIES_ID,
  pins: PINS_ID,
  clientCertificate: CERTIFICATE_ID,
  above: PROBLEM_ID,
}

// The labels are those of the fields, so the panel, the review and the form use one name.
const LABELS = {
  primaries: "zones.stub.primaries",
  pins: "zones.newSecondary.pins",
  clientCertificate: "zones.newSecondary.clientCertificate",
} as const

// The panel "Connection to the primaries" of a secondary zone: the pins that check its primaries, and
// whether this server shows them its client certificate. The primaries stand in the panel of the copy
// above, and "Edit" opens all three. An `operator` or an `admin` gets "Edit", as in the panel "Transfers
// and NOTIFY", and a viewer sees the rows alone.
export function PrimaryCheckPanel({ zone, tag }: { zone: ZoneRow; tag: string | undefined }) {
  // A new object for each read of the zone alone, so the form sees a new read as such.
  const read = useMemo(() => checkRead(zone), [zone])
  const canEdit = canChangeCheck(useSession()?.identity.role ?? null)
  const [asking, setAsking] = useState(false)
  const line = useRef<HTMLParagraphElement>(null)
  const returnButton = useRef<HTMLButtonElement>(null)
  if (read === null) return null
  const scopeLine = (
    <ScopeLine
      words={scopeWords(zone)}
      line={line}
      button={returnButton}
      onReturn={canEdit && read.scope === "apart" ? () => setAsking(true) : null}
    />
  )
  return (
    <>
      <Panel zone={zone} read={read} tag={tag} canEdit={canEdit} scopeLine={scopeLine} />
      {/* The question stays while a read shows that its change landed, so a second send after an
          unknown outcome gets its answer. */}
      {canEdit && zone.member !== undefined ? (
        <ReturnQuestion
          zone={zone}
          tag={tag}
          open={asking}
          onClose={() => setAsking(false)}
          finalFocus={(returned) => (returned ? null : returnButton.current) ?? line.current ?? true}
        />
      ) : null}
    </>
  )
}

// Where the settings of a member come from, and for a member with its own, "Give back to catalog".
function ScopeLine({
  words,
  line,
  button,
  onReturn,
}: {
  words: string | undefined
  line: RefObject<HTMLParagraphElement | null>
  button: RefObject<HTMLButtonElement | null>
  onReturn: (() => void) | null
}) {
  const { t } = useTranslation()
  if (words === undefined) return null
  return (
    <div className="flex flex-col items-start gap-2">
      <p ref={line} tabIndex={-1} className="text-muted-foreground outline-none">
        {t(words)}
      </p>
      {onReturn !== null ? (
        <Button ref={button} size="sm" variant="outline" onClick={onReturn}>
          {t("zones.primaryCheck.return")}
        </Button>
      ) : null}
    </div>
  )
}

type ReturnQuestionProps = {
  zone: ZoneRow
  tag: string | undefined
  open: boolean
  onClose: () => void
  // Where the focus goes as the question closes. After a change that landed, the button goes, so the
  // focus moves to the line that says where the settings come from now. The line stays for each member.
  finalFocus: (returned: boolean) => HTMLElement | boolean
}

// "Give shop.example back to partner?": the question, then one save that takes the primaries, the
// pins and the certificate setting out of the zone.toml of the member.
function ReturnQuestion({ zone, tag, open, onClose, finalFocus }: ReturnQuestionProps) {
  const { t } = useTranslation()
  const name = withoutFinalDot(zone.name)
  const catalog = zone.made_by ?? ""
  const returned = useRef(false)
  const save = useZoneSettingsSave<ReturnBody, LeaveStep>({
    id: zone.id,
    name,
    open,
    step: (outcome, of) => returnStep(outcome, of, catalog),
  })
  // The question stands on the read that it opened on, until a 409 names another change.
  const draft = useDraftTag({ read: zone, tag, open, clashes: () => true })
  return (
    <ZoneQuestion
      open={open}
      title={t("zones.primaryCheck.returnTitle", { name, catalog })}
      description={returnLines(zone)
        .map((line) => textOf(line, t))
        .join(" ")}
      action={t("zones.primaryCheck.return")}
      moved={t("zones.primaryCheck.returnMoved")}
      unknown={t("zones.primaryCheck.returnUnknown")}
      sending={save.saving}
      onClose={onClose}
      onSend={async () => {
        const step = await save.save(RETURN_BODY, draft.tag)
        if (step?.kind === "stay" && step.line === "moved") draft.onConflict(step.revision ?? null)
        returned.current = step?.kind === "close" && step.notice.kind === "saved"
        return step
      }}
      finalFocus={() => finalFocus(returned.current)}
    />
  )
}

type PanelProps = {
  zone: ZoneRow
  read: CheckRead
  tag: string | undefined
  canEdit: boolean
  scopeLine: ReactNode
}

function Panel({ zone, read, tag, canEdit, scopeLine }: PanelProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const editButton = useRef<HTMLButtonElement>(null)
  const name = withoutFinalDot(zone.name)
  const save = useZoneSettingsSave<CheckBody, CheckStep>({ id: zone.id, name, open, step: checkStep })
  return (
    <PanelSection
      title={<CodeTip info={t("zones.primaryCheck.titleInfo")}>{t("zones.primaryCheck.title")}</CodeTip>}
      aside={
        canEdit ? (
          <Button ref={editButton} size="sm" variant="outline" onClick={() => setOpen(true)}>
            {t("zones.edit.edit")}
          </Button>
        ) : null
      }
      className="gap-4 text-sm"
    >
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        {checkLines(read).map((line) =>
          line.row === "primaries" ? null : (
            <PanelItem key={line.row} label={t(LABELS[line.row])}>
              <Value line={line} />
            </PanelItem>
          ),
        )}
      </dl>
      {scopeLine}
      {canEdit ? (
        <FormDrawer
          open={open}
          title={t("zones.primaryCheck.titleOf", { name })}
          onClose={() => setOpen(false)}
          finalFocus={() => editButton.current ?? true}
        >
          <CheckForm
            id={zone.id}
            open={open}
            onClose={() => setOpen(false)}
            read={read}
            tag={tag}
            saving={save.saving}
            requests={save.requests}
            onSave={save.save}
          />
        </FormDrawer>
      ) : null}
    </PanelSection>
  )
}

// The primaries. The pins, one on each line, or how the server checks a primary with no pin. The switch as "On"
// or "Off".
function Value({ line }: { line: CheckLine }) {
  const { t } = useTranslation()
  if (line.row === "clientCertificate") return t(line.on ? "settings.on" : "settings.off")
  if (line.row === "primaries") return <PanelList items={line.primaries} />
  if (line.pins.length > 0) return <PanelList items={line.pins} />
  return t(line.plain ? "zones.primaryCheck.plainNoPins" : "zones.primaryCheck.noPins")
}

// The entries of a row that holds a list.
function listOf(line: CheckLine): readonly string[] {
  return line.row === "primaries" ? line.primaries : line.row === "pins" ? line.pins : []
}

// What a save does past the settings of this zone, one paragraph for each line.
function OchreLines({ lines }: { lines: string[] }) {
  const { t } = useTranslation()
  if (lines.length === 0) return null
  return (
    <div className="text-ochre flex flex-col gap-2 text-sm">
      {lines.map((line) => (
        <p key={line}>{t(line)}</p>
      ))}
    </div>
  )
}

// What the drawer shows after a save, as in the drawer of the transfers.
type Shown =
  | { kind: "none" }
  | { kind: "moved"; revision: number | null }
  | { kind: "refused"; problem: Problem; place: CheckPlace }
  | { kind: "unknown"; body: CheckBody; problem: Problem }

type FormProps = {
  id: string
  open: boolean
  onClose: () => void
  // The latest read of the zone. After a 409 the inputs stay over it.
  read: CheckRead
  tag: string | undefined
  saving: boolean
  // The request of the dry run of the review (useZoneCheck).
  requests: ZoneRequests
  onSave: (body: CheckBody, tag: string | undefined) => Promise<CheckStep | null>
}

// The form of the three settings, then its review in the same drawer. The form lives inside the
// drawer, so each open starts from the read.
function CheckForm({ id, open, onClose, read, tag, saving, requests, onSave }: FormProps) {
  const { t } = useTranslation()
  const [inputs, setInputs] = useState(() => checkInputs(read))
  // The tag that the save sends, before the inputs move onto a new read.
  const clashes = (before: CheckRead, now: CheckRead) => checkClash(before, now, inputs)
  const draft = useDraftTag({ read, tag, clashes })
  // The read that the inputs stand on. A new read moves each setting that the user did not change
  // onto it (checkRebase).
  const [opened, setOpened] = useState(read)
  if (opened !== read) {
    setOpened(read)
    setInputs(checkRebase(opened, read, inputs))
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

  const errors = checked ? checkErrors(read, inputs) : {}
  const edited = checkEdited(read, inputs)
  // After an unknown outcome the same body goes again, so its key gets the first answer.
  const sent = shown.kind === "unknown" ? shown.body : null
  const body = sent ?? checkBody(read, inputs)
  const changes = checkReview(read, body)
  function onMoved(revision: number | null) {
    draft.onConflict(revision)
    setShown({ kind: "moved", revision })
    setView("form")
    focusOn(MOVED_ID)
  }
  // The form stays while the drawer slides out, so a closed drawer asks nothing.
  const active = open && view === "review" && !saving
  const primaries = body.primaries ?? read.primaries
  const check = useZoneCheck({ id, active, body, tag: draft.tag, requests, primaries, onMoved })
  const refused = check?.kind === "refused" ? check.problem : null
  const refusedPlace = refused === null ? null : checkPlace(refused)
  const underRow = changes.some((change) => change.new.row === refusedPlace)
  const refusalWords = (problem: Problem) => fieldRefusal(problem, linesOf(inputs.primaries), t)

  function onReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setChecked(true)
    const place = firstError(checkErrors(read, inputs))
    if (place !== null) return focusOn(PLACE_IDS[place])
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
    return (
      <div key={view} className="flex min-h-0 flex-1 flex-col">
        <FormDrawerBody className="gap-3">
          {movedLine}
          {shown.kind === "unknown" ? (
            <UnknownLines id={UNKNOWN_ID} words={t("zones.edit.unknown")} problem={shown.problem} />
          ) : null}
          <ZoneCheckLines check={check} count={changes.length} above={underRow ? null : refused} />
          <OchreLines lines={[...saveLines(read, body), ...moveLines(read, body)]} />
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
                      old={listOf(change.old)}
                      next={listOf(change.new)}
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
  // Under a field: the check of the console first, else the words of the server.
  const wordsAt = (place: CheckField) => {
    const error = errors[place]
    if (error !== undefined) return textOf(error, t)
    return refusal?.place === place ? refusalWords(refusal.problem) : null
  }
  function onInputs(change: Partial<CheckInputs>) {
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
        <OchreLines lines={saveLines(read, body)} />
        <ListField
          id={PRIMARIES_ID}
          label={LABELS.primaries}
          help="zones.newSecondary.primariesHelp"
          value={inputs.primaries}
          onChange={(primaries) => onInputs({ primaries })}
          error={wordsAt("primaries")}
        />
        <PrimaryCheckFields
          value={inputs}
          onChange={onInputs}
          pinsError={wordsAt("pins")}
          certificateError={wordsAt("clientCertificate")}
          pinsId={PINS_ID}
          certificateId={CERTIFICATE_ID}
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
