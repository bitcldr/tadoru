import { type FormEvent, type ReactNode, type RefObject, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection, ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import type { Problem } from "@/lib/api/problem"
import type { ZoneRow } from "@/lib/api/zones"
import { revisionOf } from "@/lib/drafts/draft"
import { textOf } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import type { LeaveStep } from "@/features/zones/catalog/catalog"
import { fieldRefusal } from "@/features/zones/outcome"
import { PanelItem, PanelList } from "@/features/zones/panel-parts"
import { PrimaryCheckFields } from "@/features/zones/primary-check-fields"
import {
  canChangeCheck,
  type CheckBody,
  checkBody,
  checkEdited,
  checkError,
  checkInputs,
  type CheckLine,
  checkLines,
  type CheckPlace,
  type CheckRead,
  checkRead,
  checkRebase,
  checkReview,
  type CheckStep,
  checkStep,
  RETURN_BODY,
  type ReturnBody,
  returnLines,
  returnStep,
  SAVE_LINES,
  scopeOf,
  scopeWords,
} from "@/features/zones/secondary-check/check"
import { useForgetLanded, useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"
import { ZoneQuestion } from "@/features/zones/zone-question"

const PINS_ID = "primary-check-pins"
const CERTIFICATE_ID = "primary-check-certificate"
const PROBLEM_ID = "primary-check-problem"
const MOVED_ID = "primary-check-moved"
const UNKNOWN_ID = "primary-check-unknown"
const REVIEW_ID = "primary-check-review"
const REVIEW_BUTTON_ID = "primary-check-review-button"

// The field, or the lines above the fields, that takes the focus after a refusal.
const PLACE_IDS: Record<CheckPlace, string> = {
  pins: PINS_ID,
  clientCertificate: CERTIFICATE_ID,
  above: PROBLEM_ID,
}

// The labels are those of the two fields, so the panel, the review and the form use one name.
const LABELS = { pins: "zones.newSecondary.pins", clientCertificate: "zones.newSecondary.clientCertificate" } as const

// The panel "Primaries over TLS or QUIC" of a secondary zone: the pins that check its primaries,
// and whether this server shows them its client certificate. A zone with plain primaries has no
// panel, and a member with plain primaries shows the line about its catalog alone. An
// `operator` or an `admin` gets "Edit", as in the panel "Transfers and NOTIFY", and a viewer sees the
// rows alone.
export function PrimaryCheckPanel({ zone, tag }: { zone: ZoneRow; tag: string | undefined }) {
  // A new object for each read of the zone alone, so the form sees a new read as such.
  const read = useMemo(() => checkRead(zone), [zone])
  const canEdit = canChangeCheck(useSession()?.identity.role ?? null)
  const scope = scopeOf(zone.kind, zone.member)
  const [asking, setAsking] = useState(false)
  const line = useRef<HTMLParagraphElement>(null)
  const returnButton = useRef<HTMLButtonElement>(null)
  const scopeLine = (
    <ScopeLine
      words={scopeWords(zone)}
      line={line}
      button={returnButton}
      onReturn={canEdit && scope === "apart" ? () => setAsking(true) : null}
    />
  )
  return (
    <>
      {read !== null ? (
        <Panel zone={zone} read={read} tag={tag} canEdit={canEdit} scopeLine={scopeLine} />
      ) : zone.member !== undefined ? (
        <div className="rounded-lg border p-4 text-sm">{scopeLine}</div>
      ) : null}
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
    tag,
    step: (outcome, of) => returnStep(outcome, of, catalog),
  })
  // The member can get primaries of its own again, and its next return then needs a new key.
  useForgetLanded(save.forget, open, scopeOf(zone.kind, zone.member) !== "apart")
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
        const step = await save.save(RETURN_BODY)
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
  const save = useZoneSettingsSave<CheckBody, CheckStep>({ id: zone.id, name, tag, step: checkStep })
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
        {checkLines(read).map((line) => (
          <PanelItem key={line.row} label={t(LABELS[line.row])}>
            <Value line={line} />
          </PanelItem>
        ))}
      </dl>
      {scopeLine}
      {canEdit ? (
        <FormDrawer
          open={open}
          title={t("zones.primaryCheck.titleOf", { name })}
          onClose={() => setOpen(false)}
          finalFocus={() => editButton.current ?? true}
        >
          <CheckForm onClose={() => setOpen(false)} read={read} tag={tag} saving={save.saving} onSave={save.save} />
        </FormDrawer>
      ) : null}
    </PanelSection>
  )
}

// The pins, one on each line, or how the server checks a primary with no pin. The switch as "On"
// or "Off".
function Value({ line }: { line: CheckLine }) {
  const { t } = useTranslation()
  if (line.row === "clientCertificate") return t(line.on ? "settings.on" : "settings.off")
  return line.pins.length > 0 ? <PanelList items={line.pins} /> : t("zones.primaryCheck.noPins")
}

// What the drawer shows after a save, as in the drawer of the transfers.
type Shown =
  | { kind: "none" }
  | { kind: "moved"; revision: number | null }
  | { kind: "refused"; problem: Problem; place: CheckPlace }
  | { kind: "unknown"; body: CheckBody }

type FormProps = {
  onClose: () => void
  // The latest read of the zone. After a 409 the inputs stay over it.
  read: CheckRead
  tag: string | undefined
  saving: boolean
  onSave: (body: CheckBody) => Promise<CheckStep | null>
}

// The form of the two settings, then its review in the same drawer. The form lives inside the
// drawer, so each open starts from the read.
function CheckForm({ onClose, read, tag, saving, onSave }: FormProps) {
  const { t } = useTranslation()
  const [inputs, setInputs] = useState(() => checkInputs(read))
  // The read that the inputs stand on. A new read moves each setting that the user did not change
  // onto it (checkRebase).
  const [opened, setOpened] = useState(read)
  if (opened !== read) {
    setOpened(read)
    setInputs(checkRebase(opened, read, inputs))
  }
  const [view, setView] = useState<"form" | "review">("form")
  // After the first "Review", the check follows each change of the pins.
  const [checked, setChecked] = useState(false)
  const [shown, setShown] = useState<Shown>({ kind: "none" })
  const [focus, setFocus] = useState<{ id: string; count: number } | null>(null)
  const focusOn = (id: string) => setFocus((current) => ({ id, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus !== null) document.getElementById(focus.id)?.focus()
  }, [focus])

  const error = checked ? checkError(read, inputs) : null
  const edited = checkEdited(read, inputs)
  // After an unknown outcome the same body goes again, so its key gets the first answer.
  const sent = shown.kind === "unknown" ? shown.body : null
  const body = sent ?? checkBody(read, inputs)
  const changes = checkReview(read, body)

  function onReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setChecked(true)
    if (checkError(read, inputs) !== null) return focusOn(PINS_ID)
    setView("review")
    focusOn(REVIEW_ID)
  }

  async function save() {
    const step = await onSave(body)
    if (step === null) return
    switch (step.kind) {
      case "close":
        return onClose()
      case "moved":
        setShown({ kind: "moved", revision: step.revision })
        setView("form")
        return focusOn(MOVED_ID)
      case "form":
        setShown({ kind: "refused", problem: step.problem, place: step.place })
        setView("form")
        return focusOn(PLACE_IDS[step.place])
      case "unknown":
        setShown({ kind: "unknown", body })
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
  // What a save does past the two settings: it cuts a member off from its catalog, or it reaches the
  // members of a catalog. The line stands in the form and in the review.
  const saveKey = SAVE_LINES[read.scope]
  const saveLine = saveKey === undefined ? null : <p className="text-ochre text-sm">{t(saveKey)}</p>

  // Each view has its own key, so a change of view mounts a new footer.
  if (view === "review") {
    return (
      <div key={view} className="flex min-h-0 flex-1 flex-col">
        <FormDrawerBody className="gap-3">
          {movedLine}
          {shown.kind === "unknown" ? (
            <p id={UNKNOWN_ID} tabIndex={-1} role="alert" className="text-crimson text-sm outline-none">
              {t("zones.edit.unknown")}
            </p>
          ) : null}
          {saveLine}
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
                  </dl>
                </li>
              ))}
            </ul>
          ) : null}
        </FormDrawerBody>
        <FormDrawerFooter edited={edited} sending={saving}>
          <FormDrawerCancel />
          <Button
            type="button"
            variant="outline"
            disabled={saving}
            onClick={() => {
              setView("form")
              focusOn(REVIEW_BUTTON_ID)
            }}
          >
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
  const refusedAt = (place: CheckPlace) =>
    refusal?.place === place ? fieldRefusal(refusal.problem, read.primaries, t) : null
  return (
    <form key={view} onSubmit={onReview} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody className="gap-6">
        {refusal?.place === "above" ? <ProblemLines problem={refusal.problem} id={PROBLEM_ID} /> : null}
        {movedLine}
        {saveLine}
        <PrimaryCheckFields
          value={inputs}
          onChange={(change) => {
            setInputs({ ...inputs, ...change })
            // The words of the server under a field go with the next edit, and so does the line of
            // an unknown outcome, which holds for the body sent.
            if ((refusal !== null && refusal.place !== "above") || shown.kind === "unknown") setShown({ kind: "none" })
          }}
          pinsError={error === null ? refusedAt("pins") : textOf(error, t)}
          certificateError={refusedAt("clientCertificate")}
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
