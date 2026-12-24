import { type FormEvent, type ReactNode, useEffect, useEffectEvent, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { HelpTip } from "@/components/forms/help-tip"
import { TextField } from "@/components/forms/text-field"
import { type WriteNotice, type WriteRefusal, WriteReview } from "@/components/forms/write-review"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Textarea } from "@/components/ui/textarea"
import type { Problem } from "@/lib/api/problem"
import type { ConvertZone, ZoneRow } from "@/lib/api/zones"
import { writeView, type WriteView } from "@/lib/drafts/write"
import type { Phrase } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import { ListField } from "@/features/zones/list-field"
import { SchemeChoice } from "@/features/zones/scheme-choice"
import { addressesIdOf, refusedIdOf, StubServers } from "@/features/zones/stub/stub-servers"
import { fieldRefusal, refusedRow, UNREADABLE_BODY } from "@/features/zones/outcome"
import { noTagProblem } from "@/features/zones/remove"
import { needsAddresses } from "@/features/zones/view"
import {
  becomesStub,
  type ConvertCheck,
  convertBody,
  convertCheckLines,
  type ConvertDraft,
  convertEdited,
  convertMissing,
  convertNotes,
  type ConvertPlace,
  convertReview,
  convertStart,
  type ConvertTarget,
  dropsRecords,
  freeId,
  journalHint,
  kindNow,
  targetOfBody,
  targetsOf,
  type ZoneKindNow,
} from "@/features/zones/convert/convert"
import type { Convert } from "@/features/zones/convert/use-convert"

const SERVER_ID = "convert-server"
const PROBLEM_ID = "convert-problem"
const CHANGED_ID = "convert-changed"

type ConvertPanelProps = {
  convert: Convert
  // The latest read of the zone, with the tag of its revision.
  zone: ZoneRow
  tag: string | undefined
  // The ids of the list of the zones, or null where the list is not read.
  ids: readonly string[] | null
  // Why the convert waits: a change in the draft of the records, its save or
  // an import that sends. Null where it can send.
  blocked: Phrase | null
  // "Download zone file" of the page, offered where the change drops the
  // records of a primary.
  download: ReactNode
}

// "Change kind" of the page of one zone, in the form drawer beside the page:
// the new kind and its fields, and the id, then the review with the check of
// the server in the same drawer. The form lives inside the drawer, so each
// open starts from the read.
export function ConvertPanel({ convert, zone, ...rest }: ConvertPanelProps) {
  const { t } = useTranslation()
  const name = withoutFinalDot(zone.name)
  const [reviewing, setReviewing] = useState(false)
  const [wasOpen, setWasOpen] = useState(convert.open)
  if (convert.open !== wasOpen) {
    setWasOpen(convert.open)
    if (convert.open) setReviewing(false)
  }
  return (
    <FormDrawer
      open={convert.open}
      title={reviewing ? t("settings.reviewTitle") : t("zones.convert.title", { name })}
      onClose={() => convert.setOpen(false)}
    >
      <ConvertForm convert={convert} zone={zone} name={name} onReview={setReviewing} {...rest} />
    </FormDrawer>
  )
}

type FormProps = Omit<ConvertPanelProps, "zone"> & {
  zone: ZoneRow
  name: string
  onReview: (reviewing: boolean) => void
}

// The words of the server at their place in the form.
type Shown = { problem: Problem; place: ConvertPlace } | null

// What the last save gave, which the review shows: the words of the server
// above the change, the line of a stale read, or the line of an outcome that
// is not known.
type Sent = { kind: "problem"; problem: Problem } | { kind: "stale" } | { kind: "unknown" } | null

const TARGET_WORDS: Readonly<Record<ConvertTarget, { label: string; help: string }>> = {
  primary: { label: "zones.convert.target.primary", help: "zones.convert.target.primaryHelp" },
  learned: { label: "zones.convert.target.learned", help: "zones.convert.target.learnedHelp" },
  listed: { label: "zones.convert.target.listed", help: "zones.convert.target.listedHelp" },
  secondary: { label: "zones.convert.target.secondary", help: "zones.convert.target.secondaryHelp" },
}

const NOW_WORDS: Readonly<Record<ZoneKindNow, string>> = {
  primary: "zones.convert.now.primary",
  learned: "zones.convert.now.learned",
  static: "zones.convert.now.static",
  secondary: "zones.convert.now.secondary",
}

// The line under the fields of a new primary: where its records come from.
const PRIMARY_LINES: Readonly<Record<ZoneKindNow, string>> = {
  primary: "zones.convert.primaryRecords",
  learned: "zones.convert.primaryRecords",
  static: "zones.convert.primaryRecordsStatic",
  secondary: "zones.convert.primaryRecordsCopy",
}

function ConvertForm({ convert, zone, name, tag, ids, blocked, download, onReview }: FormProps) {
  const { t } = useTranslation()
  const id = useId()
  const ids_ = { primaries: `${id}-primaries`, addresses: `${id}-addresses`, servers: `${id}-servers` }
  const sending = convert.sending
  // The kind of the zone that the form stands on. A read that changes it
  // under the panel takes the form back to its start, with a line.
  const [opened, setOpened] = useState<ZoneKindNow>(() => kindNow(zone) ?? "primary")
  const [start, setStart] = useState<ConvertDraft>(() => convertStart(zone, ids))
  const [draft, setDraftState] = useState<ConvertDraft>(start)
  const [changedUnder, setChangedUnder] = useState(false)
  const [view, setView] = useState<WriteView>({ kind: "form" })
  const [reviewed, setReviewed] = useState<ConvertZone | null>(null)
  const [check, setCheck] = useState<ConvertCheck | null>(null)
  const [checkedTag, setCheckedTag] = useState<string | null>(null)
  const [sent, setSent] = useState<Sent>(null)
  const [shown, setShown] = useState<Shown>(null)
  const [missing, setMissing] = useState<number | null>(null)
  const controller = useRef<AbortController | null>(null)
  const nameServerRef = useRef<HTMLInputElement>(null)
  const idRef = useRef<HTMLInputElement>(null)
  // The element that takes the focus after a step, and a count that moves it
  // again when the same element comes twice.
  const [focus, setFocus] = useState<{ target: string; count: number } | null>(null)
  const focusOn = (target: string) => setFocus((current) => ({ target, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus === null) return
    const element = focus.target === "id" ? idRef.current : focus.target === "nameServer" ? nameServerRef.current : null
    ;(element ?? document.getElementById(focus.target))?.focus()
  }, [focus])

  // The list of the zones can come after the form opened. While the user
  // has not typed an id, the free id of a journal follows it, and so does the
  // start, so a close does not count it as a change.
  const [listRead, setListRead] = useState(ids !== null)
  if (!listRead && ids !== null) {
    setListRead(true)
    if (journalHint(zone) && draft.id === start.id) {
      const free = freeId(zone.id, ids)
      setStart({ ...start, id: free })
      setDraftState({ ...draft, id: free })
    }
  }

  const now = kindNow(zone)
  if (now !== null && now !== opened) {
    const fresh = convertStart(zone, ids)
    setOpened(now)
    setStart(fresh)
    setDraftState(fresh)
    setChangedUnder(true)
    setView({ kind: "form" })
    setCheck(null)
    setSent(null)
    setShown(null)
    focusOn(CHANGED_ID)
  }

  // Every edit goes through here. The words of the server under a field go,
  // because the place may no longer hold.
  function setDraft(next: ConvertDraft) {
    setMissing(null)
    if (shown?.place.kind === "field") setShown(null)
    setDraftState(next)
  }

  function go(next: WriteView) {
    setView(next)
  }
  // The drawer names the review in its title.
  useEffect(() => onReview(view.kind === "review"), [view.kind, onReview])

  // The check that the review asks for: its body and the tag of the read.
  // Each ask is a new object, so the same body checks again.
  const [asked, setAsked] = useState<{ body: ConvertZone; tag: string } | null>(null)
  // The check that runs before stops as the effect of the new ask starts.
  function runCheck(body: ConvertZone, at: string) {
    setCheck({ kind: "checking" })
    setCheckedTag(at)
    setAsked({ body, tag: at })
  }
  // The answer keeps the tag that the check sent. Where that is an older tag
  // of the pending send, the panel checks again at once on the tag of the read.
  const sendCheck = useEffectEvent((ask: { body: ConvertZone; tag: string }, run: AbortController) => {
    void convert.check(ask.body, ask.tag, run.signal).then((answer) => {
      if (run.signal.aborted || answer === null || answer.kind === "landed") return
      setCheckedTag(answer.sent)
      setCheck(answer)
    })
  })
  useEffect(() => {
    if (asked === null) return
    const run = new AbortController()
    controller.current = run
    sendCheck(asked, run)
    return () => run.abort()
  }, [asked])

  // A new read while the review shows runs the check again on its tag, but
  // only while the panel is open, the read keeps the kind that the form stands
  // on, and the review can still send.
  const sameKind = now === null || now === opened
  if (convert.open && sameKind && view.kind === "review" && reviewed !== null && tag !== undefined && !sending) {
    if (checkedTag !== null && checkedTag !== tag) runCheck(reviewed, tag)
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (sending) return
    const row = convertMissing(draft, zone.name)
    if (row !== null) {
      setMissing(row)
      return focusOn(addressesIdOf(SERVER_ID, row))
    }
    if (tag === undefined) {
      setShown({ problem: noTagProblem(), place: { kind: "above" } })
      return focusOn(PROBLEM_ID)
    }
    const body = convertBody(draft, zone)
    setReviewed(body)
    setSent(null)
    setShown(null)
    setChangedUnder(false)
    go(writeView(view, { kind: "review" }))
    runCheck(body, tag)
  }

  function back() {
    controller.current?.abort()
    // A refusal of the check at a field goes under that field.
    if (check?.kind === "refused" && check.place.kind === "field") {
      setShown({ problem: check.problem, place: check.place })
      focusOn(fieldTarget(check.problem, check.place))
    }
    setCheck(null)
    go(writeView(view, { kind: "back" }))
  }

  function fieldTarget(problem: Problem, place: ConvertPlace): string {
    if (place.kind === "above") return PROBLEM_ID
    switch (place.field) {
      case "id":
      case "nameServer":
        return place.field
      case "primaries":
        return ids_.primaries
      case "addresses":
        return ids_.addresses
      case "servers": {
        const server = refusedRow(problem, draft.servers)
        return server === null ? `${ids_.servers}-error` : refusedIdOf(SERVER_ID, server)
      }
      case "serial":
        return `${id}-serial-error`
    }
  }

  // Each save takes a new number, so the answer of a "Read again" that a save
  // came after is dropped.
  const saves = useRef(0)
  async function send() {
    if (reviewed === null || tag === undefined || blocked !== null) return
    saves.current += 1
    controller.current?.abort()
    // The check that ran goes, so its busy line does not stay over the save.
    if (check?.kind === "checking") setCheck(null)
    const step = await convert.save(reviewed, tag)
    if (step === null) return
    switch (step.kind) {
      case "form":
        setShown({ problem: step.problem, place: step.place })
        setCheck(null)
        go(writeView(view, { kind: "back" }))
        return focusOn(fieldTarget(step.problem, step.place))
      case "review":
        return setSent({ kind: "problem", problem: step.problem })
      case "stale":
        // The page reads the zone, and the check runs again on its tag.
        return setSent({ kind: "stale" })
      case "unknown":
        return setSent({ kind: "unknown" })
      default:
        // The hook closed the panel.
        return
    }
  }

  // "Read again" of an outcome that is not known: the check of the pending
  // key. A convert that did not land drops the line, and the check shows
  // what the server says of the change now.
  // "Change kind" stays on, and a save that starts meanwhile wins: the
  // answer of the read is for the state before that save.
  const [resolving, setResolving] = useState(false)
  async function readAgain() {
    if (resolving) return
    setResolving(true)
    const before = saves.current
    try {
      const answer = await convert.resolve(tag)
      if (answer === null || answer.kind === "landed" || saves.current !== before) return
      setCheckedTag(answer.sent)
      setCheck(answer)
      if (answer.kind === "accepted") setSent(null)
    } finally {
      setResolving(false)
    }
  }

  if (view.kind === "review" && reviewed !== null) {
    const target = targetOfBody(reviewed)
    const review = convertReview(zone, reviewed, check)
    // The words that "Back" puts under the field, where those of the server speak of the body.
    const unreadable =
      check?.kind === "refused" && check.place.kind === "field" && check.problem.type === UNREADABLE_BODY
        ? fieldRefusal(check.problem, [], t)
        : undefined
    const refusal: WriteRefusal | null =
      sent?.kind === "problem"
        ? { problem: sent.problem, field: false, phrase: null }
        : check?.kind === "refused"
          ? { problem: check.problem, field: check.place.kind === "field", phrase: null, text: unreadable }
          : check?.kind === "failed"
            ? { problem: check.problem, field: false, phrase: null }
            : null
    const notice: WriteNotice | null =
      sent?.kind === "unknown"
        ? { phrase: { key: "zones.convert.unknown", values: {} }, onReadAgain: () => void readAgain(), busy: resolving }
        : sent?.kind === "stale"
          ? { phrase: { key: "zones.convert.stale", values: { name } } }
          : null
    return (
      <WriteReview
        from={{ kind: "form", open: convert.open, onBack: back }}
        line={review.line}
        facts={review.facts}
        notes={convertNotes(opened, reviewed, zone.id)}
        action="zones.convert.action"
        destructive={dropsRecords(opened, target)}
        sending={sending}
        blocked={blocked}
        refusal={refusal}
        notice={notice}
        check={convertCheckLines(resolving ? { kind: "checking" } : check)}
        onSend={() => void send()}
      />
    )
  }

  const placed = (field: Exclude<ConvertPlace, { kind: "above" }>["field"]) =>
    shown !== null && shown.place.kind === "field" && shown.place.field === field
      ? fieldRefusal(shown.problem, [], t)
      : null
  // The words about one server stand in its row, and those about the whole list under the rows.
  const serversError = placed("servers")
  const server = shown === null || serversError === null ? null : refusedRow(shown.problem, draft.servers)
  const above = shown !== null && shown.place.kind === "above" ? shown.problem : null
  const targets = targetsOf(opened)
  const hint = journalHint(zone)
  return (
    <form onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {changedUnder ? (
          <p id={CHANGED_ID} tabIndex={-1} role="status" className="text-ochre text-sm outline-none">
            {t("zones.convert.changedUnder", { name, kind: t(NOW_WORDS[opened]) })}
          </p>
        ) : null}
        <ProblemLines problem={above} id={PROBLEM_ID} />
        <fieldset disabled={sending} className="flex flex-col gap-4">
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 text-sm">
            <dt className="text-muted-foreground">{t("zones.convert.nowLabel")}</dt>
            <dd>{t(NOW_WORDS[opened])}</dd>
          </dl>
          <FieldSet>
            <FieldLegend id={`${id}-target`} variant="label">
              {t("zones.convert.newKind")}
            </FieldLegend>
            <RadioGroup
              aria-labelledby={`${id}-target`}
              value={draft.target}
              onValueChange={(next) => {
                const found = targets.find((item) => item === next)
                if (found !== undefined) setDraft({ ...draft, target: found })
              }}
              className="gap-3"
            >
              {targets.map((item) => (
                <div key={item} className="flex flex-col gap-1">
                  <Label>
                    <RadioGroupItem value={item} aria-describedby={`${id}-${item}`} />
                    {t(TARGET_WORDS[item].label)}
                  </Label>
                  <p id={`${id}-${item}`} className="text-muted-foreground pl-6 text-sm">
                    {t(TARGET_WORDS[item].help, { word: t("zones.stub.static") })}
                  </p>
                </div>
              ))}
            </RadioGroup>
          </FieldSet>
          {draft.target === "learned" || draft.target === "secondary" ? (
            <ListField
              id={ids_.primaries}
              label="zones.stub.primaries"
              help={draft.target === "secondary" ? "zones.newSecondary.primariesHelp" : "zones.stub.primariesHelp"}
              value={draft.primaries}
              onChange={(primaries) => setDraft({ ...draft, primaries })}
              error={placed("primaries")}
              rows={3}
            />
          ) : null}
          {draft.target === "secondary" ? (
            <p className="text-muted-foreground text-sm">
              {t("zones.convert.firstCopy")} {t("zones.convert.secondarySettings")}
            </p>
          ) : null}
          {draft.target === "listed" ? (
            <div className="flex flex-col gap-2">
              <StubServers
                apex={zone.name}
                servers={draft.servers}
                onServers={(servers) => setDraft({ ...draft, servers })}
                idPrefix={SERVER_ID}
                missing={missing}
                refusal={server === null || serversError === null ? null : { ...server, text: serversError }}
              />
              {serversError === null || server !== null ? null : (
                <p
                  id={`${ids_.servers}-error`}
                  tabIndex={-1}
                  role="alert"
                  className="text-crimson text-sm outline-none"
                >
                  {serversError}
                </p>
              )}
            </div>
          ) : null}
          {draft.target === "primary" ? (
            <>
              {opened === "secondary" ? null : (
                <TextField
                  label="zones.nameServer"
                  help="zones.nameServerHelp"
                  value={draft.nameServer}
                  onChange={(nameServer) => setDraft({ ...draft, nameServer })}
                  autoComplete="off"
                  error={placed("nameServer")}
                  inputRef={nameServerRef}
                />
              )}
              {opened !== "secondary" && needsAddresses(zone.name, draft.nameServer) ? (
                <Field data-invalid={placed("addresses") === null ? undefined : true}>
                  <FieldLabel htmlFor={ids_.addresses}>{t("zones.addresses")}</FieldLabel>
                  <Textarea
                    id={ids_.addresses}
                    value={draft.addresses}
                    onChange={(event) => setDraft({ ...draft, addresses: event.target.value })}
                    rows={3}
                    spellCheck={false}
                    autoComplete="off"
                    className="font-mono"
                    aria-invalid={placed("addresses") === null ? undefined : true}
                    aria-describedby={`${ids_.addresses}-help${placed("addresses") === null ? "" : ` ${ids_.addresses}-error`}`}
                  />
                  <FieldDescription id={`${ids_.addresses}-help`}>{t("zones.addressesHelp")}</FieldDescription>
                  {placed("addresses") === null ? null : (
                    <FieldError id={`${ids_.addresses}-error`}>{placed("addresses")}</FieldError>
                  )}
                </Field>
              ) : null}
              <SchemeChoice value={draft.serial} onChange={(serial) => setDraft({ ...draft, serial })} />
              {placed("serial") === null ? null : (
                <p id={`${id}-serial-error`} tabIndex={-1} role="alert" className="text-crimson text-sm outline-none">
                  {placed("serial")}
                </p>
              )}
              <p className="text-muted-foreground text-sm">{t(PRIMARY_LINES[opened])}</p>
            </>
          ) : null}
          <div className="flex flex-col gap-2">
            <TextField
              label="zones.id"
              help="zones.convert.idHelp"
              value={draft.id}
              onChange={(next) => setDraft({ ...draft, id: next })}
              autoComplete="off"
              required
              error={placed("id")}
              inputRef={idRef}
            />
            {hint ? (
              <div className="flex items-start gap-1">
                <p className="text-ochre text-sm">{t("zones.convert.journal", { id: zone.id })}</p>
                <HelpTip
                  label={t("zones.convert.journalTitle")}
                  help={t("zones.convert.journalHelp", { id: zone.id })}
                  about={t("zones.convert.journalAbout")}
                />
              </div>
            ) : null}
          </div>
          {becomesStub(opened, draft.target) ? (
            <p className="text-muted-foreground text-sm">{t("zones.stub.defaults")}</p>
          ) : null}
          {dropsRecords(opened, draft.target) ? (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              {download}
              <span className="text-muted-foreground text-sm">
                {t("zones.convert.recordsGo", { count: zone.records ?? 0 })}
              </span>
            </div>
          ) : null}
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={convertEdited(start, draft)} sending={sending}>
        <FormDrawerCancel />
        <Button type="submit" disabled={sending} aria-busy={sending}>
          {t("settings.review")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
