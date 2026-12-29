import { useId, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { PanelSection } from "@/components/feedback/states"
import { CopyArea } from "@/components/forms/copy-area"
import { Button } from "@/components/ui/button"
import { Parts } from "@/features/zones/signing/ds-record"
import { Lines } from "@/features/zones/signing/lines"
import { ServersTable } from "@/features/zones/signing/servers-table"
import type {
  EditItem,
  EditRecord,
  EditsView,
  KeyChangeView,
  KeyStep,
  MissingView,
} from "@/features/zones/signing/steps"
import { textOf } from "@/lib/phrase"

type KeyChangeProps = {
  change: KeyChangeView
  busy: boolean
  onRead: () => void
  // The menu beside the title, and what a person can choose under the steps.
  menu?: React.ReactNode
  children?: React.ReactNode
  // What a person can state about a server of the zone, by its address, and about the parent zone.
  servers?: ReadonlyMap<string, React.ReactNode>
  parent?: React.ReactNode
}

// The change of a key of the zone: which key comes and which one goes, the steps with the present one marked,
// what that step waits for, and what a person changes at the parent zone.
export function KeyChange({ change, busy, onRead, menu, children, servers, parent }: KeyChangeProps) {
  const { t } = useTranslation()
  const { head, chosen, steps, lines, waits, missing, edits } = change
  return (
    <PanelSection title={t("zones.signing.steps.title")} aside={menu} className="gap-4 text-sm">
      <div className="flex flex-col gap-1">
        <p className="max-w-prose">{textOf(head, t)}</p>
        {chosen === null ? null : <p className="text-muted-foreground">{textOf(chosen, t)}</p>}
      </div>
      {steps.length === 0 ? null : <Steps steps={steps} />}
      {lines.length === 0 ? null : (
        <div className="flex flex-col gap-2">
          <Lines lines={lines} />
        </div>
      )}
      {edits === null ? null : <Edits edits={edits} busy={busy} onRead={onRead} />}
      {parent}
      {waits.length === 0 ? null : (
        <ul aria-label={t("zones.signing.steps.waitsTitle")} className="flex max-w-prose flex-col gap-2">
          {waits.map((wait) => (
            <li key={wait.id} className="flex flex-col">
              {wait.lines.map((line) => (
                <span key={line.key}>{textOf(line, t)}</span>
              ))}
            </li>
          ))}
        </ul>
      )}
      {missing === null ? null : <Missing missing={missing} stated={servers} />}
      {children}
    </PanelSection>
  )
}

// Each step with its word before it. The present step is the one in the weight of a title.
function Steps({ steps }: { steps: readonly KeyStep[] }) {
  const { t } = useTranslation()
  return (
    <ol
      aria-label={t("zones.signing.steps.stepsTitle")}
      className="flex max-w-prose list-decimal flex-col gap-1.5 pl-5 tabular-nums"
    >
      {steps.map(({ text, mark }) => (
        <li
          key={text.key}
          aria-current={mark === "now" ? "step" : undefined}
          className={mark === "now" ? "font-semibold" : "text-muted-foreground"}
        >
          {mark === null ? null : <>{t(`zones.signing.steps.${mark}`)} </>}
          {textOf(text, t)}
        </li>
      ))}
    </ol>
  )
}

type MissingProps = { missing: MissingView; stated?: ReadonlyMap<string, React.ReactNode> }

function Missing({ missing: { causes, servers, notes }, stated }: MissingProps) {
  const { t } = useTranslation()
  const actions = useMemo(
    () =>
      new Map(
        servers.flatMap(({ id, server, ofZone }) => {
          const action = server === null || !ofZone ? undefined : stated?.get(server)
          return action === undefined ? [] : [[id, action] as const]
        }),
      ),
    [servers, stated],
  )
  return (
    <div className="flex flex-col gap-2">
      <h3 className="font-semibold">{t("zones.signing.steps.missingTitle")}</h3>
      {causes.map((cause) => (
        <p key={cause.key} className="max-w-prose">
          {textOf(cause, t)}
        </p>
      ))}
      {servers.length === 0 ? null : (
        <ServersTable rows={servers} label={t("zones.signing.steps.missingTitle")} actions={actions} />
      )}
      {notes.map((note) => (
        <p key={note.key} className="text-muted-foreground max-w-prose">
          {textOf(note, t)}
        </p>
      ))}
    </div>
  )
}

type EditsProps = { edits: EditsView; busy: boolean; onRead: () => void }

// The edits at the parent zone, in the order of the server. "Read again" stands over the first one, because
// a person reads the list again right before a change.
function Edits({ edits: { title, before, items, after }, busy, onRead }: EditsProps) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-3">
      <h3 className="font-semibold">{textOf(title, t)}</h3>
      <Lines lines={before} />
      <Button type="button" variant="outline" className="self-start" disabled={busy} onClick={onRead}>
        {t("zones.signing.steps.read")}
      </Button>
      {items.length === 0 ? null : (
        <ol className="flex list-decimal flex-col gap-5 pl-5">
          {items.map((item, index) => (
            <li key={`${index} ${keyOf(item)}`}>
              <Edit item={item} />
            </li>
          ))}
        </ol>
      )}
      <Lines lines={after} />
    </div>
  )
}

const keyOf = (item: EditItem) => `${item.kind} ${item.kind === "add" ? item.record.data : item.present.data}`

function Edit({ item }: { item: EditItem }) {
  const { t } = useTranslation()
  const id = useId()
  if (item.kind === "add") {
    const { parts, text } = item.record
    return (
      <div className="flex flex-col gap-3">
        <p className="font-semibold">{textOf(item.title, t)}</p>
        {parts === null ? null : <Parts parts={parts} />}
        <CopyArea id={`${id}-ds`} label={t("zones.signing.ds.line")} text={text} prose />
      </div>
    )
  }
  const notes = item.notes.map((note) => (
    <p key={note.key} className="max-w-prose">
      {textOf(note, t)}
    </p>
  ))
  if (item.kind === "look") {
    return (
      <div className="flex flex-col gap-3">
        <p className="max-w-prose">{textOf(item.first, t)}</p>
        <RecordText record={item.present} />
        {notes}
        {item.known.length === 0 ? null : (
          <>
            <p className="max-w-prose">{t("zones.signing.steps.known")}</p>
            <Records records={item.known} />
          </>
        )}
      </div>
    )
  }
  // The condition stands first, so nobody deletes a record before they read it.
  return (
    <div className="flex flex-col gap-3">
      <p className="max-w-prose">{textOf(item.first, t)}</p>
      <RecordText record={item.present} />
      <p className="font-semibold">{textOf(item.title, t)}</p>
      <Records records={item.records} />
      {notes}
    </div>
  )
}

const Records = ({ records }: { records: readonly EditRecord[] }) =>
  records.map((record) => <RecordText key={record.data} record={record} />)

// A record with no "Copy": one that goes, or one that has to be there first.
function RecordText({ record }: { record: EditRecord }) {
  return (
    <p dir="ltr" className="bg-muted rounded-lg p-3 font-mono wrap-anywhere">
      {record.text}
    </p>
  )
}
