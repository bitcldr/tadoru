"use client"

import { RiErrorWarningFill, RiPencilFill, RiQuestionFill, type RemixiconComponentType } from "@remixicon/react"
import { useRouter, useSearchParams } from "next/navigation"
import { Suspense, useEffect, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Failure, Loading } from "@/components/feedback/states"
import { conflictId } from "@/components/settings/conflict"
import { Setting, settingId } from "@/components/settings/field"
import { Review } from "@/components/settings/review"
import { SaveBar } from "@/components/settings/save-bar"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useSession } from "@/contexts/session"
import { type Refusal, useSettingsForm } from "@/hooks/use-settings-form"
import { problemMessage, type Translate } from "@/lib/feedback/problem-message"
import type { Conflict, Choice } from "@/lib/settings/conflicts"
import { type Changes, type Draft, revisionOf } from "@/lib/settings/draft"
import { fieldsOf, type SettingsFile } from "@/lib/settings/fields"
import { historyHref, otherSettings } from "@/lib/settings/form"
import { OTHER_TAB, parseTab, type TabMark, tabMarks, tabOf, tabsOf } from "@/lib/settings/tabs"
import { inputOf, type Input } from "@/lib/settings/values"
import { canWrite } from "@/lib/session/store"

// The words of the header of each file: settings.dns and settings.node.
const PAGE: Record<SettingsFile, string> = { server: "dns", node: "node" }

// The line above the form for a refusal with no field.
const REFUSAL_ID = "settings-refusal"

// A settings form: the header with the running revision and "Read again",
// the tabs with their sections, and the save bar. The form keeps one draft
// for all its tabs (ADR-024). The DNS page
// and the This node page are this form with another file. The design is in
// docs/04-server/01-forms.md, under "The form". A viewer sees each value as
// text, with no input and no save bar (ADR-007).
export function SettingsForm({ file }: { file: SettingsFile }) {
  const { t } = useTranslation()
  const session = useSession()
  const router = useRouter()
  const form = useSettingsForm(file)
  const { panel, reading, readAgain, draft, changes, count, edit, discard } = form
  const { conflicts, merged, waiting, pick, saving, save, refusal, unknown } = form
  const writer = session !== null && canWrite(session.identity.role)
  const revision = revisionOf(draft?.etag)

  // A refusal with no field scrolls to the line above the form. The tabs
  // open the tab of a refused field and focus it.
  useEffect(() => {
    if (refusal === null || refusal.field !== null) return
    const target = document.getElementById(REFUSAL_ID)
    target?.scrollIntoView({ block: "center" })
    target?.focus({ preventScroll: true })
  }, [refusal])

  const onSave = () =>
    save((saved) => ({
      label: t("settings.showInHistory"),
      onClick: () => router.push(historyHref(saved)),
    }))

  let body: React.ReactNode
  if (draft === null) {
    body =
      panel.problem && !reading ? (
        <Failure problem={panel.problem} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={8} className="h-16 max-w-3xl" />
      )
  } else {
    body = (
      // The container of the fields: a field has two columns when the form
      // is 56rem wide or more (ADR-025).
      <div className="@container flex min-w-0 flex-col gap-6">
        {panel.problem ? (
          <p role="alert" className="text-crimson text-sm font-medium">
            {problemMessage(panel.problem, t).title}
          </p>
        ) : null}
        {unknown ? (
          <p role="alert" className="text-crimson text-sm font-medium">
            {t("settings.unknown")}
          </p>
        ) : null}
        {refusal !== null && refusal.field === null ? <RefusalLine refusal={refusal} /> : null}
        {/* The static export needs a Suspense boundary around useSearchParams. */}
        <Suspense fallback={<Loading rows={8} className="h-16 max-w-3xl" />}>
          <FormTabs
            file={file}
            draft={draft}
            changes={changes}
            conflicts={conflicts}
            merged={merged}
            waiting={waiting}
            refusal={refusal}
            writer={writer}
            onInput={edit}
            onPick={pick}
          />
        </Suspense>
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-6 px-4 pt-8 pb-8 md:px-8">
      <header className="flex flex-col gap-2">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <h1 className="text-2xl font-semibold">{t(`settings.${PAGE[file]}.title`)}</h1>
          <p className="text-muted-foreground font-mono text-sm">{t(`settings.${PAGE[file]}.file`)}</p>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-muted-foreground text-sm tabular-nums">
            {revision === null ? null : t("settings.header.revision", { revision })}
          </p>
          <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
            {t("settings.readAgain")}
          </Button>
        </div>
      </header>
      {body}
      {writer && count > 0 && draft !== null ? (
        <SaveBar
          count={count}
          waiting={waiting.length}
          onDiscard={discard}
          review={
            <Review
              file={file}
              changes={changes.changes}
              blocked={Object.keys(changes.errors).length > 0 || waiting.length > 0}
              tagged={draft.etag !== undefined}
              saving={saving}
              onSave={onSave}
            />
          }
        />
      ) : null}
    </div>
  )
}

type FormTabsProps = {
  file: SettingsFile
  draft: Draft
  changes: Changes
  conflicts: readonly Conflict[]
  // The conflicts of the last merge, for the focus.
  merged: readonly string[]
  // The conflicts that wait for a pick, for the marks of the tabs.
  waiting: readonly string[]
  refusal: Refusal | null
  writer: boolean
  onInput: (key: string, input: Input) => void
  onPick: (key: string, pick: Choice) => void
}

const MARKS: Record<TabMark, { icon: RemixiconComponentType; color: string }> = {
  error: { icon: RiErrorWarningFill, color: "text-crimson" },
  conflict: { icon: RiQuestionFill, color: "text-ochre" },
  changed: { icon: RiPencilFill, color: "text-primary" },
}

// The tabs of the file, each with its sections, then "Other settings" for
// the settings of the answer that the table does not know. The active tab
// is ?tab= in the address. A field that the server refused, or the first
// setting in conflict after a merge, opens its tab and takes the focus.
function FormTabs(props: FormTabsProps) {
  const { file, draft, changes, conflicts, merged, waiting, refusal, writer, onInput, onPick } = props
  const { t } = useTranslation()
  const others = otherSettings(draft.base, file)
  const tabs = tabsOf(file, others.length > 0)
  const active = parseTab(file, useSearchParams().get("tab"), others.length > 0)
  const errors = Object.keys(changes.errors)
  if (refusal?.field) errors.push(refusal.field)
  const marks = tabMarks(file, draft, { errors, conflicts: waiting })

  // The key of the setting that takes the focus once its tab shows.
  const target = useRef<string | null>(null)
  useEffect(() => {
    if (refusal?.field) target.current = refusal.field
  }, [refusal])
  useEffect(() => {
    const [first] = merged
    if (first !== undefined) target.current = first
  }, [merged])
  useEffect(() => {
    const key = target.current
    if (key === null) return
    const tab = tabOf(file, key)
    if (tab !== null && tab !== active) {
      openTab(tab)
      return
    }
    target.current = null
    // A field in conflict gives the focus to its first choice.
    const id = settingId({ file, key })
    const choice = document.getElementById(conflictId(id))?.querySelector<HTMLElement>("[role=radio]")
    const field = choice ?? document.getElementById(id)
    field?.scrollIntoView({ block: "center" })
    field?.focus({ preventScroll: true })
  }, [refusal, merged, active, file])

  return (
    <Tabs value={active} onValueChange={(value) => openTab(String(value))} className="gap-6">
      {/* On a phone the list scrolls sideways in its own box. */}
      <div className="-m-1 overflow-x-auto p-1">
        <TabsList aria-label={t("settings.tabs")}>
          {tabs.map((tab) => (
            <TabsTrigger key={tab.id} value={tab.id} className="flex-none px-2.5">
              {t(tab.label)}
              <Mark mark={marks[tab.id]} />
            </TabsTrigger>
          ))}
        </TabsList>
      </div>
      {tabs.map((tab) => (
        <TabsContent key={tab.id} value={tab.id} className="flex flex-col gap-10">
          {tab.id === OTHER_TAB ? (
            <OtherSettings others={others} />
          ) : (
            tab.sections.map((section) => (
              <Section key={section} id={section} title={t(`settingsSections.${file}.${section}`)}>
                {fieldsOf(file)
                  .filter((field) => field.section === section)
                  .map((field) => {
                    const value = draft.base[field.key]
                    const edited = draft.edits[field.key]
                    return (
                      <Setting
                        key={field.key}
                        field={field}
                        value={value}
                        input={edited ?? inputOf(field, value)}
                        changed={edited !== undefined}
                        error={changes.errors[field.key]}
                        refusal={refusal?.field === field.key ? refusalText(refusal, t) : undefined}
                        conflict={conflicts.find((conflict) => conflict.key === field.key)}
                        writer={writer}
                        onInput={onInput}
                        onPick={onPick}
                      />
                    )
                  })}
              </Section>
            ))
          )}
        </TabsContent>
      ))}
    </Tabs>
  )
}

// The tab goes into the address with replaceState, which Next.js keeps in
// step with useSearchParams. Back then leaves the page, and does not walk
// through the tabs.
function openTab(id: string) {
  window.history.replaceState(null, "", `?tab=${id}`)
}

// The mark of a tab: an icon in its color, with its words for a screen
// reader. A color alone fails a reader who cannot see it.
function Mark({ mark }: { mark: TabMark | undefined }) {
  const { t } = useTranslation()
  if (mark === undefined) return null
  const { icon: Icon, color } = MARKS[mark]
  return <Icon role="img" aria-label={t(`settings.tabMark.${mark}`)} className={`size-3.5 ${color}`} />
}

// The settings of the answer that the table does not know, read-only.
function OtherSettings({ others }: { others: { key: string; value: unknown }[] }) {
  const { t } = useTranslation()
  return (
    <Section id="other" title={t("settings.otherSettings")}>
      <p className="text-muted-foreground text-sm">{t("settings.otherHelp")}</p>
      <dl className="flex flex-col gap-3">
        {others.map(({ key, value }) => (
          <div key={key} className="flex flex-col gap-0.5">
            <dt className="font-mono text-sm font-medium">{key}</dt>
            <dd className="text-muted-foreground font-mono text-sm break-all">{JSON.stringify(value)}</dd>
          </div>
        ))}
      </dl>
    </Section>
  )
}

// The words of the server for a refused save: its detail, or its title.
function refusalText(refusal: Refusal, t: Translate): string {
  const { title, detail } = problemMessage(refusal.problem, t)
  return detail ?? title
}

// A refusal with no field, such as the replay of a refused save
// (already-refused), above the first section with the words of the server.
function RefusalLine({ refusal }: { refusal: Refusal }) {
  const { t } = useTranslation()
  const { title, detail } = problemMessage(refusal.problem, t)
  return (
    <div id={REFUSAL_ID} tabIndex={-1} role="alert" className="text-crimson flex flex-col gap-1 text-sm outline-none">
      <p className="font-medium">{title}</p>
      {detail ? <p>{detail}</p> : null}
    </div>
  )
}

function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <section id={`section-${id}`} aria-labelledby={`section-${id}-title`} className="flex scroll-mt-4 flex-col gap-6">
      <h2 id={`section-${id}-title`} className="text-lg font-semibold">
        {title}
      </h2>
      {children}
    </section>
  )
}
