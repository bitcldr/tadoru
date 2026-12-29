import { Fragment, useEffect, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { Failure, Loading, ProblemLines, StaleProblem } from "@/components/feedback/states"
import { resolutionInput } from "@/features/settings/catalog"
import { conflictId } from "@/features/settings/conflict"
import { Setting } from "@/features/settings/field"
import { sectionId, settingId } from "@/features/settings/find"
import { type FocusAsk, focusTarget } from "@/features/settings/focus"
import { Review } from "@/features/settings/review"
import { IdentityRow } from "@/features/settings/identity-row"
import { SecretRow } from "@/features/settings/secret"
import { IDENTITY_ROW } from "@/features/settings/transfer-identity"
import { SaveBar } from "@/components/forms/save-bar"
import { TabMarkIcon } from "@/components/forms/tab-mark"
import { fieldsInDraft } from "@/features/settings/blocking"
import { Button } from "@/components/ui/button"
import { PageTab } from "@/components/shell/page-tab"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useSession } from "@/contexts/session"
import { useAuditAction } from "@/hooks/use-audit-action"
import { useAddressTab, useOpenTab } from "@/hooks/use-address-tab"
import { useFind } from "@/features/settings/use-find"
import { useSettingsForm } from "@/features/settings/use-settings-form"
import { problemText } from "@/lib/feedback/problem-message"
import { can, type Section as RightSection } from "@/lib/session/rights"
import { isAdmin, type Session } from "@/lib/session/store"
import type { Choice, Conflict } from "@/lib/drafts/conflicts"
import type { Changes, Draft } from "@/lib/drafts/draft"
import { type Field as SettingField, SECRETS, type SettingsFile } from "@/lib/drafts/fields"
import { changedKeys, type OtherSetting, otherSettings } from "@/lib/drafts/form"
import type { Refusal } from "@/lib/drafts/outcome"
import { OTHER_TAB, parseTab, tabMarks, tabOf, tabsOf } from "@/lib/drafts/tabs"
import { inheritedPhrase, type Input, inputOf } from "@/lib/drafts/values"

// The words of the header of each file: settings.dns, settings.node and
// settings.blocking.
const PAGE: Record<SettingsFile, string> = { server: "dns", node: "node", blocking: "blocking" }

// The part of the server that holds each file, whose right changes it.
const SECTION: Record<SettingsFile, RightSection> = { server: "resolver", node: "node", blocking: "blocking" }

// The line above the tabs for a refusal with no field of this form, such as
// the replay of a refused save (already-refused), or a setting of the other
// file.
const REFUSAL_ID = "settings-refusal"

// No refusal and no merge has asked for the focus yet.
const NO_ASK: FocusAsk = { refusal: null, merged: [] }

// A settings form: the header with the name of the file and "Read again",
// the tabs with their sections, and the save bar. The form keeps one draft
// for all its tabs. The DNS page and the This node page are this form with
// another file. A viewer sees each value as text, with no input and no
// save bar.
export function SettingsForm({ file, scope }: { file: SettingsFile; scope?: readonly string[] }) {
  const { t } = useTranslation()
  const session = useSession()
  const inAudit = useAuditAction()
  const form = useSettingsForm(file, scope)
  const { panel, reading, readAgain, fields, noRules, draft, changes, count, edit, discard } = form
  const { conflicts, merged, waiting, pick, saving, save, refusal, unknown, check, startCheck, closeCheck } = form
  const writer = can(session, SECTION[file], "modify")

  // A refusal with no field scrolls to the line above the form. The tabs
  // open the tab of a refused field and focus it.
  useEffect(() => {
    if (refusal === null || refusal.field !== null) return
    const target = document.getElementById(REFUSAL_ID)
    target?.scrollIntoView({ block: "center" })
    target?.focus({ preventScroll: true })
  }, [refusal])

  const onSave = () => save(inAudit)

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
      // is 56rem wide or more.
      <div className="@container flex min-w-0 flex-col gap-6">
        <StaleProblem problem={panel.problem} />
        {/* Without the rules of the server, no field shows its limits, and
            no change says that it waits for a restart. */}
        {noRules ? <p className="text-ochre text-sm">{t("settings.noRules")}</p> : null}
        {unknown ? (
          <p role="alert" className="text-crimson text-sm">
            {t("settings.unknown")}
          </p>
        ) : null}
        {refusal !== null && refusal.field === null ? <ProblemLines problem={refusal.problem} id={REFUSAL_ID} /> : null}
        <FormTabs
          file={file}
          fields={fields}
          draft={draft}
          changes={changes}
          conflicts={conflicts}
          merged={merged}
          waiting={waiting}
          refusal={refusal}
          writer={writer}
          admin={isAdmin(session)}
          session={session}
          onInput={edit}
          onPick={pick}
        />
      </div>
    )
  }

  return (
    <Page>
      <PageHeader
        title={t(`settings.${PAGE[file]}.title`)}
        about={t(`settings.${PAGE[file]}.intro`)}
        facts={
          <>
            {t("settings.fileLabel")} <span className="font-mono">{t(`settings.${PAGE[file]}.file`)}</span>
          </>
        }
        actions={
          <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
            {t("settings.readAgain")}
          </Button>
        }
      />
      {body}
      {count > 0 && draft !== null ? (
        <SaveBar
          count={count}
          waiting={writer ? waiting.length : 0}
          onDiscard={discard}
          review={
            writer ? (
              <Review
                file={file}
                fields={fields}
                changes={changes.changes}
                blocked={Object.keys(changes.errors).length > 0 || waiting.length > 0}
                tagged={draft.etag !== undefined}
                saving={saving}
                check={check}
                onOpen={startCheck}
                onClose={closeCheck}
                onSave={onSave}
              />
            ) : null
          }
        />
      ) : null}
    </Page>
  )
}

type FormTabsProps = {
  file: SettingsFile
  fields: readonly SettingField[]
  draft: Draft
  changes: Changes
  conflicts: readonly Conflict[]
  // The conflicts of the last merge, for the focus.
  merged: readonly string[]
  // The conflicts that wait for a pick, for the marks of the tabs.
  waiting: readonly string[]
  refusal: Refusal | null
  writer: boolean
  // An admin alone changes a field with adminOnly.
  admin: boolean
  // The rights pick what the row of a secret shows: who can only view gets no read, and only an admin a button.
  session: Session | null
  onInput: (key: string, input: Input) => void
  onPick: (key: string, pick: Choice) => void
}

// The tabs of the file, each with its sections, then "Other settings" for
// the settings of the answer that the table does not know. The active tab
// is ?tab= in the address. A field that the server refused, or the first
// setting in conflict after a merge, opens its tab and takes the focus.
function FormTabs(props: FormTabsProps) {
  const { file, draft, changes, conflicts, merged, waiting, refusal, writer, admin, session, onInput, onPick } = props
  // The fields that the draft shows, such as the addresses of blocking.toml
  // only with the mode address. A field in conflict or refused always shows.
  const shownAnyway = [...conflicts.map((conflict) => conflict.key), ...(refusal?.field ? [refusal.field] : [])]
  const fields = fieldsInDraft(file, props.fields, draft, shownAnyway)
  // An edit of the layout of an access list alone, such as a new empty row,
  // gives no mark.
  const changed = changedKeys(draft)
  const { t } = useTranslation()
  const others = otherSettings(draft.base, file)
  const tabs = tabsOf(file, others.length > 0)
  const active = useAddressTab((value) => parseTab(file, value, others.length > 0))
  const openTab = useOpenTab()
  // A setting that the search box opens.
  useFind(file, active)
  const errors = Object.keys(changes.errors)
  if (refusal?.field) errors.push(refusal.field)
  const marks = tabMarks(file, draft, { errors, conflicts: waiting })

  // A new refusal or a new merge opens the tab of its setting, and the
  // setting takes the focus once its tab shows. served is the ask that took
  // the focus last, so a later move to another tab stays (focusTarget).
  const served = useRef<FocusAsk>(NO_ASK)
  useEffect(() => {
    const now = { refusal, merged }
    const key = focusTarget(now, served.current)
    if (key === null) return
    const tab = tabOf(file, key)
    if (tab !== null && tab !== active) {
      openTab(tab)
      return
    }
    served.current = now
    // A field in conflict gives the focus to its first choice.
    const id = settingId({ file, key })
    const choice = document.getElementById(conflictId(id))?.querySelector<HTMLElement>("[role=radio]")
    const field = choice ?? document.getElementById(id)
    field?.scrollIntoView({ block: "center" })
    field?.focus({ preventScroll: true })
  }, [refusal, merged, active, file, openTab])

  return (
    <Tabs value={active} onValueChange={(value) => openTab(String(value))} className="gap-6">
      {/* On a phone the list scrolls sideways in its own box. */}
      <div className="-m-1 overflow-x-auto p-1">
        <TabsList aria-label={t("settings.tabs")}>
          {tabs.map((tab) => (
            <PageTab key={tab.id} value={tab.id}>
              {t(tab.label)}
              <TabMarkIcon mark={marks[tab.id]} />
            </PageTab>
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
                {fields
                  .filter((field) => field.section === section)
                  .map((field) => {
                    const value = draft.base[field.key]
                    const edited = draft.edits[field.key]
                    // Each secret shows right after the field that it follows.
                    const secrets = SECRETS.filter((secret) => secret.file === file && secret.after === field.key)
                    return (
                      <Fragment key={field.key}>
                        <Setting
                          field={field}
                          value={value}
                          input={edited !== undefined ? edited : inputOf(field, value)}
                          changed={changed.includes(field.key)}
                          error={changes.errors[field.key]}
                          refusal={refusal?.field === field.key ? problemText(refusal.problem, t) : undefined}
                          refusedAt={refusal?.field === field.key ? refusal.problem.setting : undefined}
                          conflict={conflicts.find((conflict) => conflict.key === field.key)}
                          inherited={inheritedPhrase(field, draft, props.fields)}
                          resolution={field.key === "forwarders" ? resolutionInput(props.fields, draft) : undefined}
                          writer={writer}
                          admin={admin}
                          onInput={onInput}
                          onPick={onPick}
                        />
                        {secrets.map((secret) => (
                          <SecretRow key={secret.name} secret={secret} session={session} etag={draft.etag} />
                        ))}
                        {/* The client identity of zone transfers follows the PKCS #12 file and its password. */}
                        {file === IDENTITY_ROW.file && field.key === IDENTITY_ROW.after ? (
                          <IdentityRow session={session} />
                        ) : null}
                      </Fragment>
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

// The settings of the answer that the table does not know, read-only.
function OtherSettings({ others }: { others: OtherSetting[] }) {
  const { t } = useTranslation()
  return (
    <Section id="other" title={t("settings.otherSettings")}>
      <p className="text-muted-foreground text-sm">{t("settings.otherHelp")}</p>
      <dl className="flex flex-col gap-3">
        {others.map(({ key, value }) => (
          <div key={key} className="flex flex-col gap-0.5">
            <dt className="font-mono text-sm">{key}</dt>
            <dd className="text-muted-foreground font-mono text-sm break-all">{JSON.stringify(value)}</dd>
          </div>
        ))}
      </dl>
    </Section>
  )
}

// A section takes the focus where the search box opens a setting that the
// draft hides, such as an address of blocking.toml while the mode is not
// address.
function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <section id={sectionId(id)} aria-labelledby={`${sectionId(id)}-title`} className="flex scroll-mt-4 flex-col gap-6">
      <h2 id={`${sectionId(id)}-title`} className="text-lg font-semibold">
        {title}
      </h2>
      {children}
    </section>
  )
}
