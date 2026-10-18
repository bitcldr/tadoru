"use client"

import { useTranslation } from "react-i18next"

import { Failure, Loading } from "@/components/feedback/states"
import { Setting } from "@/components/settings/field"
import { SaveBar } from "@/components/settings/save-bar"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useSettingsForm } from "@/hooks/use-settings-form"
import { problemMessage } from "@/lib/feedback/problem-message"
import { type Changes, type Draft, revisionOf } from "@/lib/settings/draft"
import { fieldsOf, SECTIONS, type SettingsFile } from "@/lib/settings/fields"
import { otherSettings } from "@/lib/settings/form"
import { inputOf, type Input } from "@/lib/settings/values"
import { canWrite } from "@/lib/session/store"

// The words of the header of each file: settings.dns and settings.node.
const PAGE: Record<SettingsFile, string> = { server: "dns", node: "node" }

// A settings form: the header with the running revision and "Read again",
// the sections with their links at the side, and the save bar. The DNS page
// and the This node page are this form with another file. The design is in
// docs/04-server/01-forms.md, under "The form". A viewer sees each value as
// text, with no input and no save bar (ADR-007).
export function SettingsForm({ file }: { file: SettingsFile }) {
  const { t } = useTranslation()
  const session = useSession()
  const form = useSettingsForm(file)
  const { panel, reading, readAgain, draft, changes, count, edit, discard } = form
  const writer = session !== null && canWrite(session.identity.role)
  const revision = revisionOf(draft?.etag)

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
      <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_14rem]">
        <div className="flex max-w-3xl min-w-0 flex-col gap-10">
          {panel.problem ? (
            <p role="alert" className="text-crimson text-sm font-medium">
              {problemMessage(panel.problem, t).title}
            </p>
          ) : null}
          <Sections file={file} draft={draft} changes={changes} writer={writer} onInput={edit} />
        </div>
        <SectionLinks file={file} other={otherSettings(draft.base, file).length > 0} />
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
      {writer && count > 0 ? <SaveBar count={count} onDiscard={discard} /> : null}
    </div>
  )
}

type SectionsProps = {
  file: SettingsFile
  draft: Draft
  changes: Changes
  writer: boolean
  onInput: (key: string, input: Input) => void
}

// The sections of the file in the order of the page, then "Other settings"
// for the settings of the answer that the table does not know.
function Sections({ file, draft, changes, writer, onInput }: SectionsProps) {
  const { t } = useTranslation()
  const fields = fieldsOf(file)
  const others = otherSettings(draft.base, file)
  return (
    <>
      {SECTIONS[file].map((section) => (
        <Section key={section} id={section} title={t(`settingsSections.${file}.${section}`)}>
          {fields
            .filter((field) => field.section === section)
            .map((field) => {
              const value = draft.base[field.key]
              const edited = draft.edits[field.key]
              const changed = edited !== undefined
              return (
                <Setting
                  key={field.key}
                  field={field}
                  value={value}
                  input={edited ?? inputOf(field, value)}
                  changed={changed}
                  error={changes.errors[field.key]}
                  writer={writer}
                  onInput={onInput}
                />
              )
            })}
        </Section>
      ))}
      {others.length > 0 ? (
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
      ) : null}
    </>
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

// The list of section links. It stays at the side from the lg width, and a
// narrow screen does not show it.
function SectionLinks({ file, other }: { file: SettingsFile; other: boolean }) {
  const { t } = useTranslation()
  const links = SECTIONS[file].map((section) => ({ id: section, title: t(`settingsSections.${file}.${section}`) }))
  if (other) links.push({ id: "other", title: t("settings.otherSettings") })
  return (
    <nav aria-labelledby={`section-links-${file}`} className="hidden lg:block">
      <div className="sticky top-4 flex flex-col gap-2 text-sm">
        <p id={`section-links-${file}`} className="text-muted-foreground font-medium">
          {t("settings.sectionLinks")}
        </p>
        <ul className="flex flex-col gap-1">
          {links.map((link) => (
            <li key={link.id}>
              <a href={`#section-${link.id}`} className="hover:text-primary hover:underline">
                {link.title}
              </a>
            </li>
          ))}
        </ul>
      </div>
    </nav>
  )
}
