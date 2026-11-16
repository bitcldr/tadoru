import { RiAddLine, RiExternalLinkLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Skeleton } from "@/components/ui/skeleton"
import {
  chosenTransport,
  outcomeOfUse,
  type PickChange,
  type PickerTarget,
  profileFacts,
  shownProfiles,
  type TransportChoice,
  transportsOf,
} from "@/features/settings/catalog"
import { forwarderCatalogQuery } from "@/features/settings/reads"
import type { ForwarderProfile } from "@/lib/api/forwarders"
import { problemText } from "@/lib/feedback/problem-message"
import { type Phrase, textOf } from "@/lib/phrase"

type ForwarderButtonProps = {
  // The shown input of the field: the edit of the user, or the input of the value or the default.
  shown: string
  onPick: (key: string, input: string) => void
}

// "Add a public forwarder" under the input of Forwarders, before "Use the default". Its drawer
// puts the entries of the picked transport in the input in place of its lines ("Replace"). The
// field shows its mark of a change, and nothing goes to the server until "Review and save".
export function ForwarderButton({ shown, onPick }: ForwarderButtonProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button type="button" variant="outline" size="sm" onClick={() => setOpen(true)}>
        <RiAddLine aria-hidden data-icon="inline-start" />
        {t("settings.catalog.open")}
      </Button>
      <ForwarderDrawer
        open={open}
        target="forwarders"
        onClose={() => setOpen(false)}
        list={shown}
        onUse={(changes) => {
          for (const change of changes) onPick(change.key, change.input)
          setOpen(false)
        }}
      />
    </>
  )
}

type ForwarderDrawerProps = {
  open: boolean
  target: PickerTarget
  // The shown input of the field or the member that the pick fills.
  list: string
  onClose: () => void
  // "Use this forwarder": the inputs that the pick changes (outcomeOfUse).
  onUse: (changes: PickChange[]) => void
}

// "Add a public forwarder" in the form drawer (ADR-049). The catalog loads as
// the drawer opens, not with the page, and nothing polls it. The picker holds
// no text of the user but the search, so each close closes at once. The
// focus goes back to the button that opened it. The design is in
// docs/07-parity/02-forwarders.md, under "The picker".
export function ForwarderDrawer({ open, target, list, onClose, onUse }: ForwarderDrawerProps) {
  const { t } = useTranslation()
  return (
    <FormDrawer
      open={open}
      title={t("settings.catalog.title")}
      description={t("settings.catalog.about")}
      onClose={onClose}
    >
      <ForwarderPicker open={open} target={target} list={list} onUse={onUse} />
    </FormDrawer>
  )
}

type ForwarderPickerProps = Pick<ForwarderDrawerProps, "open" | "target" | "list" | "onUse">

// The picker: "Find a service", the radio group "Services", the part of the
// picked service, and the footer. It has no form element, so Enter in the
// search sends nothing and picks nothing. The search stays above the part
// that scrolls, as the title and the footer do. Each open starts with no
// search and no pick.
export function ForwarderPicker({ open, target, list, onUse }: ForwarderPickerProps) {
  const { t } = useTranslation()
  const id = useId()
  const [search, setSearch] = useState("")
  const [picked, setPicked] = useState<string | null>(null)
  const [transport, setTransport] = useState<string | null>(null)
  const [missing, setMissing] = useState(false)
  // Each click on "Use this forwarder" with no pick. The line "Pick a service." comes into view
  // after each, also under a list taller than the body, and the focus stays on the button.
  const [asks, setAsks] = useState(0)
  const missingLine = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (asks > 0) missingLine.current?.scrollIntoView({ block: "nearest" })
  }, [asks])
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) {
      setSearch("")
      setPicked(null)
      setTransport(null)
      setMissing(false)
    }
  }
  const query = useQuery({ ...forwarderCatalogQuery(), enabled: open })
  const catalog = query.data
  const shown = shownProfiles(catalog ?? [], search, picked)
  const profile = shown.profiles.find((entry) => entry.id === shown.picked)
  const choices = profile ? transportsOf(profile) : []
  const choice = chosenTransport(choices, transport)
  const failed = catalog === undefined && query.error !== null
  const empty = catalog !== undefined && catalog.length === 0

  let body: React.ReactNode
  if (failed) {
    body = (
      <div role="alert" className="flex flex-col items-start gap-2 text-sm">
        <p className="text-crimson">{t("settings.catalog.failed")}</p>
        <p className="text-muted-foreground break-words">{problemText(query.error, t)}</p>
        <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
          {t("feedback.tryAgain")}
        </Button>
      </div>
    )
  } else if (empty) {
    body = <p className="text-sm">{t("settings.catalog.empty")}</p>
  } else if (catalog === undefined) {
    body = (
      <div role="status" className="flex flex-col gap-2">
        <span className="sr-only">{t("settings.catalog.loading")}</span>
        {[0, 1, 2].map((row) => (
          <Skeleton key={row} className="h-10" />
        ))}
      </div>
    )
  } else {
    body = (
      <FieldSet>
        <FieldLegend id={`${id}-services`} variant="label">
          {t("settings.catalog.services")}
        </FieldLegend>
        {shown.profiles.length === 0 ? (
          <p role="status" className="text-muted-foreground text-sm">
            {t("settings.catalog.noMatch")}
          </p>
        ) : (
          <RadioGroup
            aria-labelledby={`${id}-services`}
            aria-describedby={missing ? `${id}-missing` : undefined}
            value={shown.picked ?? ""}
            onValueChange={(value) => {
              setPicked(String(value))
              setTransport(null)
              setMissing(false)
            }}
            className="gap-3"
          >
            {shown.profiles.map((entry) => (
              <Field key={entry.id} orientation="horizontal">
                <RadioGroupItem
                  value={entry.id}
                  id={`${id}-${entry.id}`}
                  aria-describedby={`${id}-${entry.id}-operator`}
                  className="mt-0.5"
                />
                <FieldContent className="gap-0.5 sm:flex-row sm:items-baseline sm:justify-between sm:gap-4">
                  <FieldLabel htmlFor={`${id}-${entry.id}`} className="[overflow-wrap:anywhere]">
                    {entry.service}
                  </FieldLabel>
                  <p
                    id={`${id}-${entry.id}-operator`}
                    className="text-sm [overflow-wrap:anywhere] sm:max-w-[40%] sm:shrink-0 sm:text-right"
                  >
                    <span className="text-muted-foreground">{t("settings.catalog.operator")}</span> {entry.operator}
                  </p>
                </FieldContent>
              </Field>
            ))}
          </RadioGroup>
        )}
        {missing ? (
          <FieldError ref={missingLine} id={`${id}-missing`}>
            {t("settings.catalog.pickService")}
          </FieldError>
        ) : null}
      </FieldSet>
    )
  }

  return (
    <>
      {failed || empty ? null : (
        <Field className="shrink-0 border-b p-4">
          <FieldLabel htmlFor={`${id}-find`}>{t("settings.catalog.find")}</FieldLabel>
          <Input
            id={`${id}-find`}
            type="search"
            autoComplete="off"
            spellCheck={false}
            placeholder={t("settings.catalog.findPlaceholder")}
            value={search}
            onChange={(event) => {
              setSearch(event.target.value)
              setPicked(shownProfiles(catalog ?? [], event.target.value, picked).picked)
            }}
          />
        </Field>
      )}
      <FormDrawerBody>
        {body}
        {profile && choice ? (
          <Picked profile={profile} target={target} choices={choices} choice={choice} onTransport={setTransport} />
        ) : null}
      </FormDrawerBody>
      <FormDrawerFooter edited={false}>
        <FormDrawerCancel />
        {failed || empty ? null : (
          <Button
            type="button"
            disabled={catalog === undefined}
            onClick={() => {
              const outcome = outcomeOfUse(target, { list }, profile, transport, "replace")
              if (outcome.kind === "use") onUse(outcome.changes)
              else {
                setMissing(true)
                setAsks(asks + 1)
              }
            }}
          >
            {t("settings.catalog.use")}
          </Button>
        )}
      </FormDrawerFooter>
    </>
  )
}

type PickedProps = {
  profile: ForwarderProfile
  target: PickerTarget
  choices: readonly TransportChoice[]
  choice: TransportChoice
  onTransport: (transport: string) => void
}

// The part of the picked service, after the radio group "Services" and
// outside it, so an arrow key in "Transport" never changes the service. It
// gives a label for each value (03-design-system.md, "Words").
function Picked({ profile, target, choices, choice, onTransport }: PickedProps) {
  const { t } = useTranslation()
  const id = useId()
  const facts = profileFacts(profile)
  const say = (phrase: Phrase | string) => textOf(phrase, t)
  const fact = (label: string, value: string) => (
    <>
      <dt className="text-muted-foreground">{t(label)}</dt>
      <dd>{value}</dd>
    </>
  )
  const links = [
    { href: facts.privacy, label: "settings.catalog.privacy" },
    { href: facts.homepage, label: "settings.catalog.homepage" },
  ].filter((link): link is { href: string; label: string } => link.href !== null)
  return (
    <section aria-labelledby={`${id}-title`} className="flex flex-col gap-4 border-t pt-4">
      <div className="flex flex-col gap-2">
        <h3 id={`${id}-title`} className="font-semibold [overflow-wrap:anywhere]">
          {profile.service}
        </h3>
        <dl className="grid gap-x-4 gap-y-1 text-sm sm:grid-cols-[auto_1fr] max-sm:[&>dd]:mb-1">
          {fact("settings.catalog.filters", facts.filters.map(say).join(", "))}
          {fact("settings.catalog.dnssec", say(facts.dnssec))}
          {fact("settings.catalog.ecs", say(facts.ecs))}
        </dl>
        <p className="text-muted-foreground text-sm">{say(facts.asOf)}</p>
        {links.length === 0 ? null : (
          <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
            {links.map((link) => (
              <a
                key={link.label}
                href={link.href}
                target="_blank"
                rel="noopener noreferrer"
                className="flex w-fit items-center gap-1 underline underline-offset-4"
              >
                {t(link.label)}
                <span className="sr-only">{` ${t("shell.newTab")}`}</span>
                <RiExternalLinkLine aria-hidden="true" className="size-4" />
              </a>
            ))}
          </p>
        )}
      </div>
      <FieldSet>
        <FieldLegend id={`${id}-transport`} variant="label">
          {t("settings.catalog.transport")}
        </FieldLegend>
        <RadioGroup
          aria-labelledby={`${id}-transport`}
          value={choice.transport}
          onValueChange={(value) => onTransport(String(value))}
          className="gap-3"
        >
          {choices.map((entry) => (
            <Field key={entry.transport} orientation="horizontal">
              <RadioGroupItem
                value={entry.transport}
                id={`${id}-${entry.transport}`}
                aria-describedby={`${id}-${entry.transport}-about`}
                className="mt-0.5"
              />
              <FieldContent>
                <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                  <FieldLabel htmlFor={`${id}-${entry.transport}`}>{say(entry.label)}</FieldLabel>
                  {entry.inUse ? (
                    <CodeTip info={t("settings.catalog.inUseHelp")} className="text-sm">
                      {t("settings.catalog.inUse")}
                    </CodeTip>
                  ) : null}
                </div>
                <FieldDescription id={`${id}-${entry.transport}-about`}>{say(entry.about)}</FieldDescription>
              </FieldContent>
            </Field>
          ))}
        </RadioGroup>
      </FieldSet>
      <div className="flex flex-col gap-1 text-sm">
        <p>{t(`settings.catalog.entries.${target}`)}</p>
        <ul className="font-mono [overflow-wrap:anywhere]">
          {choice.entries.map((entry) => (
            <li key={entry}>{entry}</li>
          ))}
        </ul>
      </div>
    </section>
  )
}
