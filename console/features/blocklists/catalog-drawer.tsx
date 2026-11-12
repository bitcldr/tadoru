import { RiExternalLinkLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Field, FieldContent, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Skeleton } from "@/components/ui/skeleton"
import { useApi } from "@/contexts/api"
import { useIsMobile } from "@/hooks/use-mobile"
import {
  type CatalogRow,
  catalogRows,
  keptPick,
  knownEntry,
  type KnownEvent,
  knownFacts,
  type KnownView,
  knownView,
  shownPick,
  topicWord,
} from "@/features/blocklists/catalog"
import { catalogQuery } from "@/features/blocklists/reads"
import { SourceForm } from "@/features/blocklists/source-dialog"
import { type Action, actionOf, actionWords, offersAction, placesOf } from "@/features/blocklists/sources"
import type { KnownList } from "@/lib/api/blocklists"
import type { Problem } from "@/lib/api/problem"
import { problemText } from "@/lib/feedback/problem-message"
import { takesDone } from "@/lib/form-close"
import type { Entry } from "@/lib/drafts/list-changes"
import type { Phrase } from "@/lib/phrase"

type CatalogDrawerProps = {
  open: boolean
  // The entries of the draft of the sources, for "In your changes as".
  draft: readonly Entry[]
  // The ids that a new source cannot take.
  taken: readonly string[]
  onClose: () => void
  // "Done" of the form: the entry goes to the end of the draft.
  onAdd: (entry: Entry) => void
}

// "Add a known list" in the form drawer (ADR-070). The picker shows first,
// and "Use this list" puts the form of a new source in its place. "Done" adds
// the entry to the draft and shows the picker again, with no pick. The back
// of the form keeps the pick and the search. The design is in
// docs/07-parity/03-blocklists.md, under "Add a known list".
export function CatalogDrawer({ open, draft, taken, onClose, onAdd }: CatalogDrawerProps) {
  const { t } = useTranslation()
  const api = useApi()
  const [view, setView] = useState<KnownView>("picker")
  const [search, setSearch] = useState("")
  const [picked, setPicked] = useState<string | null>(null)
  // The list that the form shows, kept as "Use this list" ran.
  const [using, setUsing] = useState<KnownList | null>(null)
  // The action that the form picked, for the line under the title.
  const [action, setAction] = useState<Action | null>(null)
  // The control that takes the focus as the picker shows again.
  const [focus, setFocus] = useState<"find" | "use" | null>(null)
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) {
      setView("picker")
      setSearch("")
      setPicked(null)
      setFocus(null)
    }
  }
  const query = useQuery({ ...catalogQuery(), enabled: open })
  const rows = query.data ? catalogRows(query.data, draft, search, t) : []
  const pick = shownPick(rows, picked)

  function go(event: KnownEvent, list: KnownList | null = using) {
    setPicked(keptPick(event, pick))
    setUsing(list)
    setAction(null)
    setView(knownView(event))
    setFocus(event === "done" ? "find" : event === "back" ? "use" : null)
  }

  const form = view === "form" && using !== null
  return (
    <FormDrawer
      open={open}
      title={form ? t("blocklists.dialog.newTitle") : t("blocklists.known.title")}
      description={form ? t(actionWords(action ?? actionOf(using.action)).about) : t("blocklists.known.about")}
      onClose={onClose}
    >
      {form ? (
        <SourceForm
          open={open}
          entry={undefined}
          added={false}
          base={undefined}
          taken={taken}
          offered={api.kind === "ready" && offersAction(api.spec)}
          onAction={setAction}
          start={knownEntry(using)}
          places={placesOf(true)}
          back={{ onBack: () => go("back") }}
          onDone={(entry) => {
            if (!takesDone(open)) return
            onAdd(entry)
            go("done")
          }}
        />
      ) : (
        <Picker
          rows={rows}
          catalog={query.data}
          problem={query.data ? null : query.error}
          retry={{ onRetry: () => void query.refetch(), busy: query.isFetching }}
          search={search}
          onSearch={(next) => {
            setSearch(next)
            if (query.data) setPicked(shownPick(catalogRows(query.data, draft, next, t), pick))
          }}
          pick={pick}
          onPick={setPicked}
          focus={focus}
          onUse={(list) => go("use", list)}
        />
      )}
    </FormDrawer>
  )
}

type PickerProps = {
  rows: readonly CatalogRow[]
  // The answer of the server, or undefined while it loads or after a failure.
  catalog: readonly KnownList[] | undefined
  problem: Problem | null
  retry: { onRetry: () => void; busy: boolean }
  search: string
  onSearch: (search: string) => void
  pick: string | null
  onPick: (id: string) => void
  focus: "find" | "use" | null
  onUse: (list: KnownList) => void
}

// The picker: "Find a list", the radio group "Lists", the facts of the
// picked row, and the footer. It has no <form> element, so Enter in the
// search sends nothing and picks nothing (ADR-070.1).
function Picker({ rows, catalog, problem, retry, search, onSearch, pick, onPick, focus, onUse }: PickerProps) {
  const { t } = useTranslation()
  const id = useId()
  const find = useRef<HTMLInputElement>(null)
  const use = useRef<HTMLButtonElement>(null)
  const [missing, setMissing] = useState(false)
  const mobile = useIsMobile()
  // After "Done", the focus goes to the search, and after a back to "Use this list" (ADR-070.3).
  // On a phone, "Done" gives the focus to the drawer, as its open does, so the keyboard of the
  // phone does not rise over the rows.
  useEffect(() => {
    if (focus === "find" && mobile) find.current?.closest<HTMLElement>('[data-slot="drawer-popup"]')?.focus()
    else if (focus === "find") find.current?.focus()
    if (focus === "use") use.current?.focus()
  }, [focus, mobile])
  const say = (phrase: Phrase | string) => (typeof phrase === "string" ? phrase : t(phrase.key, phrase.values))
  const picked = rows.find((row) => row.list.id === pick)?.list
  const failed = catalog === undefined && problem !== null
  const empty = catalog !== undefined && catalog.length === 0

  let body: React.ReactNode
  if (failed) {
    body = (
      <div role="alert" className="flex flex-col items-start gap-2 text-sm">
        <p className="text-crimson">{t("blocklists.known.unread")}</p>
        {problem ? <p className="text-muted-foreground break-words">{problemText(problem, t)}</p> : null}
        <Button variant="outline" size="sm" disabled={retry.busy} onClick={retry.onRetry}>
          {t("feedback.tryAgain")}
        </Button>
      </div>
    )
  } else if (empty) {
    body = <p className="text-sm">{t("blocklists.known.empty")}</p>
  } else if (catalog === undefined) {
    body = (
      <div role="status" className="flex flex-col gap-2">
        <span className="sr-only">{t("blocklists.known.loading")}</span>
        {[0, 1, 2].map((row) => (
          <Skeleton key={row} className="h-10" />
        ))}
      </div>
    )
  } else {
    body = (
      <FieldSet>
        <FieldLegend id={`${id}-lists`} variant="label">
          {t("blocklists.known.lists")}
        </FieldLegend>
        {rows.length === 0 ? (
          <p role="status" className="text-muted-foreground text-sm">
            {t("blocklists.known.noMatch")}
          </p>
        ) : (
          <RadioGroup
            aria-labelledby={`${id}-lists`}
            aria-describedby={missing ? `${id}-missing` : undefined}
            value={pick ?? ""}
            onValueChange={(value) => {
              onPick(String(value))
              setMissing(false)
            }}
            className="gap-3"
          >
            {rows.map(({ list, state }) => (
              <Field key={list.id} orientation="horizontal" data-disabled={state.kind === "free" ? undefined : true}>
                <RadioGroupItem
                  value={list.id}
                  id={`${id}-${list.id}`}
                  disabled={state.kind !== "free"}
                  aria-describedby={`${id}-${list.id}-info`}
                  className="mt-0.5"
                />
                <FieldContent>
                  <FieldLabel htmlFor={`${id}-${list.id}`}>{list.title}</FieldLabel>
                  <p id={`${id}-${list.id}-info`} className="flex flex-col text-sm">
                    <span>
                      <span className="text-muted-foreground">{t("blocklists.known.topic")}</span>{" "}
                      {say(topicWord(list.topic))}
                    </span>
                    {state.kind === "free" ? null : (
                      <span className="text-muted-foreground">
                        {t(state.kind === "inUse" ? "blocklists.known.inUse" : "blocklists.known.inDraft", {
                          id: state.id,
                        })}
                      </span>
                    )}
                  </p>
                </FieldContent>
              </Field>
            ))}
          </RadioGroup>
        )}
        {missing ? <FieldError id={`${id}-missing`}>{t("blocklists.known.pick")}</FieldError> : null}
      </FieldSet>
    )
  }

  return (
    <>
      <FormDrawerBody>
        {failed || empty ? null : (
          <Field>
            <FieldLabel htmlFor={`${id}-find`}>{t("blocklists.known.find")}</FieldLabel>
            <Input
              ref={find}
              id={`${id}-find`}
              type="search"
              autoComplete="off"
              spellCheck={false}
              value={search}
              onChange={(event) => onSearch(event.target.value)}
            />
          </Field>
        )}
        {body}
        {picked ? <Facts list={picked} /> : null}
      </FormDrawerBody>
      <FormDrawerFooter edited={false}>
        <FormDrawerCancel />
        {failed || empty ? null : (
          <Button
            ref={use}
            type="button"
            disabled={!rows.some((row) => row.state.kind === "free")}
            onClick={() => {
              if (picked) onUse(picked)
              else setMissing(true)
            }}
          >
            {t("blocklists.known.use")}
          </Button>
        )}
      </FormDrawerFooter>
    </>
  )
}

// The part of the picked row, after the radio group and outside it, with a
// label for each value.
function Facts({ list }: { list: KnownList }) {
  const { t } = useTranslation()
  const id = useId()
  const facts = knownFacts(list)
  const fact = (label: string, value: React.ReactNode, className?: string) => (
    <>
      <dt className="text-muted-foreground">{t(label)}</dt>
      <dd className={className}>{value}</dd>
    </>
  )
  return (
    <section aria-labelledby={`${id}-title`} className="flex flex-col gap-2 border-t pt-4">
      <h3 id={`${id}-title`} className="font-semibold [overflow-wrap:anywhere]">
        {list.title}
      </h3>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        {fact(
          "blocklists.known.actionLabel",
          typeof facts.action === "string" ? facts.action : t(facts.action.key, facts.action.values),
        )}
        {fact("blocklists.known.publisher", list.publisher)}
        {fact("blocklists.known.license", list.license)}
        {fact("blocklists.known.sizeLabel", t(facts.size.key, facts.size.values), "tabular-nums")}
      </dl>
      {facts.homepage === null ? null : (
        <a
          href={facts.homepage}
          target="_blank"
          rel="noopener noreferrer"
          className="flex w-fit items-center gap-1 text-sm underline underline-offset-4"
        >
          {t("blocklists.known.homepage")}
          <span className="sr-only">{` ${t("shell.newTab")}`}</span>
          <RiExternalLinkLine aria-hidden="true" className="size-4" />
        </a>
      )}
    </section>
  )
}
