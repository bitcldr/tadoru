import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { NavLink } from "@/components/nav/link"
import { RangeControl } from "@/components/polling/range-control"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  filterInputs,
  filtersText,
  SERVER_LOG_LEVELS,
  SERVER_LOG_RANGES,
  type ServerLogFilters,
  serverLogHref,
} from "@/lib/polling/server-log-filters"

// The filters of the server log: the time range, the level, the text and the source, and the line
// that says what the ring holds. The server filters the lines, and the page never filters the
// loaded lines. Each filter
// lives in the query string, so a pick mounts a new panel.
// `pollPlace` gets the place at the end of the row of the level, where the page puts its poll bar.
export function Filters({
  filters,
  pollPlace,
}: {
  filters: ServerLogFilters
  pollPlace: (node: HTMLDivElement | null) => void
}) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const levelId = useId()
  const givesId = useId()
  return (
    <div className="flex flex-col gap-4">
      <RangeControl
        label={t("serverLog.range.label")}
        ranges={SERVER_LOG_RANGES}
        current={filters.range}
        target={(range) => serverLogHref({ ...filters, range })}
        text={(range) => t(`serverLog.range.${range}`)}
      />
      <div className="flex flex-col gap-2">
        <FieldLabel htmlFor={levelId}>{t("serverLog.level.label")}</FieldLabel>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <ChoiceBox
            id={levelId}
            className="w-40"
            value={filters.level}
            aria-describedby={givesId}
            choices={SERVER_LOG_LEVELS.map((level) => ({ value: level, label: t(`serverLog.level.${level}`) }))}
            onValueChange={(word) => {
              const level = SERVER_LOG_LEVELS.find((each) => each === word)
              if (level !== undefined) void navigate({ ...serverLogHref({ ...filters, level }), resetScroll: false })
            }}
          />
          <p id={givesId} className="text-muted-foreground text-sm">
            {t(`serverLog.gives.${filters.level}`)}
          </p>
          {/* The poll bar, at the end of the row, in the height of the choice box. */}
          <div ref={pollPlace} className="ml-auto flex min-h-8 items-center empty:hidden" />
        </div>
        <TextFilters filters={filters} />
        <p className="text-muted-foreground max-w-prose text-sm">
          {t("serverLog.kept")}{" "}
          <NavLink to="/settings/node/" search={{ setting: "log_level" }} className="underline underline-offset-4">
            {t("serverLog.keptLink")}
          </NavLink>
        </p>
      </div>
    </div>
  )
}

// The longest text and source that a field takes. A line of the ring is at most 64 KiB, and a
// longer text finds nothing.
const MOST_CHARACTERS = 200

// The text and the source. "Apply" puts both in the address, and Enter in a field does too, so the
// page reads once for both and not at each key. "Clear" takes both out. The server matches the
// text in the whole line, its time, its level and its source too.
function TextFilters({ filters }: { filters: ServerLogFilters }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()
  const textInput = useRef<HTMLInputElement>(null)
  const [text, setText] = useState(filters.text ?? "")
  const [source, setSource] = useState(filters.source ?? "")
  // The fields take the text and the source of the address again after each move, such as Back,
  // so they never show a filter that the page does not apply. The form stays mounted, so the
  // control that applied keeps the focus.
  const applied = JSON.stringify([filters.text ?? "", filters.source ?? ""])
  const [shown, setShown] = useState(applied)
  if (applied !== shown) {
    setShown(applied)
    setText(filters.text ?? "")
    setSource(filters.source ?? "")
  }
  const go = (next: { text?: string; source?: string }) => {
    const { level, range, size } = filters
    void navigate({ ...serverLogHref({ level, range, size, ...next }), resetScroll: false })
  }
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    go(filterInputs(text, source))
  }
  return (
    <form
      role="search"
      aria-label={t("serverLog.find.label")}
      onSubmit={onSubmit}
      className="flex flex-wrap items-start gap-x-4 gap-y-3"
    >
      <Field className="w-full sm:w-64">
        <FieldLabel htmlFor={`${id}-text`}>{t("serverLog.find.text")}</FieldLabel>
        <Input
          ref={textInput}
          id={`${id}-text`}
          type="search"
          value={text}
          maxLength={MOST_CHARACTERS}
          autoComplete="off"
          spellCheck={false}
          aria-describedby={`${id}-text-help`}
          onChange={(event) => setText(event.target.value)}
        />
        <FieldDescription id={`${id}-text-help`}>{t("serverLog.find.textHelp")}</FieldDescription>
      </Field>
      <Field className="w-full sm:w-64">
        <FieldLabel htmlFor={`${id}-source`}>{t("serverLog.find.source")}</FieldLabel>
        <Input
          id={`${id}-source`}
          value={source}
          maxLength={MOST_CHARACTERS}
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          aria-describedby={`${id}-source-help`}
          onChange={(event) => setSource(event.target.value)}
        />
        <FieldDescription id={`${id}-source-help`}>{t("serverLog.find.sourceHelp")}</FieldDescription>
      </Field>
      {/* The buttons stand in the row of the inputs, under the height of a label. */}
      <div className="flex gap-2 sm:mt-6">
        <Button type="submit" variant="outline">
          {t("serverLog.find.apply")}
        </Button>
        {filtersText(filters) ? (
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              // The button goes with the filters, so the focus goes to "Text".
              textInput.current?.focus()
              go({})
            }}
          >
            {t("serverLog.find.clear")}
          </Button>
        ) : null}
      </div>
    </form>
  )
}
